"""Data-flow and memory-safety analysis for C and C++ (tree-sitter based).

What it follows, per function and into the functions it calls (bounded inlining, so each call is analysed with the values its
caller passes, across the files of the repository):

* **Taint**: values read from outside (``fgets``, ``recv``, ``read``, ``fread``, ``scanf`` family, ``getenv``, ``argv``,
  ``getline``) through assignments, pointer aliases (``data = buffer``), pointer arithmetic, copies (``strcpy``, ``strcat``,
  ``memcpy``, ``sprintf`` ...), struct fields, array elements, globals, function pointers and return values, to
  shell commands (``system``, ``popen``, the ``exec`` family), format strings (``printf`` family), file paths (``fopen``,
  ``open``, C++ file streams), LDAP filters and SQL; and as an array index, a copy length or an allocation size.
  ``atoi``/``strtol`` turn text into a number (no longer a string for a shell or a path, still dangerous as an index);
  a bounds check such as ``if (i >= 0 && i < 10)`` makes an index safe.
* **Buffer sizes**: arrays, ``malloc``/``calloc``/``alloca``/``new[]`` sizes and the length of the string in a buffer are
  tracked with pointer offsets, so a copy (``memcpy``, ``strcpy``, ``strncpy``, ``strcat``, ``snprintf``, loops) that writes
  past the end or before the start of a buffer, or reads past it, is reported.
* **Lifetimes**: ``free``/``delete`` then a later use or a second ``free`` on the same path.

Conditions made only of constants are evaluated (``if (1)``, ``if (5 == 5)``, ``const int X = 1``, globals never written after
their declaration, functions that only return a constant), so code that cannot run carries nothing.

Limits: no full preprocessor (object-like ``#define`` only, ``_WIN32`` branches skipped), one level of struct fields, loops run
a fixed number of times, and calls deeper than a few levels (or into very large functions) are treated as unknown calls that
pass their arguments' taint to their result.
"""
from __future__ import annotations

import os
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field, replace
from typing import Dict, FrozenSet, Iterable, List, Optional, Set, Tuple

from codeghost_core.analysis.c_contracts import SOURCE_APIS, Contracts, confidence_of
from codeghost_core.analysis.c_contracts import label as contract_label

try:
    import tree_sitter_cpp
    from tree_sitter import Language, Node, Parser
except Exception:                                    # pragma: no cover - the scanner works without it
    Language = Parser = Node = None                  # type: ignore

EMPTY: FrozenSet[str] = frozenset()
MAX_DEPTH = 6                    # inlining depth (Juliet chains need 5)
MAX_STEPS = 40000                # statements executed per root function before giving up on deeper calls
MAX_FILE_BYTES = 400_000
TIME_BUDGET_S = 120.0            # whole-repository analysis time; functions not reached in time are not analysed as roots

RULES = {
    "C_TAINT_COMMAND_INJECTION": ("error", "OS command built from external input (CWE-78)."),
    "C_TAINT_FORMAT_STRING": ("error", "Format string comes from external input (CWE-134)."),
    "C_TAINT_PATH_TRAVERSAL": ("error", "File path comes from external input (CWE-22/23/36)."),
    "C_TAINT_LDAP_INJECTION": ("error", "LDAP filter built from external input (CWE-90)."),
    "C_TAINT_SQL_INJECTION": ("error", "SQL statement built from external input (CWE-89)."),
    "C_TAINT_BUFFER_ACCESS": ("error", "External input is used as an array index or copy length without a bounds check (CWE-129/787)."),
    "C_ALLOC_SIZE": ("error", "Allocation size is computed from external input or overflows (CWE-680/789)."),
    "C_BUFFER_OVERFLOW": ("error", "Write past the end of a buffer (CWE-121/122/787)."),
    "C_BUFFER_UNDERWRITE": ("error", "Write before the start of a buffer (CWE-124)."),
    "C_BUFFER_OVERREAD": ("error", "Read past the end of a buffer (CWE-126/125)."),
    "C_BUFFER_UNDERREAD": ("error", "Read before the start of a buffer (CWE-127)."),
    "C_FLOW_DOUBLE_FREE": ("error", "Memory is freed twice (CWE-415)."),
    "C_FLOW_USE_AFTER_FREE": ("error", "Memory is used after it was freed (CWE-416)."),
    "C_DIVIDE_BY_ZERO": ("error", "Division by a value that can be zero (CWE-369)."),
    "C_FLOW_INVALID_FREE": ("error", "free()/delete of memory that was not allocated on the heap, or not at its start (CWE-590/761)."),
    "C_FLOW_ALLOC_MISMATCH": ("error", "Memory is released with the wrong function for how it was allocated (CWE-762)."),
    "C_FLOW_RETURN_LOCAL": ("error", "Returns the address of a local variable, which is gone after the return (CWE-562)."),
    "C_FLOW_RESOURCE_LIFETIME": ("error", "A file is used or closed after it was closed (CWE-672/1341)."),
    "C_NULL_DEREFERENCE": ("warning", "A pointer that can be NULL is dereferenced without a check (CWE-476/690)."),
    "C_INT_OVERFLOW": ("error", "Integer arithmetic on external input can overflow before it is used as a size or index (CWE-190/680)."),
    "C_INT_UNDERFLOW": ("error", "Unsigned subtraction on external input can wrap below zero before it is used as a size (CWE-191)."),
    "C_INT_TRUNCATION": ("warning", "A size from external input is stored in a narrower type and then used as a size (CWE-197/681)."),
}

_SIZEOF = {"u8": 1, "u16": 2, "u32": 4, "u64": 8, "__u8": 1, "__u16": 2, "__u32": 4, "__u64": 8, "s8": 1, "s16": 2,
           "s32": 4, "s64": 8, "__s32": 4, "__be32": 4, "__le32": 4, "__be16": 2, "__le16": 2, "uint": 4, "u_int": 4,
           "u_char": 1, "u_short": 2, "u_long": 8, "guint32": 4, "guint16": 2, "guint8": 1, "gint": 4, "guint": 4,
           "gchar": 1, "guchar": 1, "uchar": 1, "ushort": 2, "ulong": 8, "off_t": 8, "uintptr_t": 8, "intptr_t": 8,
           "char": 1, "signed char": 1, "unsigned char": 1, "uint8_t": 1, "int8_t": 1, "bool": 1, "BYTE": 1, "CHAR": 1,
           "wchar_t": 4, "WCHAR": 2, "TCHAR": 1, "short": 2, "unsigned short": 2, "int16_t": 2, "uint16_t": 2,
           "int": 4, "unsigned": 4, "unsigned int": 4, "int32_t": 4, "uint32_t": 4, "float": 4, "DWORD": 4, "long": 8,
           "unsigned long": 8, "long long": 8, "unsigned long long": 8, "int64_t": 8, "uint64_t": 8, "size_t": 8,
           "ssize_t": 8, "double": 8, "long double": 16, "twoIntsStruct": 8, "void *": 8, "char *": 8, "wchar_t *": 8,
           "int *": 8}
_WIDE = {"fgetws": "fgets", "wcscpy": "strcpy", "wcsncpy": "strncpy", "wcscat": "strcat", "wcsncat": "strncat",
         "wcslen": "strlen", "wmemcpy": "wmemcpy", "wmemmove": "wmemmove", "wmemset": "wmemset", "swprintf": "snprintf",
         "_snwprintf": "snprintf", "_snprintf": "snprintf", "wprintf": "printf", "fwprintf": "fprintf", "vwprintf": "vprintf",
         "vfwprintf": "vfprintf", "_vsnwprintf": "vsnprintf", "vswprintf": "vsnprintf", "_wsystem": "system", "_wpopen": "popen",
         "_popen": "popen", "_wexecl": "execl", "_execl": "execl", "_wexeclp": "execlp", "_execlp": "execlp", "_execv": "execv",
         "_execvp": "execvp", "_wexecv": "execv", "_wexecvp": "execvp", "_wfopen": "fopen", "_wopen": "open", "_open": "open",
         "wcstol": "strtol", "wcstoul": "strtoul", "_wtoi": "atoi", "_wgetenv": "getenv", "wcsdup": "strdup", "_wcsdup": "strdup",
         "_strdup": "strdup", "wcschr": "strchr", "wcsstr": "strstr", "_wspawnl": "execl", "_spawnl": "execl", "_spawnv": "execv", "_wspawnv": "execv", "_spawnvp": "execvp",
         "_wspawnvp": "execvp", "_wexecvp": "execvp",
         "_wspawnlp": "execlp", "_spawnlp": "execlp", "swscanf": "sscanf", "fwscanf": "fscanf", "wscanf": "scanf",
         "_wcsicmp": "strcmp", "wcscmp": "strcmp", "_wunlink": "unlink", "_wremove": "remove", "_wcreat": "creat",
         "wcsncmp": "strncmp", "_wfopen_s": "fopen", "CreateFileA": "CreateFile", "CreateFileW": "CreateFile",
         "ldap_search_sA": "ldap_search_s", "ldap_search_sW": "ldap_search_s", "ldap_search_ext_sA": "ldap_search_ext_s",
         "ldap_search_ext_sW": "ldap_search_ext_s", "_vsnprintf": "vsnprintf", "fputws": "fputs", "_putws": "puts"}
_WCHAR_FUNCS = {"fgetws", "wcscpy", "wcsncpy", "wcscat", "wcsncat", "wcslen", "swprintf", "_snwprintf", "wmemcpy",
                "wmemmove", "wmemset"}
_CMD_SINKS = {"system": (0,), "popen": (0,), "execl": None, "execlp": None, "execle": None, "execv": None, "execvp": None,
              "execve": None, "ShellExecute": None, "ShellExecuteA": None, "ShellExecuteW": None, "WinExec": (0,),
              "CreateProcess": None, "CreateProcessA": None, "CreateProcessW": None}
_FMT_SINKS = {"printf": 0, "vprintf": 0, "fprintf": 1, "vfprintf": 1, "sprintf": 1, "vsprintf": 1, "snprintf": 2,
              "vsnprintf": 2, "syslog": 1, "dprintf": 1, "err": 1, "warn": 0}
_PATH_SINKS = {"fopen": 0, "freopen": 0, "open": 0, "creat": 0, "CreateFile": 0, "unlink": 0, "remove": 0, "rename": 0,
               "opendir": 0, "stat": 0, "lstat": 0, "access": 0, "chmod": 0, "chown": 0, "truncate": 0, "mkdir": 0,
               "rmdir": 0, "fopen_s": 1, "LoadLibrary": 0, "LoadLibraryA": 0, "LoadLibraryW": 0, "dlopen": 0}
_LDAP_SINKS = {"ldap_search_s": 3, "ldap_search_ext_s": 3, "ldap_search": 3, "ldap_search_st": 3}
_SQL_SINKS = {"sqlite3_exec": 1, "sqlite3_prepare": 1, "sqlite3_prepare_v2": 1, "mysql_query": 1, "mysql_real_query": 1,
              "PQexec": 1, "SQLExecDirect": 1}
_FILE_STREAMS = {"ifstream", "ofstream", "fstream", "std::ifstream", "std::ofstream", "std::fstream"}
_LIMITS = {"INT_MAX": 2 ** 31 - 1, "INT_MIN": -2 ** 31, "UINT_MAX": 2 ** 32 - 1, "SHRT_MAX": 32767, "SHRT_MIN": -32768,
           "USHRT_MAX": 65535, "CHAR_MAX": 127, "CHAR_MIN": -128, "SCHAR_MAX": 127, "UCHAR_MAX": 255, "LONG_MAX": 2 ** 63 - 1,
           "LONG_MIN": -2 ** 63, "LLONG_MAX": 2 ** 63 - 1, "LLONG_MIN": -2 ** 63, "ULONG_MAX": 2 ** 64 - 1,
           "SIZE_MAX": 2 ** 64 - 1, "INT8_MAX": 127, "INT16_MAX": 32767, "INT32_MAX": 2 ** 31 - 1, "INT64_MAX": 2 ** 63 - 1,
           "UINT8_MAX": 255, "UINT16_MAX": 65535, "UINT32_MAX": 2 ** 32 - 1}
_AMBIGUOUS = "\0ambiguous"
_HEADER_EXT = (".h", ".hh", ".hpp", ".hxx", ".inc")
_NUMERIC_CONV = {"atoi", "atol", "atoll", "atof", "strtol", "strtoul", "strtoll", "strtoull", "strtod", "strtof"}
_ALLOC = {"malloc", "alloca", "_alloca", "ALLOCA", "calloc", "realloc", "xmalloc", "g_malloc", "kmalloc"}
_FREE = {"free", "g_free", "kfree", "xfree"}
_TAINTED_RULES = {"C_TAINT_COMMAND_INJECTION", "C_TAINT_FORMAT_STRING", "C_TAINT_PATH_TRAVERSAL", "C_TAINT_LDAP_INJECTION",
                  "C_TAINT_SQL_INJECTION", "C_TAINT_BUFFER_ACCESS", "C_ALLOC_SIZE", "C_DIVIDE_BY_ZERO", "C_INT_OVERFLOW",
                  "C_INT_UNDERFLOW", "C_INT_TRUNCATION"}
_MAY_FAIL_ALLOC = {"malloc", "calloc", "realloc"}       # NULL when out of memory (xmalloc/g_malloc abort instead)
_ASSERT = {"assert", "g_assert", "_ASSERT", "ASSERT", "g_return_if_fail", "g_return_val_if_fail", "BUG_ON", "WARN_ON",
           "assert_param", "DEBUG_ASSERT", "av_assert0", "Q_ASSERT"}
# C library functions that read through these pointer arguments (NULL there crashes)
_DEREF_ARGS = {"memcpy": (0, 1), "memmove": (0, 1), "memset": (0,), "strcpy": (0, 1), "strncpy": (0, 1), "strcat": (0, 1),
               "strncat": (0, 1), "strlen": (0,), "strcmp": (0, 1), "strncmp": (0, 1), "strchr": (0,), "strrchr": (0,),
               "strstr": (0, 1), "strdup": (0,), "memcmp": (0, 1), "sprintf": (0,), "snprintf": (0,), "atoi": (0,),
               "strtol": (0,), "strcasecmp": (0, 1), "fputs": (0,), "puts": (0,)}
# stdio functions and the argument that is the FILE (-1: the last one)
_FILE_USE = {"fread": 3, "fwrite": 3, "fgets": 2, "fputs": 1, "fprintf": 0, "vfprintf": 0, "fscanf": 0, "fseek": 0, "ftell": 0,
             "fflush": 0, "fgetc": 0, "getc": 0, "fputc": 1, "putc": 1, "feof": 0, "ferror": 0, "rewind": 0, "fileno": 0,
             "getline": 2, "ungetc": 1}


# ------------------------------------------------------------------------------------------------ abstract values
@dataclass(frozen=True)
class Val:
    labels: FrozenSet[str] = EMPTY          # taint of the value itself ("S<line>" from outside)
    const: object = None                     # known int / float / str literal
    obj: Optional[str] = None                # pointer: the object it points into
    off: Optional[int] = 0                   # byte offset in that object (None: unknown)
    func: Optional[str] = None               # function pointer target
    lo_ok: bool = False                      # a tainted number known to be >= 0
    hi: Optional[int] = None                 # ... and known to be <= hi
    rng: Optional[Tuple[int, int]] = None    # a loop counter: inclusive range
    ref: Optional[str] = None                # a C++ reference: the name of the variable it aliases
    alts: Tuple[Tuple[str, Optional[int]], ...] = ()   # pointer that may point to one of several objects (after a merge)
    lo: Optional[int] = None                 # a tainted number known to be >= lo (from a check)
    moved: bool = False                      # a pointer advanced by an amount not known (p++ in a loop)
    null: int = 0                            # may be NULL: line of the allocation, or -line of a function that can return NULL
    width: int = 0                           # an integer stored in a type narrower than size_t (bytes), 0: not narrowed


UNKNOWN = Val()


@dataclass
class Obj:
    size: Optional[int] = None               # bytes
    elem: int = 1                             # element size in bytes
    labels: FrozenSet[str] = EMPTY           # taint of the content
    strlen: Optional[int] = None             # length of the string it holds, in elements
    freed: bool = False
    heap: bool = False
    fields: Dict[str, Val] = field(default_factory=dict)      # struct fields and constant array slots
    line: int = 0
    union: bool = False
    array: bool = False
    size_labels: FrozenSet[str] = EMPTY       # taint of the value the allocation size was computed from
    lazy: bool = False                        # stands for memory the analysed code did not allocate (a parameter's target)
    kind: str = ""                            # how it was allocated: malloc, new, new[], file
    frame: int = 0                            # call frame of a local array / variable whose address was taken (0: none)
    moved: bool = False                       # realloc() may have moved it (freed unless realloc failed)
    realloc_of: Optional[str] = None          # the object a realloc() result replaces
    closed: bool = False                      # a FILE that was fclose()d

    def clone(self) -> "Obj":
        o = object.__new__(Obj)
        o.__dict__.update(self.__dict__)
        o.fields = dict(self.fields)
        return o


@dataclass
class Finding:
    file: str
    line: int
    rule: str
    message: str
    confidence: str = "high"       # high | medium | low (see c_contracts and "call graph incomplete")


def _state_machine_sets(n: "Node", name: str) -> bool:
    """True when ``n`` is in one case of a switch inside a loop and another case of that switch assigns ``name``.

    A state machine (zlib inflate: ``for (;;) switch (mode)``) runs its cases in an order the analysis does not know,
    so "NULL on the first iteration" there is not evidence; a later case usually sets the pointer first."""
    case = sw = None
    p = n.parent
    while p is not None:
        if p.type == "case_statement" and case is None:
            case = p
        elif p.type == "switch_statement" and case is not None:
            sw = p
            break
        elif p.type in ("function_definition",):
            return False
        p = p.parent
    if sw is None:
        return False
    loop = sw.parent
    while loop is not None and loop.type not in ("for_statement", "while_statement", "do_statement", "function_definition"):
        loop = loop.parent
    if loop is None or loop.type == "function_definition":
        return False
    assign = re.compile(r"(?<![\w.>])" + re.escape(name) + r"\s*=(?!=)\s*(?!(?:NULL|Z_NULL|nullptr|0)\s*;)")
    body = sw.child_by_field_name("body")
    for c in (body.named_children if body is not None else []):
        if c.type == "case_statement" and c.id != case.id and assign.search(_t(c)):
            return True
    return False


class ObjMap(dict):
    """Objects of one state. After a copy both states share the Obj instances; an object is cloned the first time a
    state looks it up (copy on access), so a branch only pays for the objects it touches."""
    __slots__ = ("shared",)

    def __init__(self, *a) -> None:
        super().__init__(*a)
        self.shared: Set[str] = set()

    def __getitem__(self, k: str) -> "Obj":
        o = dict.__getitem__(self, k)
        if k in self.shared:
            o = o.clone()
            dict.__setitem__(self, k, o)
            self.shared.discard(k)
        return o

    def get(self, k, default=None):
        return self[k] if k in self else default

    def items(self):
        return [(k, self[k]) for k in list(self.keys())]

    def values(self):
        return [self[k] for k in list(self.keys())]


class State:
    def __init__(self) -> None:
        self.vars: Dict[str, Val] = {}
        self.objs: ObjMap = ObjMap()
        self.globals: Dict[str, Val] = {}

    def copy(self) -> "State":
        s = State()
        s.vars = dict(self.vars)
        s.objs = ObjMap(self.objs)
        keys = set(dict.keys(self.objs))
        s.objs.shared = set(keys)
        self.objs.shared = keys
        s.globals = self.globals                       # globals are shared and merged by assignment only
        return s


def _merge_val(a: Val, b: Val) -> Val:
    if a == b:
        return a
    alts: Tuple[Tuple[str, Optional[int]], ...] = ()
    if a.obj != b.obj or a.off != b.off:
        ta = a.alts or (((a.obj, a.off),) if a.obj else ())
        tb = b.alts or (((b.obj, b.off),) if b.obj else ())
        if ta and tb:
            alts = tuple(dict.fromkeys(ta + tb))[:4]
    return Val(labels=a.labels | b.labels, const=a.const if a.const == b.const else None, alts=alts,
               obj=a.obj if a.obj == b.obj else None, off=a.off if a.obj == b.obj and a.off == b.off else None,
               func=a.func if a.func == b.func else None, lo_ok=a.lo_ok and b.lo_ok,
               hi=a.hi if a.hi is not None and b.hi is not None and a.hi == b.hi else (max(a.hi, b.hi) if a.hi is not None and b.hi is not None else None),
               rng=a.rng if a.rng == b.rng else None, null=a.null or b.null, moved=a.moved or b.moved,
               lo=min(a.lo, b.lo) if a.lo is not None and b.lo is not None else None,
               width=a.width if a.width == b.width else min(a.width or b.width, b.width or a.width))


def _merge(a: State, b: State) -> State:
    out = State()
    out.globals = a.globals
    for k in set(a.vars) | set(b.vars):
        if k in a.vars and k in b.vars:
            out.vars[k] = _merge_val(a.vars[k], b.vars[k])
        else:
            out.vars[k] = a.vars.get(k) or b.vars.get(k)
    for k in set(dict.keys(a.objs)) | set(dict.keys(b.objs)):
        x, y = dict.get(a.objs, k), dict.get(b.objs, k)
        if x is None or y is None or x is y:
            dict.__setitem__(out.objs, k, x or y)
            out.objs.shared.add(k)
            continue
        fields = {f: _merge_val(x.fields[f], y.fields[f]) if f in x.fields and f in y.fields else (x.fields.get(f) or y.fields.get(f))
                  for f in set(x.fields) | set(y.fields)}
        out.objs[k] = Obj(size=x.size if x.size == y.size else None, elem=x.elem, labels=x.labels | y.labels,
                          strlen=x.strlen if x.strlen == y.strlen else (max(x.strlen, y.strlen) if x.strlen is not None and y.strlen is not None else None),
                          freed=x.freed and y.freed, heap=x.heap, fields=fields, line=x.line, union=x.union, array=x.array,
                          lazy=x.lazy, kind=x.kind, frame=x.frame, moved=x.moved and y.moved, realloc_of=x.realloc_of,
                          closed=x.closed and y.closed)
    return out


# ------------------------------------------------------------------------------------------------ parsing helpers
_PARSER = None


def _parser():
    global _PARSER
    if _PARSER is None and Parser is not None:
        _PARSER = Parser(Language(tree_sitter_cpp.language()))
    return _PARSER


def _t(n: Optional["Node"]) -> str:
    return n.text.decode("utf-8", "replace") if n is not None else ""


def _skip_win32(n: "Node") -> List["Node"]:
    """Children of a preprocessor conditional that a POSIX build compiles."""
    name = _t(n.child_by_field_name("name"))
    kids = [c for c in n.named_children if c.type not in ("identifier",) or c != n.child_by_field_name("name")]
    alt = n.child_by_field_name("alternative")
    body = [c for c in kids if c != alt and c.type not in ("preproc_else", "preproc_elif", "preproc_elifdef")]
    is_ifdef = n.type == "preproc_ifdef" and _t(n.children[0]) == "#ifdef"
    cond = _t(n.child_by_field_name("condition"))
    win = "_WIN32" in name or "_WIN32" in cond or "_MSC_VER" in cond or "_WIN32" in name
    if n.type == "preproc_ifdef":
        negated = _t(n.children[0]) == "#ifndef"
        if win and not negated:                       # #ifdef _WIN32: take the #else
            return [c for a in ([alt] if alt else []) for c in a.named_children]
        if win and negated:
            return body
        return body
    if win and "!" not in cond:
        return [c for a in ([alt] if alt else []) for c in a.named_children]
    return body


def _alternatives(n: "Node") -> List["Node"]:
    """Children of the #else / #elif branches of a conditional (nested #elif chains included)."""
    out: List["Node"] = []
    alt = n.child_by_field_name("alternative")
    while alt is not None:
        nxt = alt.child_by_field_name("alternative")
        out += [c for c in alt.named_children if c != nxt and c != alt.child_by_field_name("condition")]
        alt = nxt
    return out


def _flatten(nodes: Iterable["Node"], top: bool = False) -> List["Node"]:
    """Statements of preprocessor conditionals as a POSIX build sees them. At file level (top) the other branches of a
    non-Windows conditional are kept too: declarations from both branches do no harm, and a branch that tree-sitter
    mis-nests (unbalanced braces across #ifdef) would otherwise hide every function after it."""
    out: List["Node"] = []
    for c in nodes:
        if c.type in ("preproc_ifdef", "preproc_if"):
            chosen = _skip_win32(c)
            out += _flatten(chosen, top)
            if top:
                cond = _t(c.child_by_field_name("name")) + _t(c.child_by_field_name("condition"))
                if "_WIN32" not in cond and "_MSC_VER" not in cond:
                    out += _flatten([x for x in _alternatives(c) if x not in chosen], top)
        elif c.type in ("preproc_else", "preproc_elif"):
            continue
        else:
            out.append(c)
    return out


def _num(text: str) -> Optional[object]:
    s = text.strip()
    if s.startswith("-"):
        v = _num(s[1:])
        return -v if v is not None else None
    if not s.lower().startswith("0x"):
        s = s.rstrip("uUlLfF")
    else:
        s = s.rstrip("uUlL")
    try:
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", s):
            return int(s, 16)
        if re.fullmatch(r"0[0-7]+", s):
            return int(s, 8)
        if re.fullmatch(r"\d+", s):
            return int(s)
        if re.fullmatch(r"\d*\.\d+(e[+-]?\d+)?|\d+\.\d*(e[+-]?\d+)?|\d+e[+-]?\d+", s, re.I):
            return float(s)
    except ValueError:
        return None
    return None


def _string_value(n: "Node") -> Optional[str]:
    if n.type == "concatenated_string":
        parts = [_string_value(c) for c in n.named_children]
        return None if any(p is None for p in parts) else "".join(parts)
    if n.type != "string_literal":
        return None
    raw = _t(n)
    raw = re.sub(r'^[LuU8]*"', '', raw)[:-1] if raw.endswith('"') else raw
    try:
        return bytes(raw, "utf-8").decode("unicode_escape")
    except Exception:
        return raw


@dataclass
class Func:
    name: str
    file: str
    params: List[str]
    body: "Node"
    node: "Node"
    param_types: List[str]
    cls: Optional[str] = None
    static: bool = False


class Program:
    """Everything the analysis knows across files: functions, macros, global constants."""

    def __init__(self) -> None:
        self.funcs: Dict[str, Func] = {}
        self.macros: Dict[str, Dict[str, str]] = {}           # file -> name -> replacement text
        self.global_init: Dict[str, Tuple[str, "Node", str]] = {}  # name -> (type, value node, file)
        self.global_types: Dict[str, str] = {}
        self.global_sizes: Dict[str, Optional[int]] = {}     # sizeof of a global array or pointer (None: unknown)
        self.struct_defs: Dict[str, Tuple[Optional["Node"], str]] = {}
        self._struct_size_cache: Dict[str, Optional[Tuple[int, int]]] = {}
        self.written_globals: Set[str] = set()
        self.const_returns: Dict[str, object] = {}
        self.texts: Dict[str, bytes] = {}
        self.by_name: Dict[str, List[Func]] = {}
        self.methods: Dict[str, Func] = {}
        self.classes: Set[str] = set()
        self.unions: Set[str] = set()
        self.contracts = Contracts()
        self.header_names: Set[str] = set()
        self.field_targets: Dict[str, Set[str]] = defaultdict(set)   # struct field -> functions stored in it

    def resolve(self, name: str, file: str) -> Optional["Func"]:
        """The definition a plain call reaches: the one in the calling file first (static functions repeat across files)."""
        cands = [f for f in self.by_name.get(name, []) if f.cls is None]
        if not cands:
            return None
        same = [f for f in cands if f.file == file]
        if same:
            return same[0]
        return cands[0] if len(cands) == 1 else None

    # ---------------------------------------------------------------- loading
    def add_file(self, rel: str, text: str) -> None:
        p = _parser()
        if p is None:
            return
        data = text.encode("utf-8", "replace")
        if len(data) > MAX_FILE_BYTES:
            return
        tree = p.parse(data)
        self.texts[rel] = data
        for ip in _descendants(tree.root_node, "initializer_pair"):        # { .read = foo_read }
            d, v = ip.child_by_field_name("designator"), ip.child_by_field_name("value")
            if d is not None and v is not None and v.type == "identifier":
                self.field_targets[_t(d).lstrip(".")].add(_t(v))
        for a in _descendants(tree.root_node, "assignment_expression"):    # ops->read = foo_read;
            l, r = a.child_by_field_name("left"), a.child_by_field_name("right")
            if l is not None and r is not None and l.type == "field_expression" and r.type in ("identifier", "pointer_expression"):
                nm = _t(r).lstrip("&").strip()
                if re.match(r"^[A-Za-z_]\w*$", nm):
                    self.field_targets[_t(l.child_by_field_name("field"))].add(nm)
        if rel.lower().endswith(_HEADER_EXT):
            self.header_names.update(m.decode() for m in re.findall(rb"\b([A-Za-z_]\w*)\s*\(", data))
        macros = self.macros.setdefault(rel, {})
        self._walk_top(tree.root_node, rel, macros)
        for kind in ("struct_specifier", "union_specifier"):          # struct layouts, for sizeof(struct x)
            for sn in _descendants(tree.root_node, kind):
                body, nm = sn.child_by_field_name("body"), sn.child_by_field_name("name")
                if body is None:
                    continue
                names = [_t(nm)] if nm is not None else []
                par = sn.parent
                if par is not None and par.type == "type_definition":
                    names += [_t(d) for d in par.named_children if d.type == "type_identifier" and d != sn]
                for x in names:
                    key = x
                    if key in self.struct_defs and self.struct_defs[key][0] is not body:
                        self.struct_defs[key] = (None, kind)             # defined twice: size unknown
                    else:
                        self.struct_defs[key] = (body, kind)

    def _walk_top(self, node: "Node", rel: str, macros: Dict[str, str]) -> None:
        for c in _flatten(node.named_children, top=True):
            if c.type == "preproc_def":
                name, val = _t(c.child_by_field_name("name")), _t(c.child_by_field_name("value")).strip()
                if name:
                    if name in macros and macros[name] != val:
                        macros[name] = _AMBIGUOUS
                    elif name not in macros:
                        macros[name] = val
            elif c.type == "function_definition":
                self._add_func(c, rel)
            elif c.type in ("namespace_definition", "linkage_specification", "declaration_list"):
                body = c.child_by_field_name("body") or c
                self._walk_top(body, rel, macros)
            elif c.type == "ERROR":                              # a parse error must not hide the definitions in it
                self._walk_top(c, rel, macros)
            elif c.type in ("class_specifier", "struct_specifier"):
                body = c.child_by_field_name("body")
                if body is not None:
                    self._walk_top(body, rel, macros)
            elif c.type == "declaration":
                self._add_global(c, rel)
            elif c.type == "type_definition" and _t(c.child_by_field_name("type")).startswith("union"):
                for d in c.named_children:
                    if d.type == "type_identifier":
                        self.unions.add(_t(d))
            elif c.type == "template_declaration":
                for d in c.named_children:
                    if d.type == "function_definition":
                        self._add_func(d, rel)

    def _add_func(self, n: "Node", rel: str) -> None:
        decl = n.child_by_field_name("declarator")
        while decl is not None and decl.type in ("pointer_declarator", "reference_declarator"):
            decl = decl.child_by_field_name("declarator")
        if decl is None or decl.type != "function_declarator":
            return
        name_node = decl.child_by_field_name("declarator")
        name = _t(name_node).split("::")[-1]
        params, types = [], []
        plist = decl.child_by_field_name("parameters")
        for prm in (plist.named_children if plist is not None else []):
            if prm.type not in ("parameter_declaration", "optional_parameter_declaration"):
                continue
            d = prm.child_by_field_name("declarator")
            ptr = 0
            ref = False
            while d is not None and d.type in ("pointer_declarator", "reference_declarator", "array_declarator"):
                if d.type == "reference_declarator":
                    ref = True
                    d = d.named_children[0] if d.named_children else None
                    continue
                ptr += 1
                d = d.child_by_field_name("declarator")
            params.append(_t(d) if d is not None else "")
            types.append(_t(prm.child_by_field_name("type")) + " *" * ptr + (" &" if ref else ""))
        body = n.child_by_field_name("body")
        if body is None or not name:
            return
        fn = Func(name, rel, params, body, n, types,
                  static=any(c.type == "storage_class_specifier" and _t(c) == "static" for c in n.children))
        self.funcs.setdefault(name, fn)
        self.funcs[f"{name}@{rel}:{n.start_point[0]}"] = fn
        self.by_name.setdefault(name, []).append(fn)
        parts = _t(name_node).split("::")
        if len(parts) >= 2:
            cls = parts[-2]
            fn.cls = cls
            self.classes.add(cls)
            self.methods[f"{cls}::{name}"] = fn
        rets = [r for r in _descendants(body, "return_statement")]
        if rets and len(_statements(body)) <= 2:
            vals = {_t(r.named_children[0]) if r.named_children else "" for r in rets}
            if len(vals) == 1:
                v = _num(next(iter(vals)))
                if v is not None:
                    self.const_returns[name] = v

    def _add_global(self, n: "Node", rel: str) -> None:
        typ = _t(n.child_by_field_name("type"))

        def note_size(decl: "Node", name: str, value: Optional["Node"]) -> None:
            if decl.type == "pointer_declarator":
                self.global_sizes[name] = 8
            elif decl.type == "array_declarator":
                elem = _sizeof_type(typ)
                inner = decl.child_by_field_name("declarator")
                size = decl.child_by_field_name("size")
                count = _num(_t(size)) if size is not None else None
                if count is None and size is None and value is not None:
                    if value.type == "initializer_list" and inner is not None and inner.type == "identifier":
                        count = len(value.named_children)
                    elif value.type in ("string_literal", "concatenated_string"):
                        sv = _string_value(value)
                        count = len(sv) + 1 if sv is not None else None
                self.global_sizes[name] = count * elem if count is not None and elem and \
                    inner is not None and inner.type == "identifier" else None

        for d in n.named_children:
            if d.type == "init_declarator":
                nm = d.child_by_field_name("declarator")
                top = nm
                while nm is not None and nm.type in ("pointer_declarator", "array_declarator"):
                    nm = nm.child_by_field_name("declarator")
                if nm is not None and nm.type == "identifier":
                    self.global_init[_t(nm)] = (typ, d.child_by_field_name("value"), rel)
                    self.global_types[_t(nm)] = typ
                    note_size(top, _t(nm), d.child_by_field_name("value"))
            elif d.type in ("identifier", "pointer_declarator", "array_declarator"):
                nm = d
                while nm is not None and nm.type in ("pointer_declarator", "array_declarator"):
                    nm = nm.child_by_field_name("declarator")
                if nm is not None and nm.type == "identifier":
                    self.global_types[_t(nm)] = typ
                    note_size(d, _t(nm), None)

    def sizeof(self, typ: str) -> Optional[int]:
        """sizeof a type name: primitives, pointers, and structs/unions defined in the analysed files."""
        r = self._layout(typ)
        return r[0] if r else None

    def _layout(self, typ: str, seen: FrozenSet[str] = frozenset()) -> Optional[Tuple[int, int]]:
        """(size, alignment) of a type, or None when unknown."""
        t = re.sub(r"\b(const|volatile|signed|static|register)\b", "", typ).strip()
        t = re.sub(r"\s+", " ", t)
        if t.endswith("*"):
            return (8, 8)
        prim = _sizeof_type(t)
        if prim is not None:
            return (prim, min(prim, 8))
        name = re.sub(r"^(struct|union) ", "", t)
        if name in seen or name not in self.struct_defs:
            return None
        if name in self._struct_size_cache:
            return self._struct_size_cache[name]
        body, kind = self.struct_defs[name]
        out: Optional[Tuple[int, int]] = None
        if body is not None:
            size, align, ok = 0, 1, True
            for fd in body.named_children:
                if fd.type == "comment":
                    continue
                if fd.type != "field_declaration":
                    ok = False
                    break
                ft = _t(fd.child_by_field_name("type"))
                decls = [d for d in fd.named_children if d.type in ("field_identifier", "pointer_declarator",
                                                                     "array_declarator")]
                if not decls or any(c.type == "bitfield_clause" for c in fd.named_children):
                    ok = False
                    break
                for d in decls:
                    count, cur = 1, d
                    while cur is not None and cur.type == "array_declarator":
                        n = _num(_t(cur.child_by_field_name("size"))) if cur.child_by_field_name("size") is not None else None
                        if not isinstance(n, int):
                            ok = False
                            break
                        count *= n
                        cur = cur.child_by_field_name("declarator")
                    if not ok:
                        break
                    lay = (8, 8) if cur is not None and cur.type == "pointer_declarator" else \
                        self._layout(ft, seen | {name})
                    if lay is None:
                        ok = False
                        break
                    fsz, fal = lay[0] * count, lay[1]
                    align = max(align, fal)
                    if kind == "union_specifier":
                        size = max(size, fsz)
                    else:
                        size = (size + fal - 1) // fal * fal + fsz
                if not ok:
                    break
            if ok and size:
                out = ((size + align - 1) // align * align, align)
        self._struct_size_cache[name] = out
        return out

    def null_checked_by_callers(self, name: str) -> bool:
        """Whether the program treats NULL from ``name`` as a real outcome: at least half of the call sites that use the
        result check it for NULL, or there are fewer than two such sites (belief inferred from the code, as in "bugs as deviant behaviour"). A function that
        returns NULL only for arguments its callers never pass (jq jvp_array_read(a, i) for i out of range) is then
        not reported at every unchecked use."""
        cache = self.__dict__.setdefault("_null_belief", {})
        if name in cache:
            return cache[name]
        n = re.escape(name)
        checked = used = 0
        chk = r"(?:if\s*\(\s*!?\s*{v}\s*[)&|]|{v}\s*[!=]=\s*(?:NULL|0|nullptr)\b|(?:NULL|nullptr)\s*[!=]=\s*{v}\b|" \
              r"assert\s*\(\s*{v}\b|!\s*{v}\b|\b{v}\s*\?|\b{v}\s*(?:&&|\|\|)|;\s*{v}\s*;)"
        # decoded once per program, and files that never mention the name are skipped (the pattern needs the name
        # itself), so a large program no longer decodes and searches every file for every function (FreeRDP: hours)
        decoded = self.__dict__.get("_decoded_texts")
        if decoded is None or len(decoded) != len(self.texts):
            decoded = self.__dict__["_decoded_texts"] = [d.decode("utf-8", "replace") for d in self.texts.values()]
        for text in decoded:
            if name not in text:
                continue
            for m in re.finditer(r"(?:(\b[A-Za-z_][\w.>-]*)\s*=\s*(?:\([^()]*\)\s*)?|(\breturn\s+)|([(,!*&|]\s*))" + n + r"\s*\(", text):
                if m.group(2):
                    continue                                   # forwarded to the caller's caller
                if m.group(3) and m.group(3).strip() == "*":
                    line_start = text.rfind("\n", 0, m.start()) + 1
                    if re.fullmatch(r"\s*[A-Za-z_][\w \t]*", text[line_start:m.start()]):
                        continue                               # `struct node *find(`: the declaration itself
                used += 1
                after = text[m.end():m.end() + 400]
                if m.group(1):
                    v = re.escape(m.group(1).split("->")[-1].split(".")[-1])
                    if re.search(chk.format(v=v), after):
                        checked += 1
                else:
                    tail = text[max(0, m.start() - 12):m.end()]
                    close = after.split(")", 1)[1][:16] if ")" in after else ""
                    if re.search(r"(?:if|while)\s*\(\s*!?\s*$", tail[:-len(name) - 1].rstrip("( ") + "(") or \
                            re.match(r"\s*[!=]=\s*(?:NULL|0|nullptr)\b", close) or re.search(r"(?:if|while)\s*\(\s*!?\s*" + n, tail):
                        checked += 1
        cache[name] = used < 2 or checked * 2 >= used          # one call site is no evidence either way
        return cache[name]

    def finish(self) -> None:
        """Globals assigned anywhere inside a function are not constants; note which functions are called."""
        self.called: Set[str] = set()
        self.callees: Dict[int, List[Func]] = {}
        seen_bodies: Set[int] = set()
        for f in self.funcs.values():
            if id(f.body) in seen_bodies:
                continue
            seen_bodies.add(id(f.body))
            for c in _descendants(f.body, "call_expression"):
                fn = c.child_by_field_name("function")
                if fn is not None:
                    callee = _t(fn.child_by_field_name("field") if fn.type == "field_expression" else fn).split("::")[-1]
                    self.called.add(callee)
                    tgt = self.resolve(callee, f.file) if fn.type != "field_expression" else None
                    tgts = [tgt] if tgt is not None else [self.resolve(x, f.file) for x in self.field_targets.get(callee, ())]
                    for t in tgts:
                        if t is not None:
                            self.callees.setdefault(id(f.node), []).append(t)
                    if callee in self.contracts.callback_apis:          # a callback registered with an input API
                        a = c.child_by_field_name("arguments")
                        self.contracts.note_call(callee, [_t(x) for x in (a.named_children if a is not None else [])],
                                                 self.by_name)
            for idn in _descendants(f.body, "identifier"):          # function pointers: a name used as a value
                if _t(idn) in self.by_name:
                    self.called.add(_t(idn))
            for a in _descendants(f.body, "assignment_expression"):
                left = a.child_by_field_name("left")
                if left is not None and left.type == "identifier":
                    self.written_globals.add(_t(left))
            for u in _descendants(f.body, "update_expression"):
                arg = u.child_by_field_name("argument")
                if arg is not None and arg.type == "identifier":
                    self.written_globals.add(_t(arg))
        # functions that never return: their body ends every run in exit()/abort() or another such function
        self.noreturn: Set[str] = set()
        changed = True
        while changed:
            changed = False
            for f in self.funcs.values():
                if f.name in self.noreturn or f.body is None:
                    continue
                for stmt in f.body.named_children:
                    c = stmt.named_children[0] if stmt.type == "expression_statement" and stmt.named_children else None
                    if c is not None and c.type == "call_expression":
                        nm = _t(c.child_by_field_name("function")).split("::")[-1]
                        if nm in _NORETURN or nm in self.noreturn:
                            self.noreturn.add(f.name)
                            changed = True
                            break


_NORETURN = {"exit", "abort", "_exit", "_Exit", "ExitProcess", "longjmp", "siglongjmp", "__assert_fail", "quick_exit",
             "pthread_exit", "errx", "verrx"}


def _descendants(n: "Node", typ: str) -> List["Node"]:
    out, stack = [], [n]
    while stack:
        x = stack.pop()
        if x.type == typ:
            out.append(x)
        stack.extend(x.children)
    return out


def _statements(body: "Node") -> List["Node"]:
    return [c for c in body.named_children if c.type != "comment"]


# ------------------------------------------------------------------------------------------------ the interpreter
class _Exit(Exception):
    pass


class Analyzer:
    def __init__(self, prog: Program):
        self.prog = prog
        self.findings: Dict[Tuple[str, int, str], Finding] = {}
        self.steps = 0
        self.total_steps = 0
        self._loop_nest = 0
        self.call_sites: List[str] = []
        self.max_total_steps = _env_num("CODEGHOST_C_MAX_TOTAL_STEPS", 0) or float("inf")
        self.obj_seq = 0
        self.dtors: List[List[Val]] = []
        self.truncated = False
        self.max_depth, self.max_steps = MAX_DEPTH, MAX_STEPS
        self.frames: List[int] = [0]
        self.ret_states: List[List[State]] = []
        self.contract_evidence: Dict[str, str] = {}
        self.probe: Optional[str] = None                     # function analysed on its own (its summary is being built)
        self.summaries: Dict[str, Dict[int, Set[Tuple[str, int, str, str]]]] = {}   # function -> param -> sinks
        self.unresolved_calls = 0
        self._quiet = False
        self.func_stack: List[Func] = []
        self.frame_seq = 0
        self.goto_stack: List[Tuple[Set[str], Dict[str, "State"]]] = []

    # ---------------------------------------------------------------- reporting
    def report(self, file: str, node: "Node", rule: str, detail: str = "", conf: Optional[str] = None) -> None:
        if self._quiet:
            return
        self.report_at(file, node.start_point[0] + 1, rule, detail, conf_cap=conf)

    def report_at(self, file: str, line: int, rule: str, detail: str = "", conf_cap: Optional[str] = None) -> None:
        key = (file, line, rule)
        src, _LAST_SRC[0] = _LAST_SRC[0], EMPTY
        ext = [l for l in src if l.startswith("S") and not l.startswith("Sa")]
        if self.probe is not None and rule in _TAINTED_RULES and ext and all(l.startswith("Sp") for l in ext):
            # analysing a function on its own: a parameter reaches this sink; keep it as the function's summary
            for l in ext:
                self.summaries.setdefault(self.probe, {}).setdefault(int(l[2:]), set()).add(
                    (file, line, rule, detail.split(" Reached through")[0].split(" Input reaches it through")[0]))
            return
        rank = {"high": 2, "medium": 1, "low": 0}
        if key in self.findings and rule in _TAINTED_RULES and conf_cap is None and \
                rank[confidence_of(src)] > rank[self.findings[key].confidence] and not self.unresolved_calls:
            del self.findings[key]                         # a direct path beats a summary or a contract
        if key not in self.findings:
            sev, msg = RULES[rule]
            conf = confidence_of(src) if rule in _TAINTED_RULES else "high"
            notes = []
            if conf != "high":
                ev = sorted({self.contract_evidence.get(l, "") for l in src if l[:2] in ("Sm", "Sl")} - {""})
                notes.append(f"Input from an API contract ({conf} confidence): {'; '.join(ev[:2])}.")
            if self.unresolved_calls:
                conf = {"high": "medium", "medium": "low", "low": "low"}[conf]
                notes.append("Call graph incomplete on this path (an indirect call could not be resolved).")
            if self.call_sites:                              # where the analysis came from: the calls leading here
                detail = (detail + " " if detail else "") + "Reached through the call at " + \
                    " <- ".join(reversed(self.call_sites[-4:])) + "."
            if conf_cap == "medium" and conf == "high":
                conf = "medium"
            elif conf_cap == "low":
                conf = "low"
            detail = " ".join([detail] + notes).strip()
            self.findings[key] = Finding(file, line, rule, msg + (" " + detail if detail else ""), conf)

    # ---------------------------------------------------------------- entry
    def analyze_all(self, budget_s: float = TIME_BUDGET_S) -> List[Finding]:
        seen: Set[int] = set()
        started = time.monotonic()
        for f in self._root_order():
            if id(f.node) in seen:
                continue
            if time.monotonic() - started > budget_s or self.total_steps > self.max_total_steps:
                self.truncated = True
                break
            seen.add(id(f.node))
            self.steps = 0
            entry = f.name not in self.prog.called or f.name == "main"
            contract = self.prog.contracts.for_function(f, entry, f.name in self.prog.header_names)
            if contract:
                entry = True                                 # a callback with untrusted inputs: analysed in full
            self.max_depth, self.max_steps = (MAX_DEPTH, MAX_STEPS) if entry else (1, MAX_STEPS // 8)
            self.cur_file_stack, self.ret_stack, self.dtors, self._active, self.call_sites = [], [], [], set(), []
            self.unresolved_calls = 0
            self.frames, self.func_stack, self.goto_stack, self.ret_states = [0], [], [], []
            self.probe = None if entry else _fkey(f)
            st = State()
            st.globals = {}
            args = []
            fline = f.node.start_point[0] + 1
            for i, (p, typ) in enumerate(zip(f.params, f.param_types)):
                c = contract.get(i)
                if f.name == "main" and i == 1:              # argv
                    oid = self._new_obj(st, None, 8, labels=frozenset({f"Sa{fline}"}), line=0)
                    args.append(Val(obj=oid, labels=frozenset({f"Sa{fline}"})))
                elif c is not None:
                    lab = contract_label(c.confidence, fline)
                    self.contract_evidence[lab] = f"{c.evidence} ({f.name}, parameter {p or i})"
                    if c.kind in ("untrusted_buffer", "untrusted_string"):
                        oid = self._new_obj(st, None, 1, labels=frozenset({lab}), line=fline)
                        st.objs[oid].lazy = True
                        args.append(Val(obj=oid, off=0, labels=frozenset({f"P{i}"})))
                    else:
                        v = Val(labels=frozenset({f"P{i}", lab}))
                        args.append(self._typed(v, typ, typ.count("*")))
                elif self.probe is not None:                 # summary probe: which sinks can this parameter reach
                    args.append(Val(labels=frozenset({f"P{i}", f"Sp{i}"})))
                else:
                    args.append(Val(labels=frozenset({f"P{i}"})))
            try:
                self.call_func(f, args, st, depth=0)
            except (_Exit, RecursionError):
                continue
        return sorted(self.findings.values(), key=lambda x: (x.file, x.line, x.rule))

    def _root_order(self) -> List[Func]:
        """Functions that are called come first, callees before callers (their summaries are ready when a caller cannot
        follow a call: too deep, too long, or recursive); entry points come last."""
        funcs, seen_ids = [], set()
        for f in self.prog.funcs.values():
            if id(f.node) not in seen_ids:
                seen_ids.add(id(f.node))
                funcs.append(f)
        order: List[Func] = []
        state: Dict[int, int] = {}
        for root in funcs:
            if id(root.node) in state:
                continue
            stack = [(root, iter(self.prog.callees.get(id(root.node), ())))]
            state[id(root.node)] = 1
            while stack:
                node, it = stack[-1]
                nxt = next(it, None)
                if nxt is None:
                    stack.pop()
                    state[id(node.node)] = 2
                    order.append(node)
                    continue
                if id(nxt.node) not in state:                # recursion (state 1) is cut here: one pass for a cycle
                    state[id(nxt.node)] = 1
                    stack.append((nxt, iter(self.prog.callees.get(id(nxt.node), ()))))
        called = [f for f in order if f.name in self.prog.called and f.name != "main"]
        return called + [f for f in order if not (f.name in self.prog.called and f.name != "main")]

    def apply_summary(self, n: "Node", f: Func, args: List[Val], st: State, why: str) -> None:
        """A call that is not followed: report the sinks of the callee that its tainted arguments reach (call summary)."""
        summ = self.summaries.get(_fkey(f))
        if not summ:
            return
        line = n.start_point[0] + 1
        for i, sinks in list(summ.items()):        # reports below can add to this summary (sqlite: probe of a caller)
            if i >= len(args):
                continue
            a = args[i]
            labs = frozenset(l for l in (a.labels | self.content(a, st)) if l.startswith("S") and not l.startswith("Sa"))
            if not labs or a.lo_ok and a.hi is not None:
                continue
            for file, sline, rule, detail in sorted(sinks):
                _LAST_SRC[0] = labs
                self.report_at(file, sline, rule, (detail + " " if detail else "") +
                               f"Input reaches it through the call at {self.file}:{line} ({why}; call summary of {f.name}()).",
                               conf_cap="medium")

    def _new_obj(self, st: State, size: Optional[int], elem: int, labels: FrozenSet[str] = EMPTY, heap: bool = False,
                 line: int = 0, strlen: Optional[int] = None) -> str:
        self.obj_seq += 1
        oid = f"o{self.obj_seq}"
        st.objs[oid] = Obj(size=size, elem=elem, labels=labels, heap=heap, line=line, strlen=strlen)
        return oid

    def call_func(self, f: Func, args: List[Val], st: State, depth: int, this: Optional[Val] = None) -> Val:
        saved_vars = st.vars
        st.vars = {}
        if this is not None:
            st.vars["this"] = this
        elif f.cls is not None:
            st.vars["this"] = Val(obj=self._new_obj(st, None, 1), off=0, func=f"class:{f.cls}")
        for p, a in zip(f.params, args):
            if p:
                st.vars[p] = a
        self.cur_file_stack.append(f.file) if hasattr(self, "cur_file_stack") else setattr(self, "cur_file_stack", [f.file])
        self.ret_stack = getattr(self, "ret_stack", [])
        self.ret_stack.append([])
        self.dtors.append([])
        self.frame_seq += 1
        self.frames.append(self.frame_seq)
        self.func_stack.append(f)
        saved_gotos, self.goto_stack = self.goto_stack, []
        self.ret_states.append([])
        # caller variables whose address was taken: a write through the pointer inside the call updates them
        addr_before = {k[2:]: (v.obj, st.objs[v.obj].fields.get("*")) for k, v in saved_vars.items()
                       if k.startswith("\0&") and v.obj in st.objs}
        try:
            self.block(f.body, st, depth)
        except _Return:
            pass
        earlier = self.ret_states.pop() if self.ret_states else []
        for other in earlier:                              # paths that returned before an error label ran
            self._assign_state(st, _merge(st, other))
        for obj in self.dtors.pop():
            self.destroy(obj, st, depth)
        self.frames.pop()
        self.func_stack.pop()
        self.goto_stack = saved_gotos
        rets = self.ret_stack.pop()
        self.cur_file_stack.pop()
        self.last_params = {p: st.vars.get(p) for p in f.params if p}
        st.vars = saved_vars
        for name, (oid, before) in addr_before.items():
            w = st.objs[oid].fields.get("*") if oid in st.objs else None
            if w is not None and w is not before and st.vars.get("\0&" + name, UNKNOWN).obj == oid:
                st.vars[name] = replace(w, lo_ok=True) if w.labels and "\0u" + name in st.vars else w
        if not rets:
            return UNKNOWN
        out = rets[0]
        for r in rets[1:]:
            out = _merge_val(out, r)
        nulls = [r for r in rets if r.const == 0 and r.obj is None and not r.alts and not r.labels]
        ptrs = [r for r in rets if not (r.const == 0 and r.obj is None and not r.alts and not r.labels)]
        if nulls and ptrs and _t(f.node.child_by_field_name("declarator")).lstrip().startswith("*") and \
                self.prog.null_checked_by_callers(f.name):
            out = ptrs[0]                                   # a function that returns NULL on some path
            for r in ptrs[1:]:
                out = _merge_val(out, r)
            out = replace(out, null=out.null or -(f.node.start_point[0] + 1))
        return out

    def _cur_func_decl(self) -> Optional["Node"]:
        return self.func_stack[-1].node.child_by_field_name("declarator") if self.func_stack else None

    @property
    def file(self) -> str:
        return self.cur_file_stack[-1]

    # ---------------------------------------------------------------- statements
    def block(self, node: "Node", st: State, depth: int) -> str:
        """Run a statement; returns "normal", "break", "continue" or "goto:<label>"."""
        self.steps += 1
        self.total_steps += 1
        _LAST_SRC[0] = EMPTY
        if self.steps > self.max_steps:
            raise _Exit()
        t = node.type
        if t in ("compound_statement", "translation_unit", "declaration_list"):
            kids = _flatten(node.named_children)
            labels = {_t(c.child_by_field_name("label")): k for k, c in enumerate(kids) if c.type == "labeled_statement"}
            if not labels:
                i = 0
                while i < len(kids):
                    r = self.block(kids[i], st, depth)
                    if r != "normal":
                        return r
                    i += 1
                return "normal"
            # error paths: a `goto out;` taken inside a branch carries its state to the label, and the code at the label
            # also runs after the straight path returned (cleanup code is analysed with the state of each jump)
            pend: Dict[str, State] = {}
            gstack = self.goto_stack
            gstack.append((set(labels), pend))
            try:
                i, jumps = 0, 0
                while i < len(kids):
                    c = kids[i]
                    if c.type == "labeled_statement":
                        lb = _t(c.child_by_field_name("label"))
                        if lb in pend:
                            self._assign_state(st, _merge(st, pend.pop(lb)))
                    try:
                        r = self.block(c, st, depth)
                    except _Return:
                        ahead = [labels[lb] for lb in pend if labels[lb] > i]
                        if not ahead:
                            raise
                        if self.ret_states:                    # this path returned: the caller sees it too
                            self.ret_states[-1].append(st.copy())
                        i = min(ahead)
                        lb = _t(kids[i].child_by_field_name("label"))
                        self._assign_state(st, pend.pop(lb))
                        r = self.block(kids[i], st, depth)
                    if r.startswith("goto:"):
                        label = r[5:]
                        j = labels.get(label)
                        if j is None:
                            return r
                        jumps += 1
                        if j <= i and jumps > 2:                    # a backward jump (retry loop): twice is enough
                            return "normal"
                        if label in pend:
                            self._assign_state(st, _merge(st, pend.pop(label)))
                        i = j
                        if kids[i].type == "labeled_statement":   # run the labelled statement without re-merging
                            r = self.block(kids[i], st, depth)
                            if r.startswith("goto:"):
                                return r if r[5:] not in labels else "normal"
                            if r != "normal":
                                return r
                            i += 1
                        continue
                    if r != "normal":
                        return r
                    i += 1
                return "normal"
            finally:
                gstack.pop()
        if t in ("preproc_ifdef", "preproc_if"):
            for c in _flatten([node]):
                r = self.block(c, st, depth)
                if r != "normal":
                    return r
            return "normal"
        if t == "declaration":
            self.declaration(node, st, depth)
            return "normal"
        if t == "expression_statement":
            for c in node.named_children:
                self.expr(c, st, depth)
            return "normal"
        if t == "if_statement":
            return self.if_stmt(node, st, depth)
        if t in ("while_statement", "do_statement", "for_statement", "for_range_loop"):
            return self.loop(node, st, depth)
        if t == "switch_statement":
            return self.switch(node, st, depth)
        if t == "return_statement":
            v = self.expr(node.named_children[0], st, depth) if node.named_children else UNKNOWN
            o = st.objs.get(v.obj) if v.obj is not None else None
            if o is not None and o.frame and o.frame == self.frames[-1] and not o.heap and \
                    _t(self._cur_func_decl()).lstrip().startswith(("*", "&")):
                self.report(self.file, node, "C_FLOW_RETURN_LOCAL", f"Returns a pointer to the local declared at line {o.line}.")
            self.ret_stack[-1].append(v)
            raise _Return(st)
        if t == "break_statement":
            return "break"
        if t == "continue_statement":
            return "continue"
        if t == "goto_statement":
            return "goto:" + _t(node.child_by_field_name("label"))
        if t == "labeled_statement":
            inner = [c for c in node.named_children if c.type != "statement_identifier"]
            for c in inner:
                r = self.block(c, st, depth)
                if r != "normal":
                    return r
            return "normal"
        if t == "try_statement":
            body = node.child_by_field_name("body")
            r = self.block(body, st, depth) if body is not None else "normal"
            return r
        if t == "throw_statement":
            raise _Return(st)
        return "normal"

    def if_stmt(self, node: "Node", st: State, depth: int) -> str:
        cond = node.child_by_field_name("condition")
        cnode = cond.child_by_field_name("value") if cond is not None and cond.type == "condition_clause" else cond
        if cnode is not None and cnode.type == "parenthesized_expression" and cnode.named_children:
            cnode = cnode.named_children[0]
        cons, alt = node.child_by_field_name("consequence"), node.child_by_field_name("alternative")
        if alt is not None and alt.type == "else_clause":
            alt = alt.named_children[0] if alt.named_children else None
        v = self.const_eval(cnode, st)
        self.expr(cnode, st, depth)
        if v is not None:
            if v:
                return self.block(cons, st, depth)
            return self.block(alt, st, depth) if alt is not None else "normal"
        a, b = st.copy(), st.copy()
        self.apply_guard(cnode, a, True)
        self.apply_guard(cnode, b, False)
        ra = self._run_branch(cons, a, depth)
        rb = self._run_branch(alt, b, depth) if alt is not None else "normal"
        if ra.startswith("goto:") and self._stash_goto(ra[5:], a):
            ra = "return"
        if rb.startswith("goto:") and self._stash_goto(rb[5:], b):
            rb = "return"
        a_out, b_out = ra in ("return",), rb in ("return",)
        if a_out and b_out:
            raise _Return(st)
        if a_out or ra in ("break", "continue") and rb == "normal":
            self._assign_state(st, b)
            return rb if not a_out else rb
        if b_out or rb in ("break", "continue") and ra == "normal":
            self._assign_state(st, a)
            return ra
        self._assign_state(st, _merge(a, b))
        return ra if ra == rb else "normal"

    def _stash_goto(self, label: str, st: State) -> bool:
        """Keep the state of a `goto label` for when the label is reached (False: no enclosing block has that label)."""
        for labels, pend in reversed(self.goto_stack):
            if label in labels:
                pend[label] = _merge(pend[label], st) if label in pend else st
                return True
        return False

    def _run_branch(self, node: Optional["Node"], st: State, depth: int) -> str:
        if node is None:
            return "normal"
        try:
            return self.block(node, st, depth)
        except _Return:
            return "return"

    @staticmethod
    def _assign_state(dst: State, src: State) -> None:
        dst.vars, dst.objs = src.vars, src.objs

    def loop(self, node: "Node", st: State, depth: int) -> str:
        body = node.child_by_field_name("body")
        if node.type == "for_statement":
            init = node.child_by_field_name("initializer")
            if init is not None:
                (self.declaration if init.type == "declaration" else self.expr)(init, st, depth)
            cond, upd = node.child_by_field_name("condition"), node.child_by_field_name("update")
            rng = self._loop_range(init, cond, upd, st)
            if rng is not None:
                var, lo, hi = rng
                if hi < lo:
                    return "normal"
                if hi == lo:                                   # for (i = 0; i < 1; i++): runs once
                    st.vars[var] = Val(const=lo)
                    r = self._run_branch(body, st, depth)
                    if r == "return":
                        raise _Return(st)
                    return "normal"
                st.vars[var] = Val(rng=(lo, hi))
            if rng is None:
                self._first_iteration(body, cond, st, depth)
            self._widen(body, st, skip=rng[0] if rng is not None else None)
            if rng is None and upd is not None:
                self._widen(upd, st)                       # for (; *p; p++): p moves too
            before = self._freed_ids(st)
            for k_it in range(2):
                if k_it == 1:
                    self._unfree_new(st, before)
                if rng is None and cond is not None and _has_side_effect(cond):
                    self.expr(cond, st, depth)                 # for (...; (n = getline(&l, ..)) != -1; ...)
                    self.apply_guard(cond, st, True)
                    r = self._run_branch(body, st, depth)
                elif rng is None and cond is not None:
                    # the body runs only while the condition holds: `for (c = head; c != NULL; c = c->next)` (openssl
                    # rand_lib.c); the state after the loop joins "not entered" and "after the body"
                    g = st.copy()
                    self.apply_guard(cond, g, True)
                    r = self._run_branch(body, g, depth)
                    if r == "return":
                        raise _Return(g)
                    if upd is not None and r != "break":         # the update runs after the body, still guarded
                        self.expr(upd, g, depth)
                        self._widen(upd, g)
                    self._assign_state(st, _merge(st, g))
                    if r == "break":
                        break
                    continue
                else:
                    r = self._run_branch(body, st, depth)
                if r == "return":
                    raise _Return(st)
                if r == "break":
                    break
                if rng is None and upd is not None:
                    self.expr(upd, st, depth)
                    self._widen(upd, st)
            if rng is not None:
                st.vars[rng[0]] = UNKNOWN if body is not None and _has_break(body) else Val(const=rng[2] + 1)
            return "normal"
        cond = node.child_by_field_name("condition")
        cnode = cond.child_by_field_name("value") if cond is not None and cond.type == "condition_clause" else cond
        if cnode is not None and cnode.type == "parenthesized_expression" and cnode.named_children:
            cnode = cnode.named_children[0]
        v = self.const_eval(cnode, st) if cnode is not None else None
        if node.type == "while_statement" and v is not None and not v:
            return "normal"
        once = node.type == "do_statement" and v is not None and not v or node.type == "while_statement" and v and \
            body is not None and _ends_with_break(body)
        if not once:
            self._first_iteration(body, cnode if node.type == "while_statement" else None, st, depth)
            self._widen(body, st)
        before = self._freed_ids(st)
        for k in range(1 if once else 2):
            if k == 1:
                self._unfree_new(st, before)
            if node.type == "while_statement" and cnode is not None and _has_side_effect(cnode):
                self.expr(cnode, st, depth)                    # while ((p = head) != NULL) / ((n = recv(..)) > 0)
                self.apply_guard(cnode, st, True)
                r = self._run_branch(body, st, depth)
            elif node.type == "while_statement" and cnode is not None and v is None:
                g = st.copy()                                   # while (p != NULL) { ... p->next ... }
                self.apply_guard(cnode, g, True)
                r = self._run_branch(body, g, depth)
                if r == "return":
                    raise _Return(g)
                self._assign_state(st, _merge(st, g))
            else:
                r = self._run_branch(body, st, depth)
            if r == "return":
                raise _Return(st)
            if r == "break" or r.startswith("goto:"):
                break
        return "normal"

    @staticmethod
    def _freed_ids(st: State) -> Set[str]:
        return {k for k, o in dict.items(st.objs) if o.freed or o.closed}

    @staticmethod
    def _unfree_new(st: State, before: Set[str]) -> None:
        """Memory released in the previous loop iteration: the next iteration usually gets new memory through a path the
        analysis may not see (a callee, a macro), so it does not start out freed (avoids reports on every loop that frees
        and refills a buffer; a pointer freed before the loop stays freed)."""
        for k, o in list(dict.items(st.objs)):
            if (o.freed or o.closed) and k not in before:
                o2 = st.objs[k]
                o2.freed = o2.closed = False

    def _first_iteration(self, body: Optional["Node"], cond: Optional["Node"], st: State, depth: int) -> None:
        """Run a loop body once with the values the loop starts with (before widening forgets them), so a check that
        fails on the very first iteration is reported. The resulting state is dropped; at most two loops deep."""
        if body is None or self._loop_nest >= 2:
            return
        first = st.copy()
        if cond is not None:
            if _has_side_effect(cond):
                self.expr(cond, first, depth)
            self.apply_guard(cond, first, True)
        self._loop_nest += 1
        try:
            self._run_branch(body, first, depth)
        finally:
            self._loop_nest -= 1

    def _widen(self, body: Optional["Node"], st: State, skip: Optional[str] = None) -> None:
        """Values a loop body changes are not known constants at the top of an iteration."""
        if body is None:
            return
        names: Set[str] = set()
        for a in _descendants(body, "assignment_expression"):
            left = a.child_by_field_name("left")
            if left is not None and left.type == "identifier":
                names.add(_t(left))
        for u in _descendants(body, "update_expression"):
            arg = u.child_by_field_name("argument")
            if arg is not None and arg.type == "identifier":
                names.add(_t(arg))
        stepped: Set[str] = set()
        for u in _descendants(body, "update_expression"):
            arg = u.child_by_field_name("argument")
            if arg is not None and arg.type == "identifier":
                stepped.add(_t(arg))
        for a in _descendants(body, "assignment_expression"):
            left = a.child_by_field_name("left")
            if left is not None and left.type == "identifier" and _t(a.child_by_field_name("operator")) in ("+=", "-="):
                stepped.add(_t(left))
        for name in names - {skip}:
            v = self._var_get(name, st)
            if v is not None:
                self._var_set(name, replace(v, const=None, rng=None, hi=None if v.labels else v.hi,
                                            off=None if v.obj is not None else v.off,
                                            moved=v.moved or v.obj is not None and name in stepped), st)

    def _loop_range(self, init, cond, upd, st: State) -> Optional[Tuple[str, int, int]]:
        if init is None or cond is None or upd is None or upd.type != "update_expression" or "++" not in _t(upd):
            return None
        var = _t(upd.child_by_field_name("argument"))
        start = None
        if init.type == "assignment_expression" and _t(init.child_by_field_name("left")) == var:
            start = self.const_eval(init.child_by_field_name("right"), st)
        elif init.type == "declaration":
            for d in init.named_children:
                if d.type == "init_declarator" and _t(d.child_by_field_name("declarator")) == var:
                    start = self.const_eval(d.child_by_field_name("value"), st)
        if not isinstance(start, int) or cond.type != "binary_expression" or _t(cond.child_by_field_name("left")) != var:
            return None
        op = _t(cond.child_by_field_name("operator"))
        bound = self.const_eval(cond.child_by_field_name("right"), st)
        if not isinstance(bound, int) or op not in ("<", "<="):
            return None
        return var, start, bound - 1 if op == "<" else bound

    def switch(self, node: "Node", st: State, depth: int) -> str:
        cond = node.child_by_field_name("condition")
        cnode = cond.child_by_field_name("value") if cond is not None and cond.type == "condition_clause" else cond
        if cnode is not None and cnode.type == "parenthesized_expression" and cnode.named_children:
            cnode = cnode.named_children[0]
        v = self.const_eval(cnode, st)
        body = node.child_by_field_name("body")
        cases = [c for c in (body.named_children if body is not None else []) if c.type == "case_statement"]
        if v is not None:
            start = next((i for i, c in enumerate(cases) if c.child_by_field_name("value") is not None
                          and self.const_eval(c.child_by_field_name("value"), st) == v), None)
            if start is None:
                start = next((i for i, c in enumerate(cases) if c.child_by_field_name("value") is None), None)
            if start is None:
                return "normal"
            for c in cases[start:]:
                for s in [x for x in c.named_children if x != c.child_by_field_name("value")]:
                    r = self.block(s, st, depth)
                    if r == "break":
                        return "normal"
                    if r != "normal":
                        return r
            return "normal"
        outs = []
        for c in cases:
            b = st.copy()
            r = "normal"
            try:
                for s in [x for x in c.named_children if x != c.child_by_field_name("value")]:
                    r = self.block(s, b, depth)
                    if r != "normal":
                        break
            except _Return:
                continue
            outs.append(b)
        if outs:
            m = outs[0]
            for b in outs[1:]:
                m = _merge(m, b)
            self._assign_state(st, m)
        return "normal"

    # ---------------------------------------------------------------- declarations
    def declaration(self, node: "Node", st: State, depth: int) -> None:
        typ = _t(node.child_by_field_name("type"))
        static = any(c.type == "storage_class_specifier" and _t(c) in ("static", "extern") for c in node.children)
        for d in node.named_children:
            if d == node.child_by_field_name("type"):
                continue
            if d.type == "function_declarator" and typ.split("<")[0] in _FILE_STREAMS:      # std::ifstream f(path);
                plist = d.child_by_field_name("parameters")
                for prm in (plist.named_children if plist is not None else []):
                    v = self.expr(prm.child_by_field_name("type") or prm, st, depth, as_name=True)
                    self.sink_path(prm, v, st)
                continue
            cls = typ.split("::")[-1]
            if d.type == "function_declarator" and cls in self.prog.classes:          # Foo obj(data);
                plist = d.child_by_field_name("parameters")
                vals = [self.expr(prm.child_by_field_name("type") or prm, st, depth, as_name=True)
                        for prm in (plist.named_children if plist is not None else [])]
                obj = Val(obj=self._new_obj(st, None, 1, line=d.start_point[0] + 1), off=0, func=f"class:{cls}")
                self.construct(cls, obj, vals, st, depth)
                st.vars[_t(d.child_by_field_name("declarator"))] = obj
                self.dtors[-1].append(obj)
                continue
            if d.type == "init_declarator":
                decl, value = d.child_by_field_name("declarator"), d.child_by_field_name("value")
            else:
                decl, value = d, None
            ptr = 0
            arr_sizes: List[Optional[int]] = []
            is_ref = False
            while decl is not None and decl.type in ("pointer_declarator", "array_declarator", "reference_declarator",
                                                       "function_declarator", "parenthesized_declarator"):
                if decl.type == "parenthesized_declarator":
                    decl = decl.named_children[0] if decl.named_children else None
                    continue
                if decl.type == "function_declarator":
                    ptr += 1
                elif decl.type == "reference_declarator":
                    is_ref = True
                    decl = decl.named_children[0] if decl.named_children else None
                    continue
                elif decl.type == "array_declarator":
                    sz = decl.child_by_field_name("size")
                    arr_sizes.append((self.const_eval(sz, st) if sz is not None else None) if sz is not None else "open")
                else:
                    ptr += 1
                decl = decl.child_by_field_name("declarator")
            if decl is None or decl.type not in ("identifier", "field_identifier"):
                if value is not None:
                    self.expr(value, st, depth)
                continue
            name = _t(decl)
            if static:
                st.vars["\0s" + name] = UNKNOWN                 # static storage: its address stays valid
            else:
                st.vars.pop("\0s" + name, None)
            esize = _SIZEOF.get(typ.replace("const ", "").strip(), None) if not ptr else 8
            if arr_sizes:                                       # char buf[100] / int a[10] = {0}
                n = 1
                open_size = arr_sizes[-1] == "open"
                for s in arr_sizes:
                    n = n * s if isinstance(s, int) and isinstance(n, int) else None
                elem = esize or 1
                strl = None
                labels = EMPTY
                init_fields: Dict[str, Val] = {}
                if value is not None:
                    sv = self.expr(value, st, depth)
                    if isinstance(sv.const, str):
                        strl = len(sv.const)
                        if n is None and open_size:
                            n = len(sv.const) + 1
                    elif sv.obj and sv.obj in st.objs:
                        strl = st.objs[sv.obj].strlen
                        labels = st.objs[sv.obj].labels
                    elif value.type == "initializer_list":
                        strl = 0
                        elems = [self.expr(c, st, depth) for c in value.named_children]
                        for e in elems:
                            labels = labels | self.content(e, st)
                        init_fields = {f"[{i}]": e for i, e in enumerate(elems)}
                if n is None and open_size and value is not None and value.type == "initializer_list":
                    n = len(value.named_children)
                oid = self._new_obj(st, n * elem if isinstance(n, int) else None, elem, labels=labels, line=d.start_point[0] + 1,
                                    strlen=strl)
                st.objs[oid].array = True
                if not static and self.func_stack:
                    st.objs[oid].frame = self.frames[-1]
                if value is not None and value.type == "initializer_list":
                    st.objs[oid].fields.update(init_fields)
                st.vars[name] = Val(obj=oid, off=0)
                continue
            if not ptr and _is_unsigned(typ):
                st.vars["\0u" + name] = UNKNOWN                  # unsigned: never below zero
            if value is None:
                if typ.split("<")[0] in _FILE_STREAMS:
                    st.vars[name] = Val(func="class:stream")
                elif cls in self.prog.classes:
                    obj = Val(obj=self._new_obj(st, None, 1, line=d.start_point[0] + 1), off=0, func=f"class:{cls}")
                    self.construct(cls, obj, [], st, depth)
                    st.vars[name] = obj
                    self.dtors[-1].append(obj)
                elif not ptr and typ.replace("union ", "") in self.prog.unions:
                    oid = self._new_obj(st, None, 1, line=d.start_point[0] + 1)
                    st.objs[oid].union = True
                    st.vars[name] = Val(obj=oid, off=0)
                elif not ptr and typ not in _SIZEOF and typ not in ("auto",):          # a struct value
                    oid = self._new_obj(st, None, 1, line=d.start_point[0] + 1)
                    st.objs[oid].kind = "value"
                    if not static and self.func_stack:
                        st.objs[oid].frame = self.frames[-1]
                    st.vars[name] = Val(obj=oid, off=0)
                else:
                    st.vars[name] = UNKNOWN
                continue
            if value.type == "initializer_list" and not ptr:
                oid = self._new_obj(st, None, 1, line=d.start_point[0] + 1)
                st.vars[name] = Val(obj=oid, off=0)
                continue
            if is_ref and value.type == "identifier":
                tgt = _t(value)
                st.vars[name] = Val(ref=st.vars[tgt].ref or tgt if tgt in st.vars else tgt)
                continue
            v = self.expr(value, st, depth)
            if ptr and isinstance(v.const, str):                # char *p = "literal"
                oid = self._new_obj(st, len(v.const) + 1, 1, line=d.start_point[0] + 1, strlen=len(v.const))
                v = Val(obj=oid, off=0)
            w = _int_width(typ) if not ptr else 0
            if w and w < 4 and _srcs(v.labels) and v.obj is None and not (v.hi is not None and v.hi < 2 ** (8 * w - 1)) and \
                    not isinstance(v.const, int):
                v = replace(v, labels=v.labels | {f"~trc{d.start_point[0] + 1}"}, hi=2 ** (8 * w) - 1 if _is_unsigned(typ) else None)
            st.vars[name] = self._typed(v, typ, ptr)

    def _typed(self, v: Val, typ: str, ptr: int) -> Val:
        if not ptr and _is_unsigned(typ) and v.labels:
            return replace(v, lo_ok=True)
        return v

    # ---------------------------------------------------------------- expressions
    def lookup(self, name: str, st: State) -> Val:
        if name in st.vars:
            v = st.vars[name]
            if v.ref is not None and v.ref != name:
                return self.lookup(v.ref, st)
            return v
        this = st.vars.get("this")
        if this is not None and this.obj in st.objs and name not in self.prog.global_types:
            o = st.objs[this.obj]
            if name in o.fields:
                return o.fields[name]
        if name in st.globals:
            return st.globals[name]
        if name in self.prog.by_name:
            return Val(func=name)
        node = self._macro_node(name)
        if node is not None:
            if node.type == "identifier" and _t(node) == name:
                return UNKNOWN
            if node.type == "identifier" and (_t(node) in _ALL_KNOWN_CALLS or _t(node) in self.prog.funcs):
                return Val(func=_t(node))
            self._macro_depth = getattr(self, "_macro_depth", 0) + 1
            try:
                if self._macro_depth > 8:
                    return UNKNOWN
                return self.expr(node, st, 0)
            finally:
                self._macro_depth -= 1
        g = self.prog.global_init.get(name)
        if g is not None and name not in self.prog.written_globals and g[1] is not None:
            c = self.const_eval(g[1], st)
            if c is not None:
                return Val(const=c)
        return UNKNOWN

    def _macro_text(self, name: str) -> Optional[str]:
        """The replacement of an object-like macro: this file's own, else one header's. A name defined differently in two
        places (other build configurations) is unknown."""
        key = (self.file, name)
        cache = self.prog.__dict__.setdefault("_macro_text_cache", {})
        if key in cache:
            return cache[key]
        macros = self.prog.macros.get(self.file, {})
        if name in macros:
            out = None if macros[name] is _AMBIGUOUS else macros[name]
        else:
            found = {m[name] for f, m in self.prog.macros.items() if name in m and f.endswith(_HEADER_EXT)}
            out = next(iter(found)) if len(found) == 1 and _AMBIGUOUS not in found else None
        cache[key] = out
        return out

    def _macro_node(self, name: str) -> Optional["Node"]:
        """An object-like macro's replacement, parsed as an expression (cached per text)."""
        text = self._macro_text(name)
        if text is None or not text.strip():
            return None
        cache = self.prog.__dict__.setdefault("_macro_cache", {})
        if text not in cache:
            tree = _parser().parse(f"int __m = {text};".encode())
            decl = tree.root_node.named_children[0] if tree.root_node.named_children else None
            init = next((c for c in decl.named_children if c.type == "init_declarator"), None) if decl is not None else None
            cache[text] = (tree, init.child_by_field_name("value") if init is not None else None)
        return cache[text][1]

    def _macro_alias(self, name: str) -> str:
        """EXECL -> execl, SYSTEM -> system: a call through an object-like macro naming a function."""
        for _ in range(4):
            v = self._macro_text(name)
            if v is None or not re.fullmatch(r"[A-Za-z_]\w*", v):
                return name
            name = v
        return name

    def const_eval(self, n: Optional["Node"], st: State, seen: Optional[Set[str]] = None) -> Optional[object]:
        if n is None:
            return None
        t = n.type
        if t == "number_literal":
            return _num(_t(n))
        if t == "char_literal":
            s = re.sub(r"^[LuU8]*'", "", _t(n))[:-1]
            try:
                return ord(bytes(s, "utf-8").decode("unicode_escape"))
            except Exception:
                return None
        if t in ("true",):
            return 1
        if t in ("false", "null", "nullptr"):
            return 0
        if t in ("string_literal", "concatenated_string"):
            return _string_value(n)
        if t == "parenthesized_expression" and n.named_children:
            return self.const_eval(n.named_children[0], st, seen)
        if t == "pointer_expression" and _t(n.child_by_field_name("operator")) == "*":
            arg = n.child_by_field_name("argument")            # *p where p = &x: the value of x (blast: *left)
            pv = self._var_get(_t(arg), st) if arg is not None and arg.type == "identifier" else None
            box = st.objs.get(pv.obj) if pv is not None and pv.obj is not None and pv.off == 0 else None
            inner = box.fields.get("*") if box is not None and pv.obj.startswith("&") else None
            return inner.const if inner is not None and not inner.labels else None
        if t == "identifier":
            name = _t(n)
            if name in st.vars:
                return st.vars[name].const
            if name in st.globals:
                return st.globals[name].const
            if name in ("NULL", "nullptr"):
                return 0
            if name in _LIMITS:
                return _LIMITS[name]
            if name in ("true", "TRUE"):
                return 1
            if name in ("false", "FALSE"):
                return 0
            if seen is None or name not in seen:
                node = self._macro_node(name)
                if node is not None:
                    return self.const_eval(node, st, (seen or set()) | {name})
            g = self.prog.global_init.get(name)
            if g is not None and name not in self.prog.written_globals and g[1] is not None and (seen is None or name not in seen):
                return self.const_eval(g[1], st, (seen or set()) | {name})
            return None
        if t == "sizeof_expression":
            ty = n.child_by_field_name("type")
            if ty is not None:
                return self.prog.sizeof(_t(ty))
            val = n.child_by_field_name("value") or (n.named_children[0] if n.named_children else None)
            if val is not None:
                inner = val.named_children[0] if val.type == "parenthesized_expression" and val.named_children else val
                if inner.type in ("identifier", "type_identifier", "primitive_type") and _t(inner) not in st.vars \
                        and _t(inner) not in self.prog.global_types and _sizeof_type(_t(inner)) is not None:
                    return _sizeof_type(_t(inner))
                if inner.type == "identifier":
                    v = st.vars.get(_t(inner))
                    if v is not None and v.obj and v.obj in st.objs and v.off == 0 and self._is_array(_t(inner), st):
                        return st.objs[v.obj].size
                    if v is None and _t(inner) in self.prog.global_sizes:
                        return self.prog.global_sizes[_t(inner)]
                    gt = self.prog.global_types.get(_t(inner))
                    return _sizeof_type(gt) if gt else (8 if v is not None and v.obj else None)
                if inner.type == "pointer_expression":
                    return None
            return None
        if t == "cast_expression":
            return self.const_eval(n.child_by_field_name("value"), st, seen)
        if t == "unary_expression":
            v = self.const_eval(n.child_by_field_name("argument"), st, seen)
            op = _t(n.child_by_field_name("operator"))
            if v is None:
                return None
            if op == "-" and isinstance(v, (int, float)):
                return -v
            if op == "!":
                return int(not v)
            if op == "~" and isinstance(v, int):
                return ~v
            return v if op == "+" else None
        if t == "binary_expression":
            op = _t(n.child_by_field_name("operator"))
            a = self.const_eval(n.child_by_field_name("left"), st, seen)
            if op == "&&" and a is not None and not a:
                return 0
            if op == "||" and a:
                return 1
            b = self.const_eval(n.child_by_field_name("right"), st, seen)
            if op == "&&" and b is not None and not b:                # x && 0 is 0 whatever x is
                return 0
            if op == "||" and b:
                return 1
            return _arith(op, a, b)
        if t == "call_expression":
            fn = _t(n.child_by_field_name("function"))
            fn = self._macro_alias(fn)
            if fn in self.prog.const_returns:
                args = n.child_by_field_name("arguments")
                if args is None or not args.named_children:
                    return self.prog.const_returns[fn]
            if fn in ("fabs", "abs", "labs", "fabsf"):
                a = n.child_by_field_name("arguments")
                if a is not None and len(a.named_children) == 1:
                    v = self.const_eval(a.named_children[0], st, seen)
                    return abs(v) if isinstance(v, (int, float)) else None
            if fn in ("strlen", "wcslen"):
                a = n.child_by_field_name("arguments")
                if a is not None and a.named_children:
                    s = self.const_eval(a.named_children[0], st, seen)
                    if isinstance(s, str):
                        return len(s)
            return None
        if t == "conditional_expression":
            c = self.const_eval(n.child_by_field_name("condition"), st, seen)
            if c is None:
                return None
            return self.const_eval(n.child_by_field_name("consequence" if c else "alternative"), st, seen)
        return None

    def _is_array(self, name: str, st: State) -> bool:
        v = st.vars.get(name)
        return v is not None and v.obj is not None and v.obj in st.objs and getattr(self, "_arrays", None) is None \
            and v.obj in self._array_objs(st)

    @staticmethod
    def _array_objs(st: State) -> Set[str]:
        return {k for k, o in st.objs.items() if not o.heap}

    def expr(self, n: Optional["Node"], st: State, depth: int, as_name: bool = False) -> Val:
        if n is None:
            return UNKNOWN
        t = n.type
        if t in ("identifier", "type_identifier", "field_identifier") or as_name and t == "type_identifier":
            return self.lookup(_t(n), st)
        if t == "qualified_identifier":
            return self.lookup(_t(n).split("::")[-1], st)
        if t in ("number_literal", "char_literal", "true", "false", "null", "nullptr"):
            return Val(const=self.const_eval(n, st))
        if t in ("string_literal", "concatenated_string"):
            return Val(const=_string_value(n))
        if t == "parenthesized_expression":
            out = UNKNOWN
            for c in n.named_children:
                out = self.expr(c, st, depth)
            return out
        if t == "comma_expression":
            self.expr(n.child_by_field_name("left"), st, depth)
            return self.expr(n.child_by_field_name("right"), st, depth)
        if t == "cast_expression":
            return self.expr(n.child_by_field_name("value"), st, depth)
        if t == "assignment_expression":
            return self.assign(n, st, depth)
        if t == "update_expression":
            arg = n.child_by_field_name("argument")
            v = self.expr(arg, st, depth)
            nv = replace(v, const=v.const + (1 if "++" in _t(n) else -1)) if isinstance(v.const, int) else replace(v, const=None, rng=None)
            if v.obj is not None and isinstance(v.off, int) and not isinstance(v.const, int):
                nv = replace(v, off=v.off + (self._elem(v, st) if "++" in _t(n) else -self._elem(v, st)))
            self.store(arg, nv, st, depth)
            prefix = n.children and n.children[0].type in ("++", "--")
            return nv if prefix else v                     # --j is the new value, j-- the old one
        if t == "binary_expression":
            return self.binary(n, st, depth)
        if t == "unary_expression":
            v = self.expr(n.child_by_field_name("argument"), st, depth)
            c = self.const_eval(n, st)
            return Val(labels=v.labels, const=c, lo_ok=v.lo_ok, hi=v.hi) if c is not None or v.labels else Val(const=c)
        if t == "pointer_expression":
            op = _t(n.child_by_field_name("operator"))
            arg = n.child_by_field_name("argument")
            if op == "&":
                while arg is not None and arg.type == "parenthesized_expression" and arg.named_children:
                    arg = arg.named_children[0]                # &(state->have) is &state->have
                if arg is not None and arg.type == "identifier":
                    name = _t(arg)
                    v = self.lookup(name, st)
                    oid = f"&{name}@{len(self.dtors)}"
                    st.vars["\0&" + name] = Val(obj=oid)
                    if oid not in st.objs:
                        st.objs[oid] = Obj(size=None, elem=8, fields={"*": v}, line=arg.start_point[0] + 1,
                                           frame=self.frames[-1] if name in st.vars and "\0s" + name not in st.vars and
                                           v.ref is None and self.func_stack else 0)
                    else:
                        st.objs[oid].fields["*"] = v
                    vo = st.objs.get(v.obj) if v.obj is not None else None
                    if vo is not None and vo.kind == "value":           # &struct: the callee sees and sets its fields
                        box = st.objs[oid]
                        box.fields = {**{k: x for k, x in box.fields.items() if k == "*"}, **vo.fields}
                    return Val(obj=oid, off=0)
                if arg is not None and arg.type == "subscript_expression":        # &buf[i]: a pointer into buf
                    base = self.expr(arg.child_by_field_name("argument"), st, depth)
                    ix = arg.child_by_field_name("indices") or arg.child_by_field_name("index")
                    if ix is not None and ix.type == "subscript_argument_list" and ix.named_children:
                        ix = ix.named_children[0]
                    iv = self.expr(ix, st, depth)
                    if base.obj is not None:
                        off = base.off + iv.const * self._elem(base, st) if isinstance(base.off, int) and isinstance(iv.const, int) else None
                        return replace(base, off=off, labels=base.labels | iv.labels)
                    return Val(labels=base.labels | iv.labels)
                if arg is not None and arg.type == "field_expression":            # &s->f: the address, not the value
                    v = self.expr(arg, st, depth)
                    return Val(labels=frozenset(l for l in v.labels if not l.startswith("~")))
                v = self.expr(arg, st, depth)                  # &*p, &f(): an address, never a known constant
                return replace(v, const=None) if v.obj is not None else Val(labels=v.labels)
            v = self.expr(arg, st, depth)
            self.check_null(n, v, arg, st, depth)
            return self.deref(v, n, st, 0)
        if t == "subscript_expression":
            base = self.expr(n.child_by_field_name("argument"), st, depth)
            idx_node = n.child_by_field_name("indices") or n.child_by_field_name("index")
            if idx_node is not None and idx_node.type == "subscript_argument_list" and idx_node.named_children:
                idx_node = idx_node.named_children[0]
            idx = self.expr(idx_node, st, depth)
            self.check_null(n, base, n.child_by_field_name("argument"), st, depth)
            self.check_index(n, base, idx, st, write=False)
            return self.deref(base, n, st, idx.const if isinstance(idx.const, int) else None)
        if t == "field_expression":
            bnode = n.child_by_field_name("argument")
            base = self.expr(bnode, st, depth)
            fld = _t(n.child_by_field_name("field"))
            if _is_arrow(n):
                self.check_null(n, base, bnode, st, depth)
                base = self.materialize(bnode, base, st, depth)
            if base.obj and base.obj in st.objs:
                o = st.objs[base.obj]
                fld = "u" if o.union else fld
                if o.freed:
                    self.report(self.file, n, "C_FLOW_USE_AFTER_FREE", "The object was freed before this field is read.")
                return o.fields.get(fld, Val(labels=o.labels))
            return Val(labels=base.labels)
        if t == "conditional_expression":
            c = self.const_eval(n.child_by_field_name("condition"), st)
            self.expr(n.child_by_field_name("condition"), st, depth)
            if c is not None:
                return self.expr(n.child_by_field_name("consequence" if c else "alternative"), st, depth)
            # each arm runs only when the condition says so: `(p == NULL) ? NULL : p->string` (openssl err.c)
            ca, cb = st.copy(), st.copy()
            self.apply_guard(n.child_by_field_name("condition"), ca, True)
            self.apply_guard(n.child_by_field_name("condition"), cb, False)
            va = self.expr(n.child_by_field_name("consequence"), ca, depth)
            vb = self.expr(n.child_by_field_name("alternative"), cb, depth)
            self._assign_state(st, _merge(ca, cb))
            return _merge_val(va, vb)
        if t == "call_expression":
            return self.call(n, st, depth)
        if t == "new_expression":
            typ = _t(n.child_by_field_name("type"))
            nd = n.child_by_field_name("declarator")
            esz = _sizeof_type(typ) or 1
            placement = n.child_by_field_name("placement")
            if placement is not None and placement.named_children:      # placement new: into the given buffer
                return self.expr(placement.named_children[0], st, depth)
            if nd is not None and nd.type == "new_declarator":
                ln = nd.child_by_field_name("length") or (nd.named_children[0] if nd.named_children else None)
                cnt = self.expr(ln, st, depth)
                self.check_alloc(n, cnt, ln, st)
                if isinstance(cnt.const, int) and (cnt.const * esz > 2 ** 31 - 1 or cnt.const < 0):
                    self.report(self.file, n, "C_ALLOC_SIZE", "The size computation overflows.")
                size = cnt.const * esz if isinstance(cnt.const, int) else None
                oid = self._new_obj(st, size, esz, heap=True, line=n.start_point[0] + 1)
                st.objs[oid].kind = "new[]"
                return Val(obj=oid, off=0)
            args = n.child_by_field_name("arguments")
            argn = [a for a in args.named_children if a.type != "comment"] if args is not None else []
            vals = [self.expr(a, st, depth) for a in argn]
            obj = Val(obj=self._new_obj(st, esz if typ in _SIZEOF else None, esz, heap=True, line=n.start_point[0] + 1), off=0)
            st.objs[obj.obj].kind = "new"
            cls = typ.split("::")[-1]
            if cls in self.prog.classes:
                obj = replace(obj, func=f"class:{cls}")
                self.construct(cls, obj, vals, st, depth)
            return obj
        if t == "delete_expression":
            arg = n.named_children[-1] if n.named_children else None
            v = self.expr(arg, st, depth)
            self.destroy(v, st, depth)
            self.free(n, v, st, how="delete[]" if any(c.type == "[" for c in n.children) else "delete", node=arg, depth=depth)
            return UNKNOWN
        if t == "initializer_list":
            out = UNKNOWN
            for c in n.named_children:
                v = self.expr(c, st, depth)
                out = Val(labels=out.labels | v.labels)
            return out
        if t == "sizeof_expression":
            return Val(const=self.const_eval(n, st))
        out = EMPTY
        for c in n.named_children:
            out |= self.expr(c, st, depth).labels
        return Val(labels=out)

    def _elem(self, v: Val, st: State) -> int:
        return st.objs[v.obj].elem if v.obj in st.objs else 1

    def binary(self, n: "Node", st: State, depth: int) -> Val:
        op = _t(n.child_by_field_name("operator"))
        a = self.expr(n.child_by_field_name("left"), st, depth)
        if op in ("&&", "||"):                                 # the right side only runs when the left allows it
            lc = a.const if a.obj is None and not a.alts else None
            if lc is not None and (op == "&&" and not lc or op == "||" and lc):
                return Val(const=0 if op == "&&" else 1)      # decided by the left side: the right side never runs
            rs = st.copy()
            self.apply_guard(n.child_by_field_name("left"), rs, op == "&&")
            b = self.expr(n.child_by_field_name("right"), rs, depth)
        else:
            b = self.expr(n.child_by_field_name("right"), st, depth)
        c = self.const_eval(n, st)
        if c is None and a.obj is None and b.obj is None:
            c = _arith(op, a.const, b.const)
        if op in ("/", "%"):
            self.check_divisor(n, b, n.child_by_field_name("right"), st)
        if op in ("+", "-") and a.obj is not None and b.obj is None:                 # pointer arithmetic
            left = n.child_by_field_name("left")
            while left is not None and left.type == "parenthesized_expression" and left.named_children:
                left = left.named_children[0]
            if left is not None and left.type == "cast_expression":
                # ((int *)s - 1): arithmetic in another element type, usually deliberate header arithmetic (dtoa's
                # Bigint behind the string); the offset in bytes is not tracked, and it is not counted as a move
                return replace(a, off=None, labels=a.labels | b.labels, moved=False)
            delta = b.const if isinstance(b.const, int) else None
            off = a.off + (delta if op == "+" else -delta) * self._elem(a, st) if isinstance(a.off, int) and delta is not None else None
            if delta is None and b.rng is not None and isinstance(a.off, int):
                off = a.off
            return replace(a, off=off, labels=a.labels | b.labels, moved=a.moved or off is None)
        if op in ("==", "!=", "<", ">", "<=", ">=", "&&", "||"):
            return Val(const=c)
        labels = a.labels | b.labels
        if op == "*" and labels and (a.labels and not a.lo_ok or b.labels and not b.lo_ok or True):
            pass
        hi = None
        ah = a.hi if a.labels else (a.const if isinstance(a.const, int) else None)
        bh = b.hi if b.labels else (b.const if isinstance(b.const, int) else None)
        if op in ("*", "+") and ah is not None and bh is not None and ah >= 0 and bh >= 0:
            hi = ah * bh if op == "*" else ah + bh
        elif op == "-" and ah is not None:
            hi = ah - b.const if isinstance(b.const, int) and b.const > 0 else ah
        elif op in ("/", ">>") and ah is not None:
            hi = ah
        elif op in ("%", "&") and isinstance(b.const, int) and b.const > 0:
            hi = b.const - 1 if op == "%" else b.const
        elif op not in ("*", "+", "<<"):
            hi = a.hi if a.labels else b.hi
        line = n.start_point[0] + 1
        if op in ("*", "<<") and _srcs(labels) and c is None and (hi is None or hi > 2 ** 32 - 1):
            labels = labels | {f"~ovf{line}"}                # a product of external input with no bound: can wrap
        elif op == "-" and _srcs(a.labels) and a.obj is None and isinstance(b.const, int) and b.const > 0 and \
                (a.lo is None or a.lo < b.const) and c is None:
            labels = labels | {f"~udf{line}"}                # len - k without a check that len >= k: can wrap below 0
        return Val(labels=labels, const=c,
                   lo_ok=(not a.labels or a.lo_ok) and (not b.labels or b.lo_ok) and op in ("+", "*", "/", "%", ">>", "&"),
                   hi=hi, lo=(a.lo - b.const if op == "-" and a.lo is not None and isinstance(b.const, int) else
                              a.lo if op in ("+", "*") and a.lo is not None and (b.lo_ok or isinstance(b.const, int) and b.const >= 0) else None))

    def deref(self, v: Val, n: "Node", st: State, idx: Optional[int]) -> Val:
        if v.obj is not None and v.obj.startswith("&") and idx in (None, 0) and v.off == 0:
            name = v.obj[1:].split("@")[0]                     # *(&x) is x as it is now
            if st.vars.get("\0&" + name, UNKNOWN).obj == v.obj:
                return self.lookup(name, st)
            o = st.objs.get(v.obj)
            return o.fields.get("*", UNKNOWN) if o is not None else UNKNOWN
        if v.obj is None or v.obj not in st.objs:
            return Val(labels=v.labels)
        o = st.objs[v.obj]
        if o.freed:
            self.report(self.file, n, "C_FLOW_USE_AFTER_FREE", "The memory was freed before it is read here.")
        key = "*" if idx in (None, 0) and isinstance(v.off, int) and v.off == 0 else (f"[{(v.off or 0) // max(o.elem, 1) + idx}]" if isinstance(idx, int) and isinstance(v.off, int) else None)
        if key and key in o.fields:
            return o.fields[key]
        if "elem" in o.fields:
            return o.fields["elem"]
        return Val(labels=o.labels | v.labels)

    def assign(self, n: "Node", st: State, depth: int) -> Val:
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        op = _t(n.child_by_field_name("operator"))
        v = self.expr(right, st, depth)
        if op != "=":
            old = self.expr(left, st, depth)
            c = self.const_eval(left, st)
            rc = v.const
            nc = None
            if isinstance(c, (int, float)) and isinstance(rc, (int, float)):
                try:
                    nc = {"+=": c + rc, "-=": c - rc, "*=": c * rc}.get(op)
                except TypeError:
                    nc = None
            if old.obj is not None and op in ("+=", "-=") and isinstance(rc, int) and isinstance(old.off, int):
                v = replace(old, off=old.off + (rc if op == "+=" else -rc) * self._elem(old, st))
            else:
                v = Val(labels=old.labels | v.labels, const=nc)
        self.store(left, v, st, depth)
        return v

    def store(self, left: "Node", v: Val, st: State, depth: int) -> None:
        t = left.type
        if t == "identifier":
            name = _t(left)
            if name in st.vars and st.vars[name].ref and st.vars[name].ref != name:
                name = st.vars[name].ref
            this = st.vars.get("this")
            if name not in st.vars and this is not None and this.obj in st.objs and name not in self.prog.global_types:
                st.objs[this.obj].fields[name] = v
                st.objs[this.obj].labels |= v.labels
            elif name in st.vars or name not in self.prog.global_types:
                if v.labels and "\0u" + name in st.vars:
                    v = replace(v, lo_ok=True)
                st.vars[name] = v
                addr = st.vars.get("\0&" + name)
                if addr is not None and addr.obj in st.objs:
                    st.objs[addr.obj].fields["*"] = v
            else:
                st.globals[name] = v
            return
        if t == "parenthesized_expression" and left.named_children:
            return self.store(left.named_children[0], v, st, depth)
        if t == "pointer_expression":
            p = self.expr(left.child_by_field_name("argument"), st, depth)
            self.check_null(left, p, left.child_by_field_name("argument"), st, depth)
            self.write_mem(left, p, v, st, 0)
            return
        if t == "subscript_expression":
            base = self.expr(left.child_by_field_name("argument"), st, depth)
            idx_node = left.child_by_field_name("indices") or left.child_by_field_name("index")
            if idx_node is not None and idx_node.type == "subscript_argument_list" and idx_node.named_children:
                idx_node = idx_node.named_children[0]
            idx = self.expr(idx_node, st, depth)
            self.check_null(left, base, left.child_by_field_name("argument"), st, depth)
            self.check_index(left, base, idx, st, write=True)
            self.write_mem(left, base, v, st, idx.const if isinstance(idx.const, int) else None, idx)
            return
        if t == "field_expression":
            bnode = left.child_by_field_name("argument")
            base = self.expr(bnode, st, depth)
            fld = _t(left.child_by_field_name("field"))
            if _is_arrow(left):
                self.check_null(left, base, bnode, st, depth)
                base = self.materialize(bnode, base, st, depth)
            if base.obj and base.obj in st.objs:
                o = st.objs[base.obj]
                fld = "u" if o.union else fld
                if o.freed:
                    self.report(self.file, left, "C_FLOW_USE_AFTER_FREE", "The object was freed before this field is written.")
                o.fields[fld] = v
                o.labels = o.labels | v.labels
            return

    def write_mem(self, n: "Node", p: Val, v: Val, st: State, idx: Optional[int], idx_val: Optional[Val] = None) -> None:
        if p.obj is not None and p.obj.startswith("&") and idx in (None, 0) and p.off == 0:
            name = p.obj[1:].split("@")[0]
            if st.vars.get("\0&" + name, UNKNOWN).obj == p.obj:
                st.vars[name] = v
            if p.obj in st.objs:
                st.objs[p.obj].fields["*"] = v
            return
        if p.obj is None or p.obj not in st.objs:
            return
        o = st.objs[p.obj]
        if o.freed:
            self.report(self.file, n, "C_FLOW_USE_AFTER_FREE", "The memory was freed before it is written here.")
        if o.size is None and not o.heap and not o.array and not o.lazy:
            o.fields["elem"] = v                          # a container: map[k] = v
        if isinstance(idx, int) and isinstance(p.off, int):
            o.fields[f"[{p.off // max(o.elem, 1) + idx}]"] = v
            if idx == 0 and p.off == 0:
                o.fields["*"] = v
            if v.const == 0 and o.elem in (1, 2, 4) and o.strlen is None or v.const == 0 and isinstance(o.strlen, int):
                pos = p.off // max(o.elem, 1) + idx
                if o.strlen is None or pos < o.strlen:
                    o.strlen = pos
        elif idx is None and p.off == 0 and idx_val is None:
            o.fields["*"] = v
        if v.labels:
            o.labels = o.labels | v.labels

    # ---------------------------------------------------------------- guards
    def apply_guard(self, cond: Optional["Node"], st: State, truth: bool) -> None:
        if cond is None:
            return
        if cond.type == "parenthesized_expression" and cond.named_children:
            return self.apply_guard(cond.named_children[0], st, truth)
        if cond.type == "unary_expression" and _t(cond.child_by_field_name("operator")) == "!":
            return self.apply_guard(cond.child_by_field_name("argument"), st, not truth)
        if cond.type in ("identifier", "field_expression"):
            return self._null_guard(cond, st, nonnull=truth)
        if cond.type == "assignment_expression":                  # if ((p = malloc(n)) == NULL) / if (!(p = f()))
            return self.apply_guard(cond.child_by_field_name("left"), st, truth)
        if cond.type != "binary_expression":
            return
        op = _t(cond.child_by_field_name("operator"))
        l, r = cond.child_by_field_name("left"), cond.child_by_field_name("right")
        if op in ("==", "!=") and l is not None and r is not None:
            for a, b in ((l, r), (r, l)):
                is_null = b.type in ("null", "nullptr") or b.type == "identifier" and _t(b) == "NULL"
                if is_null or b.type == "number_literal" and _t(b) == "0":
                    inner = a
                    while inner.type == "parenthesized_expression" and inner.named_children:
                        inner = inner.named_children[0]
                    if inner.type == "assignment_expression":
                        inner = inner.child_by_field_name("left")
                    if inner is not None and inner.type in ("identifier", "field_expression"):
                        self._null_guard(inner, st, nonnull=(op == "!=") == truth)
                        if is_null:
                            return
        if op in ("&&", "||"):
            if (op == "&&") == truth:                 # both sides hold (&& true) / both fail (|| false)
                self.apply_guard(l, st, truth)
                self.apply_guard(r, st, truth)
                return
            # `A && B` false is `!A || (A && !B)`; `A || B` true is `A || (!A && B)`: guard each case and join them.
            # openssl bn: `if (bl == NULL && (bl = BN_new()) == NULL) goto err;` leaves bl non-NULL either way.
            first, second = st.copy(), st.copy()
            self.apply_guard(l, first, truth)
            self.apply_guard(l, second, not truth)
            self.apply_guard(r, second, truth)
            self._assign_state(st, _merge(first, second))
            return
        if not truth:
            op = {"<": ">=", ">=": "<", ">": "<=", "<=": ">", "==": "!=", "!=": "=="}.get(op, "")
        for var_node, other, o in ((l, r, op), (r, l, {"<": ">", ">": "<", "<=": ">=", ">=": "<="}.get(op, op))):
            if var_node is None or var_node.type != "identifier":
                continue
            name = _t(var_node)
            v = self._var_get(name, st)
            if v is None:
                continue
            k = self.const_eval(other, st)
            if not isinstance(k, (int, float)):
                continue
            if o in (">=", ">") and k >= (0 if o == ">=" else -1):
                self._var_set(name, replace(v, lo_ok=True, lo=int(k if o == ">=" else k + 1)), st)
            elif o in ("<", "<="):
                self._var_set(name, replace(v, hi=int(k - 1 if o == "<" else k)), st)
            elif o == "==" and v.obj is None:
                self._var_set(name, Val(const=k), st)
            elif o == "!=" and k == 0:
                self._var_set(name, replace(v, labels=v.labels | frozenset({"~nonzero"})), st)
            break
        # fabs(x) > tiny / x != 0.0
        if l is not None and l.type == "call_expression" and _t(l.child_by_field_name("function")) in ("fabs", "abs", "labs") and op in (">", ">="):
            a = l.child_by_field_name("arguments")
            if a is not None and a.named_children and a.named_children[0].type == "identifier":
                name = _t(a.named_children[0])
                v = self._var_get(name, st)
                if v is not None:
                    self._var_set(name, replace(v, labels=v.labels | frozenset({"~nonzero"})), st)

    def _null_guard(self, node: "Node", st: State, nonnull: bool) -> None:
        """`if (p)` / `if (p != NULL)`: p is not NULL in that branch; `if (!tmp)` after tmp = realloc(p): p was not moved."""
        if not self._lvalue_path(node):
            return
        self._quiet = True
        try:
            v = self.expr(node, st, 0)
        finally:
            self._quiet = False
        o = st.objs.get(v.obj) if v.obj is not None else None
        if o is not None and o.realloc_of and o.realloc_of in st.objs:
            st.objs[o.realloc_of].moved = nonnull
        if nonnull and v.const == 0 and v.obj is None and not v.alts:
            self.store(node, UNKNOWN, st, 0)               # known NULL but checked non-NULL: this branch cannot run
        elif nonnull and v.null:
            self.store(node, replace(v, null=0), st, 0)
        elif not nonnull and v.null:
            self.store(node, replace(v, null=0, obj=None, alts=(), const=0), st, 0)

    def _var_get(self, name: str, st: State) -> Optional[Val]:
        if name in st.vars:
            v = st.vars[name]
            return self._var_get(v.ref, st) if v.ref and v.ref != name else v
        this = st.vars.get("this")
        if this is not None and this.obj in st.objs and name in st.objs[this.obj].fields:
            return st.objs[this.obj].fields[name]
        return st.globals.get(name)

    def _var_set(self, name: str, v: Val, st: State) -> None:
        if name in st.vars:
            cur = st.vars[name]
            if cur.ref and cur.ref != name:
                return self._var_set(cur.ref, v, st)
            st.vars[name] = v
            return
        this = st.vars.get("this")
        if this is not None and this.obj in st.objs and name in st.objs[this.obj].fields:
            st.objs[this.obj].fields[name] = v
        elif name in st.globals:
            st.globals[name] = v

    # ---------------------------------------------------------------- checks
    def check_index(self, n: "Node", base: Val, idx: Val, st: State, write: bool) -> None:
        self.arith_sink(idx, "an array index")
        if base.obj is None and base.alts:
            for o, off in base.alts:
                self.check_index(n, replace(base, obj=o, off=off, alts=()), idx, st, write)
            return
        if base.obj is None or base.obj not in st.objs:
            if idx.labels - {"~nonzero"} and _ext(idx.labels) and not (idx.lo_ok and idx.hi is not None) and write:
                self.report(self.file, n, "C_TAINT_BUFFER_ACCESS", "The index comes from external input and is not checked against both bounds.")
            return
        o = st.objs[base.obj]
        if _ext(idx.labels):
            size_elems = o.size // max(o.elem, 1) if isinstance(o.size, int) else None
            ok = idx.lo_ok and idx.hi is not None and (size_elems is None or (base.off or 0) // max(o.elem, 1) + idx.hi < size_elems)
            if not ok:
                self.report(self.file, n, "C_TAINT_BUFFER_ACCESS", "The index comes from external input and is not checked against both bounds.")
            return
        if not isinstance(o.size, int) or not isinstance(base.off, int):
            return
        if isinstance(idx.const, int):
            lo = hi = idx.const
        elif idx.rng is not None:
            lo, hi = idx.rng
        else:
            return
        start = base.off + lo * o.elem
        end = base.off + (hi + 1) * o.elem
        if start < 0:
            self.report(self.file, n, "C_BUFFER_UNDERWRITE" if write else "C_BUFFER_UNDERREAD",
                        f"Offset {start} bytes is before the start of the buffer.")
        elif end > o.size:
            self.report(self.file, n, "C_BUFFER_OVERFLOW" if write else "C_BUFFER_OVERREAD",
                        f"Accesses byte {end - 1} of a {o.size}-byte buffer.")

    def check_range(self, n: "Node", p: Val, nbytes: Optional[int], st: State, write: bool, what: str) -> None:
        if p.obj is None and p.alts:
            for o, off in p.alts:
                self.check_range(n, replace(p, obj=o, off=off, alts=()), nbytes, st, write, what)
            return
        if p.obj is None or p.obj not in st.objs:
            return
        o = st.objs[p.obj]
        if o.freed:
            self.report(self.file, n, "C_FLOW_USE_AFTER_FREE", "The memory was freed before it is used here.")
        elif o.moved:
            self.report(self.file, n, "C_FLOW_USE_AFTER_FREE", "realloc() may have moved this memory before it is used here.")
        if not isinstance(nbytes, int) or nbytes <= 0 or not isinstance(p.off, int):
            return
        if p.off < 0:
            self.report(self.file, n, "C_BUFFER_UNDERWRITE" if write else "C_BUFFER_UNDERREAD",
                        f"{what} starts {-p.off} bytes before the start of the buffer.")
            return
        if isinstance(o.size, int) and p.off + nbytes > o.size:
            self.report(self.file, n, "C_BUFFER_OVERFLOW" if write else "C_BUFFER_OVERREAD",
                        f"{what} touches {p.off + nbytes} bytes of a {o.size}-byte buffer.")

    def arith_sink(self, v: Val, what: str) -> None:
        """A size, length or index: report the arithmetic that can wrap on its way here (overflow, underflow, truncation)."""
        if isinstance(v.const, int):
            return
        bounded = v.lo_ok and v.hi is not None and v.hi < 2 ** 31
        for l in sorted(v.labels):
            if l[:4] in ("~ovf", "~udf", "~trc") and l[4:].isdigit() and not (bounded and l[:4] != "~trc"):
                rule = {"~ovf": "C_INT_OVERFLOW", "~udf": "C_INT_UNDERFLOW", "~trc": "C_INT_TRUNCATION"}[l[:4]]
                _LAST_SRC[0] = v.labels
                self.report_at(self.file, int(l[4:]), rule, f"The result is used as {what}.")

    def check_alloc(self, n: "Node", size: Val, size_node: Optional["Node"], st: State) -> None:
        self.arith_sink(size, "an allocation size")
        if _ext(size.labels) and not (size.hi is not None and size.lo_ok):
            self.report(self.file, n, "C_ALLOC_SIZE", "The size comes from external input and has no upper bound.")
            return
        if isinstance(size.const, int) and (size.const > 2 ** 31 - 1 or size.const < 0) and size_node is not None \
                and size_node.type == "binary_expression" and _t(size_node.child_by_field_name("operator")) in ("*", "+"):
            self.report(self.file, n, "C_ALLOC_SIZE", "The size computation overflows.")

    def check_divisor(self, n: "Node", b: Val, bnode: Optional["Node"], st: State) -> None:
        if b.lo is not None and b.lo >= 1 or b.hi is not None and b.hi <= -1:
            return                                         # checked: if (e > 0.0) d = 1.0 / e;  (libpng wpng.c)
        if isinstance(b.const, (int, float)) and b.const == 0 and bnode is not None and bnode.type == "identifier":
            self.report(self.file, n, "C_DIVIDE_BY_ZERO", "The divisor is zero on this path.")
        elif _ext(b.labels) and "~nonzero" not in b.labels and b.const is None:
            self.report(self.file, n, "C_DIVIDE_BY_ZERO", "The divisor comes from external input and is not checked for zero.")

    # ---------------------------------------------------------------- memory lifetime
    @staticmethod
    def _lvalue_path(n: Optional["Node"]) -> bool:
        while n is not None and n.type == "parenthesized_expression" and n.named_children:
            n = n.named_children[0]
        if n is None:
            return False
        if n.type == "identifier":
            return True
        if n.type == "field_expression":
            return Analyzer._lvalue_path(n.child_by_field_name("argument"))
        return False

    def materialize(self, node: Optional["Node"], v: Val, st: State, depth: int) -> Val:
        """A pointer the analysed code did not allocate (a parameter, a field of one, a global): give it an object so that
        freeing it, closing it or reading through it can be followed along this path (ownership across calls)."""
        if v.obj is not None or v.alts or v.func or v.const is not None or not self._lvalue_path(node):
            return v
        while node.type == "parenthesized_expression":
            node = node.named_children[0]
        if node.type == "identifier" and (_t(node) in self.prog.by_name or _t(node) in ("NULL", "nullptr")):
            return v
        oid = self._new_obj(st, None, 1, labels=frozenset(l for l in v.labels if l[0] in "SP"), line=node.start_point[0] + 1)
        st.objs[oid].lazy = True
        nv = replace(v, obj=oid, off=0)
        self.store(node, nv, st, depth)
        return nv

    def check_null(self, n: "Node", v: Val, target: Optional["Node"], st: State, depth: int, what: str = "dereferenced") -> None:
        tgt = target
        while tgt is not None and tgt.type == "parenthesized_expression" and tgt.named_children:
            tgt = tgt.named_children[0]
        if v.const == 0 and v.obj is None and not v.alts and not v.labels and not v.func and tgt is not None and \
                tgt.type == "identifier" and _t(tgt) in st.vars and "\0&" + _t(tgt) not in st.vars and what == "dereferenced":
            # a local pointer set to NULL in this function (not a global or a field, whose writers may not be followed)
            if not _state_machine_sets(n, _t(tgt)):
                self.report(self.file, n, "C_NULL_DEREFERENCE", "The pointer is NULL on this path.")
            return
        if not v.null:
            return
        where = (f"the allocation at line {v.null} can return NULL" if v.null > 0 else
                 f"the function at line {-v.null} returns NULL on some path")
        # an allocation only returns NULL when memory runs out: a real defect, but rarely reachable by an attacker
        self.report(self.file, n, "C_NULL_DEREFERENCE", f"The pointer is {what} here without a NULL check; {where}.",
                    conf="low" if v.null > 0 else None)
        if target is not None and self._lvalue_path(target):       # one report per pointer
            self.store(target, replace(v, null=0), st, depth)

    def free(self, n: "Node", v: Val, st: State, how: str = "free", node: Optional["Node"] = None, depth: int = 0) -> None:
        if v.obj is None and not v.alts and node is not None:
            v = self.materialize(node, v, st, depth)
        if v.obj is None or v.obj not in st.objs:
            return
        o = st.objs[v.obj]
        if o.freed:
            self.report(self.file, n, "C_FLOW_DOUBLE_FREE", f"The memory allocated at line {o.line} was already freed." if not o.lazy
                        else "The memory was already freed on this path.")
            return
        if o.closed:
            return
        if not o.heap and not o.lazy and (o.array or o.frame or v.obj.startswith("&")) and o.kind != "file":
            self.report(self.file, n, "C_FLOW_INVALID_FREE", f"The memory declared at line {o.line} is not on the heap.")
        elif isinstance(v.off, int) and v.off != 0 and (o.heap or o.lazy):
            self.report(self.file, n, "C_FLOW_INVALID_FREE", f"The pointer is {v.off} bytes past the start of the allocation.")
        elif v.off is None and v.moved and o.heap and not o.lazy and o.kind in ("malloc", "new[]"):
            self.report(self.file, n, "C_FLOW_INVALID_FREE", f"The pointer was moved inside the allocation of line {o.line} "
                                                             "(it may no longer point to its start).")
        elif o.kind and how and o.kind != "file" and {"free": "malloc", "delete": "new", "delete[]": "new[]"}[how] != o.kind:
            self.report(self.file, n, "C_FLOW_ALLOC_MISMATCH", f"Allocated with {o.kind} at line {o.line}, released with {how}.")
        o.freed = True

    # ---------------------------------------------------------------- calls
    def content(self, v: Val, st: State) -> FrozenSet[str]:
        """Taint of what a pointer points to (or of the value itself)."""
        if v.obj is None and v.alts:
            out = v.labels
            for o, off in v.alts:
                out |= self.content(Val(obj=o, off=off), st)
            return frozenset(l for l in out if l[0] in "SP")
        if v.obj is not None and v.obj in st.objs:
            o = st.objs[v.obj]
            out = o.labels | v.labels
            for f in o.fields.values():
                if f.obj and f.obj != v.obj and f.obj in st.objs:
                    out |= st.objs[f.obj].labels
                out |= f.labels
        else:
            out = v.labels
        return frozenset(l for l in out if l[0] in "SP")

    def _strlen(self, v: Val, st: State) -> Optional[int]:
        if isinstance(v.const, str):
            return len(v.const)
        if v.obj in st.objs and isinstance(v.off, int):
            o = st.objs[v.obj]
            if isinstance(o.strlen, int):
                return max(o.strlen - v.off // max(o.elem, 1), 0)
        return None

    def call(self, n: "Node", st: State, depth: int) -> Val:
        fnode = n.child_by_field_name("function")
        argn = [a for a in (n.child_by_field_name("arguments").named_children if n.child_by_field_name("arguments") is not None else [])
                if a.type != "comment"]
        raw = _t(fnode)
        recv: Optional[Val] = None
        if fnode is not None and fnode.type == "field_expression":
            recv = self.expr(fnode.child_by_field_name("argument"), st, depth)
            raw = _t(fnode.child_by_field_name("field"))
        name = self._macro_alias(raw.split("::")[-1])
        wide = name in _WCHAR_FUNCS or name.startswith("_w") or name.startswith("wcs")
        base = _WIDE.get(name, name)
        args = [self.expr(a, st, depth) for a in argn]
        line = n.start_point[0] + 1
        S = frozenset({f"S{line}"})
        cs = 4 if wide else 1
        # function pointer variable
        if fnode is not None and fnode.type == "identifier" and raw in st.vars and st.vars[raw].func:
            name = base = st.vars[raw].func
        elif fnode is not None and fnode.type == "identifier" and raw in st.vars and raw not in self.prog.by_name:
            self.unresolved_calls += 1                          # a function pointer whose target is not known here
        if base in _NORETURN or (name in self.prog.noreturn and fnode is not None and fnode.type == "identifier"):
            raise _Return(st)
        if base in _FILE_USE and argn:
            i = _FILE_USE[base] if _FILE_USE[base] >= 0 else len(args) - 1
            if 0 <= i < len(args) and args[i].obj in st.objs and st.objs[args[i].obj].closed:
                self.report(self.file, n, "C_FLOW_RESOURCE_LIFETIME", f"{base}() uses a file that was closed before.")
        # ---- sources
        if base in SOURCE_APIS and SOURCE_APIS[base] < len(args):    # more input APIs (TLS reads, recvmsg, ...)
            b = self.materialize(argn[SOURCE_APIS[base]], args[SOURCE_APIS[base]], st, depth)
            if b.obj in st.objs:
                st.objs[b.obj].labels |= S
                st.objs[b.obj].strlen = None
            return Val(labels=S)
        if base in ("fgets", "gets", "fread", "read", "recv", "recvfrom", "getline", "getdelim", "ReadFile", "fgetc", "getc", "getchar", "fgetwc"):
            buf_i = {"read": 1, "recv": 1, "recvfrom": 1, "ReadFile": 1}.get(base, 0)
            if base in ("fgetc", "getc", "getchar", "fgetwc"):
                return Val(labels=S)
            if buf_i < len(args):
                b = args[buf_i]
                if base in ("getline", "getdelim") and b.obj in st.objs:      # *lineptr: a (re)allocated buffer
                    cur = st.objs[b.obj].fields.get("*", UNKNOWN)
                    if cur.obj is None:
                        nb = Val(obj=self._new_obj(st, None, 1, heap=True, line=line), off=0)
                        st.objs[nb.obj].kind = "malloc"
                        self.write_mem(n, b, nb, st, 0)
                        cur = nb
                    b = cur
                if b.obj in st.objs:
                    o = st.objs[b.obj]
                    o.labels = o.labels | S
                    o.strlen = None
                    o.fields = {k: v for k, v in o.fields.items() if k.startswith(".")}
                    if b.obj.startswith("&") and b.off in (0, None):   # read(fd, &x, sizeof x): x now holds outside data
                        o.fields["*"] = Val(labels=S)
                        name = b.obj[1:].split("@")[0]
                        if st.vars.get("\0&" + name, UNKNOWN).obj == b.obj:
                            st.vars[name] = replace(o.fields["*"], lo_ok="\0u" + name in st.vars)
                    if base in ("fgets", "fread", "read", "recv", "recvfrom"):
                        cnt_i = {"fgets": 1, "fread": 1, "read": 2, "recv": 2, "recvfrom": 2}[base]
                        if cnt_i < len(args):
                            cnt = args[cnt_i].const
                            if base == "fgets" and isinstance(cnt, int):
                                self.check_range(n, b, cnt * cs, st, True, base)
                            elif isinstance(cnt, int) and base != "fread":
                                self.check_range(n, b, cnt, st, True, base)
                            elif base in ("read", "recv", "recvfrom") and _ext(args[cnt_i].labels) and \
                                    args[cnt_i].lo_ok and isinstance(args[cnt_i].hi, int):
                                self.check_range(n, b, args[cnt_i].hi, st, True, base)
                elif argn and argn[buf_i].type == "identifier":
                    st.vars[_t(argn[buf_i])] = replace(args[buf_i], labels=args[buf_i].labels | S)
            return UNKNOWN
        if base in ("scanf", "fscanf", "sscanf"):
            first = {"scanf": 1, "fscanf": 2, "sscanf": 2}[base]
            src_l = S if base != "sscanf" else self.content(args[0], st) if args else EMPTY
            for a, an in zip(args[first:], argn[first:]):
                if a.obj in st.objs:
                    o = st.objs[a.obj]
                    if a.obj.startswith("&"):
                        tgt = an.named_children[-1] if an.type == "pointer_expression" else None
                        nv = Val(labels=src_l)
                        o.fields["*"] = nv
                        if tgt is not None and tgt.type == "identifier":
                            self.store(tgt, nv, st, depth)
                    else:
                        o.labels = o.labels | src_l
                        o.strlen = None
            return Val(labels=src_l)
        if base in ("getenv", "secure_getenv", "GetEnvironmentVariable"):
            oid = self._new_obj(st, None, cs, labels=S, line=line)
            return Val(obj=oid, labels=EMPTY)
        if base in ("rand", "random", "RAND32", "RAND64", "lrand48"):
            return Val(labels=frozenset({f"S{line}"}))              # an unknown number (Juliet's "rand" sources)
        if base in _NUMERIC_CONV:
            src = self.content(args[0], st) if args else EMPTY
            return Val(labels=frozenset(l for l in src if l.startswith(("S", "P"))))
        # ---- allocation / free
        if base in _ALLOC or name in _ALLOC:
            if base == "calloc" and len(args) >= 2:
                size = Val(const=args[0].const * args[1].const) if isinstance(args[0].const, int) and isinstance(args[1].const, int) else Val(labels=args[0].labels | args[1].labels)
                snode = None
            elif base == "realloc":
                size, snode = (args[1] if len(args) > 1 else UNKNOWN), (argn[1] if len(argn) > 1 else None)
            else:
                size, snode = (args[0] if args else UNKNOWN), (argn[0] if argn else None)
            self.check_alloc(n, size, snode, st)
            elem = _alloc_elem(argn[0] if argn else None) or 1
            sz = size.const if isinstance(size.const, int) and size.const > 0 else None
            oid = self._new_obj(st, sz, elem, heap=base not in ("alloca", "_alloca", "ALLOCA"), line=line)
            st.objs[oid].size_labels = frozenset(l for l in size.labels if l[0] in "SP")
            if base in ("malloc", "calloc", "realloc"):
                st.objs[oid].kind = "malloc"
            if base == "realloc" and args:
                old = self.materialize(argn[0], args[0], st, depth) if argn else args[0]
                if old.obj in st.objs and not st.objs[old.obj].freed:
                    st.objs[old.obj].moved = True
                    st.objs[oid].realloc_of = old.obj
                    st.objs[oid].labels = st.objs[old.obj].labels
                    st.objs[oid].fields = dict(st.objs[old.obj].fields)
            return Val(obj=oid, off=0, null=line if base in _MAY_FAIL_ALLOC else 0)
        if base in _FREE:
            if args:
                self.free(n, args[0], st, how="free" if base == "free" else "", node=argn[0] if argn else None, depth=depth)
            return UNKNOWN
        if base in _ASSERT and argn:
            self.apply_guard(argn[0], st, base not in ("BUG_ON", "WARN_ON"))
            return UNKNOWN
        if base in ("fopen", "fdopen", "tmpfile", "popen", "_wfopen") and (base != "popen" or True):
            if base in _PATH_SINKS and _PATH_SINKS[base] < len(args):
                self.sink_path(n, args[_PATH_SINKS[base]], st)
            if base == "popen":
                idxs = _CMD_SINKS["popen"]
                if any(_anysrc(self.content(args[i], st)) for i in idxs if i < len(args)):
                    self.report(self.file, n, "C_TAINT_COMMAND_INJECTION", "The command passed to popen() contains data read from outside.")
            oid = self._new_obj(st, None, 1, line=line)
            st.objs[oid].kind = "file"
            return Val(obj=oid, off=0)
        if base in ("fclose", "pclose") and argn:
            fp = self.materialize(argn[0], args[0], st, depth)
            o = st.objs.get(fp.obj) if fp.obj else None
            if o is not None:
                if o.closed:
                    self.report(self.file, n, "C_FLOW_RESOURCE_LIFETIME", "The file was already closed on this path.")
                o.closed = True
                o.kind = o.kind or "file"
            return UNKNOWN
        if base in _DEREF_ARGS:
            for i in _DEREF_ARGS[base]:
                if i < len(args):
                    self.check_null(n, args[i], argn[i], st, depth, what=f"passed to {base}()")
                    o = st.objs.get(args[i].obj) if args[i].obj else None
                    if o is not None and (o.freed or o.moved) and base not in ("memcpy", "memmove", "strcpy", "strncpy", "memset", "strcat"):
                        self.report(self.file, n, "C_FLOW_USE_AFTER_FREE", f"The memory was {'freed' if o.freed else 'possibly moved by realloc()'} before {base}() reads it.")
        if base in _FMT_SINKS and _FMT_SINKS[base] < len(args):
            i = _FMT_SINKS[base]
            if argn[i].type not in ("string_literal", "concatenated_string") and _anysrc(self.content(args[i], st)):
                self.report(self.file, n, "C_TAINT_FORMAT_STRING", f"The format string of {base}() contains data read from outside.")
        # ---- copies (also the memory-size checks)
        if base in ("strcpy", "strcat", "strncpy", "strncat", "memcpy", "memmove", "wmemcpy", "wmemmove", "memset", "wmemset",
                    "sprintf", "snprintf", "vsnprintf", "vsprintf", "strdup", "stpcpy", "lstrcpy", "_mbscpy", "CopyMemory"):
            return self.copy_call(n, base, args, argn, st, cs, depth)
        if base in ("strlen",):
            l = self._strlen(args[0], st) if args else None
            hi = None
            if args and args[0].obj in st.objs and isinstance(st.objs[args[0].obj].size, int):
                hi = st.objs[args[0].obj].size // max(st.objs[args[0].obj].elem, 1) - 1
            return Val(const=l, lo_ok=True, hi=hi)
        # ---- sinks
        if base in _CMD_SINKS:
            idxs = _CMD_SINKS[base]
            cand = [args[i] for i in idxs if i < len(args)] if idxs else args
            if any(_anysrc(self.content(a, st)) for a in cand):
                self.report(self.file, n, "C_TAINT_COMMAND_INJECTION", f"The command passed to {base}() contains data read from outside.")
            self._param_sink(n, cand, "C_TAINT_COMMAND_INJECTION", st)
            return UNKNOWN
        if base in _FMT_SINKS:
            return UNKNOWN
        if base in _PATH_SINKS and _PATH_SINKS[base] < len(args):
            v = args[_PATH_SINKS[base]]
            self.sink_path(n, v, st)
            if base in ("fopen", "open", "CreateFile", "fopen_s"):
                return UNKNOWN
            return UNKNOWN
        if base in _LDAP_SINKS and _LDAP_SINKS[base] < len(args):
            if _anysrc(self.content(args[_LDAP_SINKS[base]], st)):
                self.report(self.file, n, "C_TAINT_LDAP_INJECTION", "The LDAP search filter contains data read from outside.")
            return UNKNOWN
        if base in _SQL_SINKS and _SQL_SINKS[base] < len(args):
            if _anysrc(self.content(args[_SQL_SINKS[base]], st)):
                self.report(self.file, n, "C_TAINT_SQL_INJECTION", "The SQL statement contains data read from outside.")
            return UNKNOWN
        if name in ("printLine", "printWLine", "printIntLine", "printLongLine", "printHexCharLine", "printStructLine",
                    "printLongLongLine", "printDoubleLine", "printUnsignedLine", "printSizeTLine", "printFloatLine",
                    "printWcharLine", "printBytesLine", "puts", "fputs", "putchar", "printHexUnsignedCharLine", "printShortLine"):
            for a in args:
                if a.obj in st.objs and st.objs[a.obj].freed:
                    self.report(self.file, n, "C_FLOW_USE_AFTER_FREE", "The memory was freed before it is printed here.")
            return UNKNOWN
        # ---- functions defined in the repository: analyse the callee with these arguments
        short = raw.split("::")[-1]
        this = None
        if recv is not None and not (recv.func and recv.func.startswith("class:") and recv.func != "class:stream"):
            if recv.func == "class:stream" and short == "open" and args:
                self.sink_path(n, args[0], st)
                return UNKNOWN
            if recv.obj in st.objs:
                o = st.objs[recv.obj]
                if short in ("push_back", "push_front", "insert", "emplace_back", "emplace", "push", "assign", "append",
                             "emplace_front", "add", "put", "set") and args:
                    o.fields["elem"] = args[-1]
                    o.labels = o.labels | self.content(args[-1], st) | args[-1].labels
                    return UNKNOWN
                if short in ("back", "front", "at", "top", "c_str", "data", "get", "str", "first", "second", "find",
                             "operator[]", "value", "begin"):
                    return o.fields.get("elem") or Val(labels=self.content(recv, st))
            elif short in ("c_str", "data", "str", "get") and recv is not None:
                return recv
        cands: List[Func] = []
        if recv is not None:
            f = self.prog.methods.get(f"{recv.func[6:]}::{short}") if recv.func and recv.func.startswith("class:") else None
            this = recv
            if f is None and fnode is not None and fnode.type == "field_expression" and \
                    not (recv.func and recv.func.startswith("class:")):
                # a call through a function pointer stored in a struct: the function stored there on this path, else
                # every function the program stores in a field of that name
                this = None
                fv = st.objs[recv.obj].fields.get(short) if recv.obj in st.objs else None
                if fv is not None and fv.func:
                    f = self.prog.resolve(fv.func, self.file)
                else:
                    cands = [c for c in (self.prog.resolve(x, self.file) for x in sorted(self.prog.field_targets.get(short, ())))
                             if c is not None][:4]
                    if len(cands) == 1:
                        f, cands = cands[0], []
                    elif not cands and short not in _ALL_KNOWN_CALLS and self.file.endswith((".c", ".h")):
                        self.unresolved_calls += 1
        elif short in self.prog.classes and fnode is not None and fnode.type in ("identifier", "qualified_identifier"):
            obj = Val(obj=self._new_obj(st, None, 1, line=line), off=0, func=f"class:{short}")
            self.construct(short, obj, args, st, depth)
            return obj
        else:
            f = self.prog.resolve(name, self.file)
            if f is None and "this" in st.vars:
                cur = st.vars["this"].func
                f = self.prog.methods.get(f"{cur[6:]}::{short}") if cur and cur.startswith("class:") else None
                this = st.vars["this"] if f is not None else None
        if cands and depth < self.max_depth and self.steps < self.max_steps:
            outs, rets = [], []
            for c in cands:                                     # each possible target, on its own copy of the state
                s2 = st.copy()
                self.call_sites.append(f"{self.file}:{line}")
                self._active = getattr(self, "_active", set()) | {c.name}
                try:
                    rets.append(self.call_func(c, list(args), s2, depth + 1))
                finally:
                    self.call_sites.pop()
                    self._active = self._active - {c.name}
                outs.append(s2)
            merged = outs[0]
            for s2 in outs[1:]:
                merged = _merge(merged, s2)
            self._assign_state(st, merged)
            out = rets[0]
            for r in rets[1:]:
                out = _merge_val(out, r)
            return out
        if f is not None and not (depth < self.max_depth and self.steps < self.max_steps) or \
                f is not None and name in getattr(self, "_active", set()):
            self.apply_summary(n, f, args, st, "recursive call" if name in getattr(self, "_active", set()) else "call not followed")
        if f is not None and depth < self.max_depth and self.steps < self.max_steps and name not in getattr(self, "_active", set()):
            for i, (an, typ) in enumerate(zip(argn, f.param_types)):     # the callee may free/close what the caller holds
                if typ.endswith("*") and i < len(args) and args[i].obj is None:
                    args[i] = self.materialize(an, args[i], st, depth)
            self._active = getattr(self, "_active", set()) | {name}
            self.call_sites.append(f"{self.file}:{line}")
            try:
                ret = self.call_func(f, args, st, depth + 1, this=this)
                for i, (an, typ) in enumerate(zip(argn, f.param_types)):
                    if typ.endswith("&") and an.type == "identifier" and self.last_params.get(f.params[i]) is not None:
                        self.store(an, self.last_params[f.params[i]], st, depth)
                self._sync_addr_args(argn, st, depth)
                return ret
            finally:
                self.call_sites.pop()
                self._active = self._active - {name}
        # unknown call (or one not followed): it may have changed reference arguments, variables passed by address and
        # the contents of buffers it got a pointer to
        for i, an in enumerate(argn):
            if an.type == "pointer_expression" and _t(an.child_by_field_name("operator")) == "&":
                tgt = an.child_by_field_name("argument")
                if tgt is not None and tgt.type == "identifier":
                    old = self.lookup(_t(tgt), st)
                    gone = old.obj in st.objs and (st.objs[old.obj].freed or st.objs[old.obj].closed)
                    # asprintf(&p, ..) after free(p): p holds new memory, not the freed one
                    self.store(tgt, Val(labels=old.labels) if gone else Val(labels=old.labels, obj=old.obj, off=old.off), st, depth)
                    if not gone and old.obj in st.objs and not st.objs[old.obj].array:   # f(&s): s's fields may be new
                        st.objs[old.obj].fields = {}
            elif f is not None and i < len(f.param_types) and f.param_types[i].endswith("&") and an.type == "identifier":
                old = self.lookup(_t(an), st)
                self.store(an, Val(labels=old.labels), st, depth)
            elif f is not None and i < len(args) and args[i].obj in st.objs and not st.objs[args[i].obj].freed:
                o = st.objs[args[i].obj]
                o.strlen = None
                o.fields = {}
        out = EMPTY
        for a in args:
            out |= self.content(a, st) | a.labels
        return Val(labels=frozenset(l for l in out if l.startswith(("S", "P"))))

    def destroy(self, v: Val, st: State, depth: int) -> None:
        if v.func and v.func.startswith("class:"):
            d = self.prog.methods.get(f"{v.func[6:]}::~{v.func[6:]}")
            if d is not None and depth < MAX_DEPTH:
                self.call_func(d, [], st, depth + 1, this=v)

    def construct(self, cls: str, obj: Val, args: List[Val], st: State, depth: int) -> None:
        ctor = self.prog.methods.get(f"{cls}::{cls}")
        if ctor is not None and depth < MAX_DEPTH:
            self.call_func(ctor, args, st, depth + 1, this=obj)

    def _sync_addr_args(self, argn: List["Node"], st: State, depth: int) -> None:
        """f(&x): what the callee stored through the pointer is the new value of x."""
        for an in argn:
            if an.type == "pointer_expression" and _t(an.child_by_field_name("operator")) == "&":
                arg = an.child_by_field_name("argument")
                if arg is not None and arg.type == "identifier":
                    o = st.objs.get(st.vars.get("\0&" + _t(arg), UNKNOWN).obj or "")
                    if o is not None and "*" in o.fields:
                        self.store(arg, o.fields["*"], st, depth)
                        sv = o.fields["*"]
                        if sv.obj in st.objs and st.objs[sv.obj].kind == "value":   # fields the callee set via the pointer
                            st.objs[sv.obj].fields.update({k: x for k, x in o.fields.items() if k != "*"})
                    elif o is not None:                        # a call it made forgot what the pointer holds
                        sv = self.lookup(_t(arg), st)
                        if sv.obj in st.objs and st.objs[sv.obj].kind == "value":
                            st.objs[sv.obj].fields = {}
                    cur = self.lookup(_t(arg), st)
                    if cur.const == 0 and cur.obj is None or \
                            cur.obj in st.objs and (st.objs[cur.obj].freed or st.objs[cur.obj].closed):
                        self.store(arg, Val(labels=cur.labels), st, depth)  # the callee may have set it in ways not followed

    def _param_sink(self, n, cand, rule, st) -> None:
        return

    def sink_path(self, n: "Node", v: Val, st: State) -> None:
        if _ext(self.content(v, st)):
            self.report(self.file, n, "C_TAINT_PATH_TRAVERSAL", "The file path contains data read from outside.")

    def copy_call(self, n: "Node", base: str, args: List[Val], argn: List["Node"], st: State, cs: int, depth: int) -> Val:
        if not args:
            return UNKNOWN
        dst = args[0]
        wide_units = cs
        if base in ("memset", "wmemset"):
            cnt = args[2].const if len(args) > 2 else None
            nbytes = cnt * (4 if base == "wmemset" else 1) if isinstance(cnt, int) else None
            self.check_range(n, dst, nbytes, st, True, base)
            if dst.obj in st.objs and isinstance(cnt, int) and isinstance(dst.off, int) and dst.off == 0:
                o = st.objs[dst.obj]
                fill = args[1].const if len(args) > 1 else None
                if fill not in (0, None):
                    o.strlen = None if o.strlen is None or o.strlen < cnt else o.strlen
                    o.strlen = cnt if o.strlen is None or o.strlen < cnt else o.strlen
                    o.fields = {k: v for k, v in o.fields.items() if k.startswith(".")}
                elif fill == 0:
                    o.strlen = 0
            return dst
        if base == "strdup":
            l = self._strlen(args[0], st)
            oid = self._new_obj(st, (l + 1) * cs if l is not None else None, cs, labels=self.content(args[0], st), heap=True,
                                line=n.start_point[0] + 1, strlen=l)
            return Val(obj=oid, off=0)
        src_i = {"strcpy": 1, "strcat": 1, "strncpy": 1, "strncat": 1, "memcpy": 1, "memmove": 1, "wmemcpy": 1, "wmemmove": 1,
                 "stpcpy": 1, "lstrcpy": 1, "_mbscpy": 1, "CopyMemory": 1}.get(base)
        labels = EMPTY
        if base in ("sprintf", "snprintf", "vsnprintf", "vsprintf"):
            first = 1 if base in ("sprintf", "vsprintf") else 2
            for a in args[first:]:
                labels |= self.content(a, st) | a.labels
            labels = frozenset(l for l in labels if l.startswith(("S", "P")))
            if base in ("snprintf", "vsnprintf") and len(args) > 1 and isinstance(args[1].const, int):
                self.check_range(n, dst, args[1].const * cs, st, True, base)
                written = self._fmt_len(args, argn, first, st)
                if dst.obj in st.objs:
                    o = st.objs[dst.obj]
                    o.labels = o.labels | labels
                    o.strlen = min(written, args[1].const - 1) if isinstance(written, int) else None
                return dst
            if base == "sprintf":
                written = self._fmt_len(args, argn, first, st)
                if isinstance(written, int):
                    self.check_range(n, dst, (written + 1) * cs, st, True, base)
                if dst.obj in st.objs:
                    st.objs[dst.obj].labels |= labels
                    st.objs[dst.obj].strlen = written
            elif dst.obj in st.objs:
                st.objs[dst.obj].labels |= labels
            return dst
        src = args[src_i] if src_i is not None and src_i < len(args) else UNKNOWN
        slabels = self.content(src, st)
        if src.obj in st.objs and st.objs[src.obj].freed:
            self.report(self.file, n, "C_FLOW_USE_AFTER_FREE", "The source buffer was freed before this copy.")
        slen = self._strlen(src, st)
        if isinstance(src.off, int) and src.off < 0 and src.obj in st.objs:
            self.check_range(n, src, 1, st, False, base)
        if base in ("memcpy", "memmove", "wmemcpy", "wmemmove", "CopyMemory"):
            cnt = args[2] if len(args) > 2 else UNKNOWN
            self.arith_sink(cnt, f"the length of {base}()")
            unit = 4 if base.startswith("wmem") else 1
            nbytes = cnt.const * unit if isinstance(cnt.const, int) else None
            if nbytes is None and _ext(cnt.labels) and cnt.lo_ok and isinstance(cnt.hi, int):
                nbytes = cnt.hi * unit                     # the largest length the checks let through
            sized_by = st.objs[dst.obj].size_labels if dst.obj in st.objs else EMPTY
            if dst.obj in st.objs and _ext(cnt.labels) and not (cnt.lo_ok and cnt.hi is not None) and not (cnt.labels & sized_by):
                self.report(self.file, n, "C_TAINT_BUFFER_ACCESS", "The copy length comes from external input and is not bounded.")
            self.check_range(n, dst, nbytes, st, True, base)
            self.check_range(n, src, nbytes, st, False, base)
            if dst.obj in st.objs:
                o = st.objs[dst.obj]
                o.labels = o.labels | slabels
                if src.obj in st.objs and isinstance(nbytes, int) and isinstance(slen, int) and slen * max(st.objs[src.obj].elem, 1) < nbytes:
                    o.strlen = slen
                else:
                    o.strlen = None
                if src.obj in st.objs:
                    for k, v in st.objs[src.obj].fields.items():
                        o.fields.setdefault(k, v)
            return dst
        # string copies: the number of bytes written is the source length + 1 (bounded by n for the n-variants)
        dlen = self._strlen(dst, st) if base in ("strcat", "strncat") else 0
        cnt = args[2].const if base in ("strncpy", "strncat") and len(args) > 2 else None
        if base in ("strncpy", "strncat") and len(args) > 2 and _ext(args[2].labels):
            self.report(self.file, n, "C_TAINT_BUFFER_ACCESS", "The copy length comes from external input and is not bounded.")
        copied = None
        if base == "strncpy" and isinstance(cnt, int):
            nbytes = cnt * cs
            copied = min(slen, cnt) if isinstance(slen, int) else None
            if isinstance(slen, int) and dst.obj in st.objs:
                self.check_range(n, src, min(slen + 1, cnt) * cs, st, False, base)
        elif base == "strncat" and isinstance(cnt, int):
            add = min(slen, cnt) if isinstance(slen, int) else cnt
            nbytes = ((dlen or 0) + add + 1) * cs if isinstance(dlen, int) else None
            copied = (dlen or 0) + add if isinstance(dlen, int) and isinstance(slen, int) else None
        elif isinstance(slen, int) and isinstance(dlen, int):
            nbytes = (dlen + slen + 1) * cs
            copied = dlen + slen
        else:
            nbytes = None
        self.check_range(n, dst, nbytes, st, True, base)
        if dst.obj in st.objs:
            o = st.objs[dst.obj]
            o.labels = o.labels | slabels
            o.strlen = copied
        return dst

    def _fmt_len(self, args: List[Val], argn: List["Node"], first: int, st: State) -> Optional[int]:
        fmt = args[first - 1].const if first - 1 < len(args) else None
        if not isinstance(fmt, str):
            return None
        total, k = 0, first
        for part in re.split(r"(%[-+ #0]*\d*(?:\.\d+)?[hlLzjt]*[a-zA-Z%])", fmt):
            if not part.startswith("%"):
                total += len(part)
                continue
            if part == "%%":
                total += 1
                continue
            a = args[k] if k < len(args) else UNKNOWN
            k += 1
            if part.endswith(("s", "S")):
                l = self._strlen(a, st)
                if l is None:
                    return None
                total += l
            elif isinstance(a.const, int):
                total += len(str(a.const))
            else:
                return None
        return total


class _Return(Exception):
    def __init__(self, st: Optional[State] = None):
        super().__init__()
        self.st = st


_ALL_KNOWN_CALLS = set(_CMD_SINKS) | set(_FMT_SINKS) | set(_PATH_SINKS) | set(_LDAP_SINKS) | set(_SQL_SINKS) | set(_WIDE) | \
    set(_WIDE.values()) | _ALLOC | _FREE | _NUMERIC_CONV | {"fgets", "recv", "read", "memcpy", "memmove", "memset", "strcpy",
                                                           "strncpy", "strcat", "strncat", "getenv", "scanf", "fscanf"}


def _arith(op: str, a: object, b: object) -> Optional[object]:
    if a is None or b is None or isinstance(a, str) or isinstance(b, str):
        return None
    try:
        if op == "+": return a + b
        if op == "-": return a - b
        if op == "*": return a * b
        if op == "/": return (int(a / b) if isinstance(a, int) and isinstance(b, int) else a / b) if b else None
        if op == "%": return a % b if b else None
        if op == "==": return int(a == b)
        if op == "!=": return int(a != b)
        if op == "<": return int(a < b)
        if op == "<=": return int(a <= b)
        if op == ">": return int(a > b)
        if op == ">=": return int(a >= b)
        if op == "&&": return int(bool(a) and bool(b))
        if op == "||": return int(bool(a) or bool(b))
        if op == "<<" and isinstance(a, int) and isinstance(b, int) and 0 <= b < 64: return a << b
        if op == ">>" and isinstance(a, int) and isinstance(b, int) and 0 <= b < 64: return a >> b
        if op == "&" and isinstance(a, int) and isinstance(b, int): return a & b
        if op == "|" and isinstance(a, int) and isinstance(b, int): return a | b
    except (OverflowError, ZeroDivisionError, TypeError):
        return None
    return None


def _has_side_effect(n: "Node") -> bool:
    return bool(_descendants(n, "assignment_expression") or _descendants(n, "update_expression") or
                _descendants(n, "call_expression"))


def _fkey(f: "Func") -> str:
    return f"{f.file}:{f.node.start_point[0]}:{f.name}"


def _is_arrow(n: "Node") -> bool:
    return any(c.type == "->" for c in n.children)


_LAST_SRC: List[FrozenSet[str]] = [EMPTY]      # labels of the last tainted value a check found (for the finding's confidence)


def _ext(labels: Iterable[str]) -> bool:
    """Data from outside the program, other than the command line (argv: a file or size named on the command line of a
    tool is the user's own choice; argv still counts for shell commands and format strings)."""
    labels = frozenset(labels)
    if any(l.startswith("S") and not l.startswith("Sa") for l in labels):
        _LAST_SRC[0] = labels
        return True
    return False


def _srcs(labels: Iterable[str]) -> bool:
    return any(l.startswith("S") and not l.startswith("Sa") for l in labels)


def _anysrc(labels: Iterable[str]) -> bool:
    labels = frozenset(labels)
    if any(l.startswith("S") for l in labels):
        _LAST_SRC[0] = labels
        return True
    return False


def _has_break(body: "Node") -> bool:
    """A break that leaves this loop (not one inside a nested loop or switch)."""
    stack = list(body.children)
    while stack:
        x = stack.pop()
        if x.type == "break_statement":
            return True
        if x.type in ("for_statement", "while_statement", "do_statement", "switch_statement", "for_range_loop"):
            continue
        stack.extend(x.children)
    return False


def _ends_with_break(body: "Node") -> bool:
    kids = _statements(body) if body.type == "compound_statement" else [body]
    return bool(kids) and kids[-1].type == "break_statement"


def _sizeof_type(typ: str) -> Optional[int]:
    t = re.sub(r"\b(const|volatile|struct|enum|signed)\b", "", typ).strip()
    t = re.sub(r"\s+", " ", t)
    if t.endswith("*"):
        return 8
    return _SIZEOF.get(t)


def _alloc_elem(size_node: Optional["Node"]) -> Optional[int]:
    """malloc(n * sizeof(int)): the element size, for indexing the new buffer."""
    if size_node is None:
        return None
    for s in _descendants(size_node, "sizeof_expression"):
        ty = s.child_by_field_name("type")
        if ty is not None:
            return _sizeof_type(_t(ty))
        val = s.child_by_field_name("value")
        if val is not None:
            return _sizeof_type(_t(val).strip("() "))
    return None


# ------------------------------------------------------------------------------------------------ entry points
_UNSIGNED_TYPES = ("unsigned", "size_t", "uint", "u_int", "u_char", "u_short", "u_long", "u8", "u16", "u32", "u64",
                   "__u8", "__u16", "__u32", "__u64", "guint", "gsize", "uInt", "uLong", "ulg", "ush", "uch", "Byte",
                   "DWORD", "WORD", "BYTE", "ULONG", "USHORT", "UINT", "UCHAR", "off_t_unsigned")


def _int_width(typ: str) -> int:
    t = typ.replace("const ", "").replace("volatile ", "").strip()
    if t in ("char", "signed char", "unsigned char", "uint8_t", "int8_t", "u8", "s8", "__u8", "guint8", "guchar", "gchar", "u_char",
             "uchar", "BYTE"):
        return 1
    if t in ("short", "unsigned short", "short int", "unsigned short int", "int16_t", "uint16_t", "u16", "s16", "__u16",
             "guint16", "u_short", "ushort", "WORD"):
        return 2
    return 0


def _is_unsigned(typ: str) -> bool:
    t = re.sub(r"\b(const|volatile|register|static)\b", "", typ).strip()
    return t.startswith(_UNSIGNED_TYPES) and not t.startswith(("uintptr_t_signed",))


def _env_num(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def _budget() -> float:
    """Time budget for one analysis. CODEGHOST_C_TIME_BUDGET_S overrides it; 0 means no limit (benchmarks set this so
    results do not depend on machine speed)."""
    try:
        v = float(os.environ.get("CODEGHOST_C_TIME_BUDGET_S", TIME_BUDGET_S))
    except ValueError:
        return TIME_BUDGET_S
    return float("inf") if v <= 0 else v

# ------------------------------------------------------------------------------------------------ pre-parse normalisation
# tree-sitter parses one file without the preprocessor, so two common C idioms come out as ERROR nodes and their functions
# are lost: K&R parameter declarations (int f(a, b) int a; char *b; { ... }, all zlib before 1.2.12) and declaration macros
# such as zlib's `local` (static) or `OF((args))` (args). The rewrite keeps every line where it was.
_DEFINE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)(\([ \t]*([A-Za-z_]\w*)[ \t]*\))?[ \t]*(.*?)[ \t]*$", re.M)
_KR_HEAD = re.compile(r"\b([A-Za-z_]\w*)[ \t]*\(([ \t]*[A-Za-z_]\w*(?:[ \t]*,[ \t]*[A-Za-z_]\w*)*[ \t]*)\)[ \t]*$")
_KR_DECL = re.compile(r"^[ \t]*([A-Za-z_][\w \t\*,\[\]]*?[\w\*\]])[ \t]*;[ \t]*(/\*.*?\*/)?[ \t]*$")
_C_KEYWORDS = {"if", "while", "for", "switch", "return", "sizeof", "else", "do", "case"}
_DECOR_WORDS = {"static", "extern", "inline", "const", "volatile", "register", "__inline", "__inline__", "far", "_far",
                "near", "_near", "FAR", "NEAR", "WINAPI", "WINAPIV", "CDECL", "__cdecl", "__stdcall", "_cdecl", "pascal",
                "__export", "_export"}


def _decoration(val: str) -> Optional[str]:
    """The storage-class words of a macro value made only of declaration decoration (storage class, qualifiers,
    calling conventions, __attribute__/__declspec), else None."""
    rest = re.sub(r"__(?:attribute|declspec)(?:__)?\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)", " ", val)
    words = rest.split()
    if any(w not in _DECOR_WORDS for w in words):
        return None
    return " ".join(w for w in words if w in ("static", "extern", "inline"))


def declaration_macros(texts: Iterable[str]) -> Dict[str, str]:
    """Object-like macros that expand only to declaration decoration (nothing, a storage class, a qualifier, a calling
    convention, an attribute), and pass-through function-like macros (#define OF(args) args): name -> the storage-class
    words to keep, or "()" for pass-through. A name with any other definition is left alone."""
    kinds: Dict[str, Set[str]] = defaultdict(set)
    bad: Set[str] = set()
    for text in texts:
        for m in _DEFINE.finditer(text):
            name, fparam, val = m.group(1), m.group(3), re.sub(r"/\*.*?\*/", "", m.group(4) or "").strip()
            if fparam:
                if val == fparam:
                    kinds[name].add("()")
                elif val != "()":
                    bad.add(name)
                continue
            if m.group(2):
                bad.add(name)
                continue
            d = _decoration(val)
            if d is None:
                bad.add(name)
            else:
                kinds[name].add(d)
    out = {}
    for name, ks in kinds.items():
        if name in bad or name in _C_KEYWORDS or name in ("static", "extern", "inline", "const", "volatile", "register"):
            continue
        if "()" in ks:
            if len(ks) == 1:
                out[name] = "()"
        else:
            out[name] = sorted(ks)[-1] if len(ks) == 1 else ""
    return out


def _kr_to_ansi(lines: List[str]) -> List[str]:
    i = 0
    while i < len(lines):
        head, extra = lines[i], 0
        while head.count("(") > head.count(")") and head.rstrip().endswith(",") and extra < 4 and i + extra + 1 < len(lines):
            extra += 1
            head = head.rstrip() + " " + lines[i + extra].strip()
        m = _KR_HEAD.search(head)
        if not m or m.group(1) in _C_KEYWORDS or head.lstrip().startswith("#") or "=" in head[:m.start()]:
            i += 1
            continue
        names = [x.strip() for x in m.group(2).split(",")]
        decls: Dict[str, str] = {}
        j, ok = i + 1 + extra, False
        while j < len(lines) and j - i <= 2 * len(names) + 4:
            ln = lines[j].strip()
            if ln.startswith("{"):
                ok = bool(decls) and set(decls) <= set(names)
                break
            if not ln or ln.startswith(("/*", "*", "//")):
                j += 1
                continue
            d = _KR_DECL.match(lines[j])
            if not d:
                break
            body = d.group(1)
            tm = re.match(r"^((?:[A-Za-z_]\w*[ \t]+)*[A-Za-z_]\w*)[ \t]*(.*)$", body)
            if not tm:
                break
            words = tm.group(1).split()
            # "unsigned dist" -> type "unsigned", declarators "dist"; "deflate_state *s" -> type, "*s"
            if tm.group(2).lstrip().startswith("*") or len(words) == 1:
                base, rest = " ".join(words), tm.group(2)
            else:
                base, rest = " ".join(words[:-1]), words[-1] + tm.group(2)
            for dcl in rest.split(","):
                ids = re.findall(r"[A-Za-z_]\w*", re.sub(r"\[.*?\]", "", dcl))
                v = ids[-1] if ids else ""
                if v:
                    decls[v] = f"{base} {dcl.strip()}"
            j += 1
        if ok:
            params = ", ".join(decls.get(n, f"int {n}") for n in names)
            lines[i] = head[:m.start(2) - 1] + "(" + params + ")" + head[m.end():]
            for k in range(i + 1, i + 1 + extra):
                lines[k] = ""
            for k in range(i + 1 + extra, j):
                if _KR_DECL.match(lines[k]):
                    lines[k] = ""
            i = j
        else:
            i += 1
    return lines


_PP_IF = re.compile(r"^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b(.*)$")


def resolve_body_conditionals(text: str) -> str:
    """Inside function bodies, keep one branch of each #if/#ifdef (the one a POSIX build compiles: the first branch,
    or the #else of a Windows-only condition) and blank the directives and the other branches. Without this,
    tree-sitter mis-nests `if (x) #ifdef A f(); #else g(); #endif else {...}` (jq Bfree) and both branches run one
    after the other. File-level conditionals are left alone. Every line keeps its number."""
    if "#" not in text:
        return text
    lines = text.split("\n")
    code = strip_comments_keep_lines(text).split("\n")
    out = list(lines)
    depth = 0
    stack: List[List[bool]] = []          # per open conditional: [keeping this branch, a branch was kept, inside body]
    i = 0
    while i < len(lines):
        m = _PP_IF.match(code[i])
        live = all(f[0] for f in stack if f[2])
        if m and (depth > 0 or (stack and stack[-1][2])) and not (m.group(1) in ("elif", "else", "endif") and
                                                                  (not stack or not stack[-1][2])):
            kw, cond = m.group(1), m.group(2)
            win = bool(re.search(r"_WIN32|_WIN64|_MSC_VER|__MINGW32__", cond))
            if kw in ("if", "ifdef", "ifndef"):
                keep = not (win and kw != "ifndef" and "!" not in cond)
                stack.append([keep, keep, True])
            elif kw in ("elif", "else") and stack:
                f = stack[-1]
                f[0] = not f[1] and (kw == "else" or not win)
                f[1] = f[1] or f[0]
            elif kw == "endif" and stack:
                stack.pop()
            j = i
            while True:                                # the directive and its continuation lines
                out[j] = ""
                if not lines[j].rstrip().endswith("\\") or j + 1 >= len(lines):
                    break
                j += 1
            i = j + 1
            continue
        if m and depth == 0:
            kw = m.group(1)
            if kw in ("if", "ifdef", "ifndef"):
                stack.append([True, True, False])
            elif kw == "endif" and stack:
                stack.pop()
        if not live:
            out[i] = ""
        else:
            depth = max(0, depth + code[i].count("{") - code[i].count("}")) if not code[i].lstrip().startswith("#") else depth
        i += 1
    return "\n".join(out)


def strip_comments_keep_lines(text: str) -> str:
    """C comments and string/char literal contents replaced by spaces; newlines kept."""
    out: List[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in "\"'":
            j = i + 1
            while j < n and text[j] != ch and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            out.append(ch + " " * max(0, min(j, n) - i - 1) + (ch if j < n and text[j] == ch else ""))
            i = j + 1 if j < n and text[j] == ch else j
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", text[i:j]))
            i = j
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def normalize_c(text: str, macros: Optional[Dict[str, str]] = None) -> str:
    """Rewrite K&R definitions and declaration macros into plain C that tree-sitter parses; line numbers are kept."""
    text = resolve_body_conditionals(text)
    if macros is None:
        macros = declaration_macros([text])
    if macros:
        objs = [k for k, v in macros.items() if v != "()"]
        funcs = [k for k, v in macros.items() if v == "()"]
        if objs:
            pat = re.compile(r"\b(" + "|".join(map(re.escape, objs)) + r")\b(?![ \t]*\()")
            text = "\n".join(ln if ln.lstrip().startswith("#") else
                             pat.sub(lambda m: (macros[m.group(1)] or "").ljust(len(m.group(1))), ln)
                             for ln in text.split("\n"))
        if funcs:
            text = re.sub(r"\b(" + "|".join(map(re.escape, funcs)) + r")[ \t]*\(\((.*?)\)\)",
                          lambda m: " " * len(m.group(1)) + " (" + m.group(2) + ") ", text, flags=re.S)
    if re.search(r"\)[ \t]*\n[ \t]*[A-Za-z_][\w \t\*]*;[^\n]*\n(?:[^\n]*;[^\n]*\n)*[ \t]*\{", text):
        text = "\n".join(_kr_to_ansi(text.split("\n")))
    return text



def analyze_c_files(files: Dict[str, str], contracts: Optional[dict] = None) -> List[Finding]:
    """Findings for a set of C/C++ files analysed together (functions in one file can call those in another).

    ``contracts``: the ``c_contracts`` settings of the repository (see c_contracts.py); None: built-in contracts only."""
    if _parser() is None or not files:
        return []
    prog = Program()
    prog.contracts = Contracts(contracts)
    macros = declaration_macros(files.values())
    for rel, text in files.items():
        try:
            prog.add_file(rel, normalize_c(text, macros))
        except (RecursionError, ValueError):
            continue
    prog.finish()
    an = Analyzer(prog)
    try:
        return an.analyze_all(_budget())
    except RecursionError:
        return sorted(an.findings.values(), key=lambda x: (x.file, x.line, x.rule))


def analyze_c_file(rel: str, text: str) -> List[Finding]:
    return analyze_c_files({rel: text})
