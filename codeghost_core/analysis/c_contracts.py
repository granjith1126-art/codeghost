"""API contracts for the C/C++ data-flow analysis: which inputs of a library are untrusted, and how sure we are.

A library has no ``main`` and often never calls ``recv``: its untrusted data arrives through the parameters of its public
functions and of the callbacks it registers. Treating *every* parameter as untrusted would flag nearly every ``memcpy``, so
inputs are marked untrusted only by a contract, and every contract carries a confidence and the evidence for it:

``high``
    The fuzzing entry point ``LLVMFuzzerTestOneInput(data, size)``, and contracts written by the user with
    ``confidence: high``.
``medium``
    Callbacks registered with a known input API (``curl`` write/header callbacks, expat handlers, libuv ``read_cb``,
    nghttp2 data callbacks, ...), and *inferred* public entry points: a non-static function that is declared in a
    header, is never called inside the repository, has a name of a parsing/decoding function and takes a
    (buffer, length) pair with input-like names.
``low``
    Inferred like ``medium`` but without the parsing name or the header declaration. Off unless the repository asks for
    them (``infer: low``).

Taint from a contract uses its own labels (``Sm``/``Sl`` + line) so a finding can say where its input came from; a finding
whose only input is a contract gets that contract's confidence.

Repository settings, in ``.codeghost.yml``::

    c_contracts:
      infer: medium            # off | medium (default) | low
      functions:               # explicit contracts (fnmatch patterns on the function name)
        - name: "pkt_parse*"
          params: {data: untrusted_buffer, len: untrusted_length}   # by parameter name or index
          confidence: high
          evidence: "called by the network layer with packet bytes"
      callbacks:               # functions registered through an API of this project
        - register: "net_set_handler"
          arg: 1               # which argument of the register call is the callback
          params: {0: untrusted_buffer, 1: untrusted_length}
      trusted: ["internal_*"]  # never inferred as entry points
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

KINDS = ("untrusted_buffer", "untrusted_length", "untrusted_value", "untrusted_string")
CONF_PREFIX = {"high": "S", "medium": "Sm", "low": "Sl"}


@dataclass(frozen=True)
class ParamContract:
    kind: str           # one of KINDS
    confidence: str     # high | medium | low
    evidence: str


# Known callback registration APIs: register function -> (callback argument index, {callback param: kind}, evidence).
# Some need a specific option value in another argument (curl_easy_setopt).
CALLBACK_APIS: Dict[str, List[Tuple[int, Optional[Tuple[int, str]], Dict[int, str], str]]] = {
    "curl_easy_setopt": [
        (2, (1, "CURLOPT_WRITEFUNCTION"), {0: "untrusted_buffer", 1: "untrusted_length", 2: "untrusted_length"},
         "libcurl write callback: receives the response body"),
        (2, (1, "CURLOPT_HEADERFUNCTION"), {0: "untrusted_buffer", 1: "untrusted_length", 2: "untrusted_length"},
         "libcurl header callback: receives response headers"),
    ],
    "XML_SetCharacterDataHandler": [(1, None, {1: "untrusted_buffer", 2: "untrusted_length"}, "expat character data handler")],
    "XML_SetElementHandler": [(1, None, {1: "untrusted_string", 2: "untrusted_buffer"}, "expat start-element handler")],
    "XML_SetStartElementHandler": [(1, None, {1: "untrusted_string", 2: "untrusted_buffer"}, "expat start-element handler")],
    "uv_read_start": [(2, None, {1: "untrusted_length", 2: "untrusted_buffer"}, "libuv read callback: bytes read from a stream")],
    "nghttp2_session_callbacks_set_on_data_chunk_recv_callback": [
        (1, None, {3: "untrusted_buffer", 4: "untrusted_length"}, "nghttp2 DATA frame callback")],
    "nghttp2_session_callbacks_set_on_header_callback": [
        (1, None, {3: "untrusted_buffer", 4: "untrusted_length", 5: "untrusted_buffer", 6: "untrusted_length"},
         "nghttp2 header callback")],
    "evhttp_set_gencb": [(1, None, {0: "untrusted_value"}, "libevent HTTP request callback")],
    "SSL_CTX_set_alpn_select_cb": [(1, None, {4: "untrusted_buffer", 5: "untrusted_length"}, "OpenSSL ALPN callback: client protocol list")],
    "lws_callback_http_dummy": [],
}

# Extra source APIs (bytes from a peer or a file), on top of recv/read/fread/... that the analysis already knows:
# name -> index of the buffer argument that receives the data.
SOURCE_APIS: Dict[str, int] = {
    "recvmsg": 1, "pread": 1, "SSL_read": 1, "SSL_peek": 1, "BIO_read": 1, "gnutls_record_recv": 1, "mbedtls_ssl_read": 1,
    "evbuffer_remove": 1, "readlink": 1, "pread64": 1, "recv_all": 1, "wolfSSL_read": 1,
}

_PARSE_NAME = re.compile(r"(?i)(parse|decode|read|load|unpack|deserial|unserial|process|handle|recv|receive|import|"
                         r"inflate|uncompress|unmarshal|from_?bytes|scan|lex|tokeni)")
_BUF_NAME = re.compile(r"(?i)^(buf|buffer|data|input|in|src|source|packet|pkt|msg|message|payload|bytes|str|s|p|ptr|"
                       r"raw|blob|chunk|frame|line|text|content|stream|block|record|rec|req|request|body|cp|bp|inbuf|ibuf)\d*$")
_LEN_NAME = re.compile(r"(?i)^(len|length|size|sz|n|nbytes|count|cnt|bytes|datalen|buflen|data_len|buf_len|inlen|in_len|"
                       r"insize|in_size|size_in|srclen|src_len|msglen|msg_len|pktlen|pkt_len|avail|remaining|left|nread)\d*$")


class Contracts:
    def __init__(self, cfg: Optional[dict] = None):
        cfg = cfg or {}
        self.infer = str(cfg.get("infer", "medium")).lower()
        if self.infer not in ("off", "medium", "low"):
            self.infer = "medium"
        self.explicit: List[Tuple[str, Dict[str, str], str, str]] = []
        for e in cfg.get("functions") or []:
            if isinstance(e, dict) and e.get("name"):
                conf = str(e.get("confidence", "high")).lower()
                self.explicit.append((str(e["name"]), {str(k): str(v) for k, v in (e.get("params") or {}).items()},
                                      conf if conf in CONF_PREFIX else "high", str(e.get("evidence") or "repository contract")))
        self.callback_apis = dict(CALLBACK_APIS)
        for e in cfg.get("callbacks") or []:
            if isinstance(e, dict) and e.get("register"):
                self.callback_apis.setdefault(str(e["register"]), []).append(
                    (int(e.get("arg", 1)), None, {int(k): str(v) for k, v in (e.get("params") or {}).items()},
                     str(e.get("evidence") or "repository callback contract")))
        self.trusted = [str(x) for x in cfg.get("trusted") or []]
        self.callbacks: Dict[str, Dict[int, ParamContract]] = {}       # function name -> contracts from registrations

    # ------------------------------------------------------------------ registrations found in the code
    def note_call(self, callee: str, arg_texts: List[str], known_funcs) -> None:
        for idx, need, params, ev in self.callback_apis.get(callee, []):
            if need is not None and (need[0] >= len(arg_texts) or arg_texts[need[0]].strip() != need[1]):
                continue
            if idx < len(arg_texts):
                name = re.sub(r"^\(?\s*&?\s*|\s*\)?$", "", arg_texts[idx].strip())
                if name in known_funcs:
                    conf = "medium"
                    self.callbacks.setdefault(name, {}).update(
                        {i: ParamContract(k, conf, f"{ev} (registered with {callee})") for i, k in params.items()})

    # ------------------------------------------------------------------ per function
    def for_function(self, f, is_entry: bool, in_header: bool) -> Dict[int, ParamContract]:
        """Contracts for the parameters of function f (index -> contract); empty: no parameter is untrusted."""
        if f.name == "LLVMFuzzerTestOneInput" and len(f.params) >= 2:
            return {0: ParamContract("untrusted_buffer", "high", "libFuzzer entry point: data is attacker-controlled"),
                    1: ParamContract("untrusted_length", "high", "libFuzzer entry point: size of the input")}
        for pat, params, conf, ev in self.explicit:
            if fnmatch.fnmatchcase(f.name, pat):
                out = {}
                for key, kind in params.items():
                    i = int(key) if key.isdigit() else (f.params.index(key) if key in f.params else -1)
                    if 0 <= i < len(f.params) and kind in KINDS:
                        out[i] = ParamContract(kind, conf, ev)
                if out:
                    return out
        if f.name in self.callbacks:
            return {i: c for i, c in self.callbacks[f.name].items() if i < len(f.params)}
        if self.infer == "off" or not is_entry or f.cls is not None or getattr(f, "static", False) or f.name == "main" \
                or any(fnmatch.fnmatchcase(f.name, p) for p in self.trusted):
            return {}
        pair = self._buffer_length_pair(f)
        if pair is None:
            return {}
        parse_name = bool(_PARSE_NAME.search(f.name))
        if parse_name and in_header:
            conf = "medium"
        elif self.infer == "low":
            conf = "low"
        else:
            return {}
        why = (f"inferred public entry point: declared in a header, never called in the repository, parses a (buffer, length) pair"
               if conf == "medium" else "inferred entry point (low confidence): never called in the repository, takes a (buffer, length) pair")
        b, n = pair
        return {b: ParamContract("untrusted_buffer", conf, why), n: ParamContract("untrusted_length", conf, why)}

    @staticmethod
    def _buffer_length_pair(f) -> Optional[Tuple[int, int]]:
        for i, (p, t) in enumerate(zip(f.params, f.param_types)):
            if "*" not in t or not _BUF_NAME.match(p or "") or not re.search(r"\b(char|u?int8_t|uchar|u_char|byte|BYTE|void|guchar|gchar|uint8|png_bytep|png_const_bytep|Bytef)\b", t):
                continue
            for j in (i + 1, i + 2, i - 1):
                if 0 <= j < len(f.params) and _LEN_NAME.match(f.params[j] or "") and "*" not in f.param_types[j]:
                    return i, j
        return None


def label(conf: str, line: int) -> str:
    return f"{CONF_PREFIX[conf]}{line}"


def confidence_of(labels) -> str:
    """Confidence of a finding from the taint labels that reached the sink: real sources beat contracts."""
    best = None
    for l in labels:
        if not l.startswith("S") or l.startswith("Sa"):
            continue
        c = "medium" if l.startswith("Sm") else "low" if l.startswith("Sl") else "high"
        if c == "high":
            return "high"
        best = c if best is None or (best == "low" and c == "medium") else best
    return best or "high"
