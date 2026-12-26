"""Replace a file in one move, so that a crash in the middle of writing leaves the old file or the new one, never half of one."""

from __future__ import annotations

import os
import random
import shutil
import threading
import time
from pathlib import Path


def replace_file(path: Path, data: bytes, shared: bool = False) -> None:
    """Write ``data`` to ``path``, keeping the mode and owner of a file that is already there. ``shared``: other runs may write the same file
    at the same moment, so each uses a temporary file of its own and the last one wins."""
    path = Path(path)
    old = path.stat() if path.exists() else None
    if old is not None and not os.access(path, os.W_OK):
        raise PermissionError(13, "the file is write-protected", str(path))
    own = f".{os.getpid()}-{threading.get_ident()}" if shared else ""
    tmp = path.with_name(f".{path.name}{own}.codeghost-new")         # otherwise always the same name: a crash leaves one, and the next try replaces it
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())                                    # after a power cut too
        if old is not None:
            shutil.copymode(path, tmp)
            if hasattr(os, "chown") and (old.st_uid, old.st_gid) != (tmp.stat().st_uid, tmp.stat().st_gid):
                try:
                    os.chown(tmp, old.st_uid, old.st_gid)
                except OSError:
                    pass
        waits = [random.uniform(0.01, 0.3) for _ in range(30)] if shared else [0.02, 0.1, 0.5]      # random: or the same runs meet again
        for wait in (*waits, None):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:                                  # Windows, while somebody reads or replaces the old file
                if wait is None:
                    raise
                time.sleep(wait)
    finally:
        tmp.unlink(missing_ok=True)
