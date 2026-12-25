"""The only way out while packages are prepared: a small server on this computer that fetches from the public package registries.

The preparing container has no internet of its own (on Linux it cannot reach anything else; on Docker Desktop it is only not told how).
It asks this server, and the server asks the registry, by GET, for package paths. Every download is written down with its checksum.
Because this computer does the fetching, its own proxy and certificates count, and nothing has to be set up in the container.
"""
from __future__ import annotations

import hashlib
import http.server
import os
import re
import threading
import time
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

PYPI, PYPI_FILES = "https://pypi.org/simple/", "https://files.pythonhosted.org/"
# path prefix -> registry. The longest prefix wins.
ROUTES: Dict[str, Dict[str, str]] = {
    "pytest": {"/simple/": PYPI, "/files/": PYPI_FILES},
    "npm": {"/": "https://registry.npmjs.org/"},
    "maven": {"/": "https://repo1.maven.org/maven2/"},
    "go": {"/": "https://proxy.golang.org/"},
}
REDIRECTS = {"pypi.org", "files.pythonhosted.org", "registry.npmjs.org", "repo1.maven.org", "repo.maven.apache.org", "proxy.golang.org", "storage.googleapis.com"}
# A company's own copy of a registry, or another mirror: CODEGHOST_MAVEN_MIRROR=https://... The person sets it; a repository cannot.
MIRRORS = {"npm": "CODEGHOST_NPM_MIRROR", "maven": "CODEGHOST_MAVEN_MIRROR", "go": "CODEGHOST_GO_MIRROR"}
MAX_BYTES = 3 * 2 ** 30


class _OnlyRegistries(urllib.request.HTTPRedirectHandler):
    def __init__(self, hosts):
        self.hosts = hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        where = urlsplit(newurl)
        if where.scheme != "https" or where.hostname not in self.hosts:
            raise urllib.error.HTTPError(newurl, 403, "redirected to an address that is not a package registry", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Registry:
    """``with Registry("npm", host) as r: r.url`` is reachable from the container for as long as the block lasts."""

    def __init__(self, kind: str, bind: str = "127.0.0.1", seen_as: Optional[str] = None, max_bytes: int = MAX_BYTES):
        mirror = os.environ.get(MIRRORS.get(kind, ""), "").strip()
        self.routes = [("/", mirror.rstrip("/") + "/")] if mirror else sorted(ROUTES[kind].items(), key=lambda r: -len(r[0]))
        self.hosts = REDIRECTS | {urlsplit(base).hostname for _, base in self.routes}
        self.downloads: List[Dict] = []
        self.problems: List[str] = []                                # the registry could not be reached
        self.left, self._lock = max_bytes, threading.Lock()
        self._opener = urllib.request.build_opener(_OnlyRegistries(self.hosts))
        registry = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                registry._answer(self, True)

            def do_HEAD(self):
                registry._answer(self, False)

            def log_message(self, *_):
                pass
        self._server = http.server.ThreadingHTTPServer((bind, 0), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        self.host = seen_as or bind
        self.url = f"http://{self.host}:{self.port}"

    def __enter__(self) -> "Registry":
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_) -> None:
        self._server.shutdown()
        self._server.server_close()

    def upstream(self, path: str) -> str:
        """The registry's address for a request, or '' when it is not a package path."""
        if not re.match(r"^/[\w./@+~%!=-]*$", path) or ".." in re.sub(r"%2e", ".", path, flags=re.I):
            return ""
        return next((base + path[len(prefix):] for prefix, base in self.routes if path.startswith(prefix)), "")

    def _open(self, url: str, accept: str):
        for wait in (1, 3, None):
            try:
                return self._opener.open(urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "codeghost"}), timeout=60)
            except urllib.error.HTTPError as exc:
                if exc.code < 500 and exc.code != 429 or wait is None:
                    raise
            except (urllib.error.URLError, OSError):
                if wait is None:
                    raise
            time.sleep(wait)

    def _answer(self, handler, body: bool) -> None:
        path = handler.path.split("?", 1)[0]
        url = self.upstream(path)
        if not url:
            return self._say(handler, 403)
        if self.left <= 0:
            return self._say(handler, 507)
        started = False
        try:
            with self._open(url, handler.headers.get("Accept", "*/*")) as answer:
                kind = answer.headers.get("Content-Type", "application/octet-stream")
                if path.startswith("/simple/"):
                    data = answer.read(100 * 2 ** 20).replace(PYPI_FILES.encode(), f"{self.url}/files/".encode())
                    self._head(handler, kind, len(data))
                    if body:
                        handler.wfile.write(data)
                    return
                length = answer.headers.get("Content-Length")
                if length is None:
                    data = answer.read(200 * 2 ** 20)
                    self._head(handler, kind, len(data))
                    if body:
                        self._note(url, len(data), hashlib.sha256(data).hexdigest())
                        handler.wfile.write(data)
                    return
                self._head(handler, kind, int(length))
                if not body:
                    return
                started, size, digest = True, 0, hashlib.sha256()
                chunk = answer.read(1 << 18)
                while chunk:
                    digest.update(chunk)
                    size += len(chunk)
                    following = answer.read(1 << 18)
                    if not following:                                # written down before the caller has it all
                        self._note(url, size, digest.hexdigest())
                    handler.wfile.write(chunk)
                    chunk = following
        except urllib.error.HTTPError as exc:
            # Maven Central also answers a caller it holds back with "404, try again later"; that is not a missing package.
            if exc.code == 429 or exc.code >= 500 or exc.headers.get("Retry-After"):
                self.problems.append(f"{urlsplit(url).hostname}: " + ("too many requests from this network, try again later" if exc.code < 500 else f"error {exc.code}"))
            self._say(handler, exc.code)
        except (BrokenPipeError, ConnectionResetError):
            handler.close_connection = True
        except (urllib.error.URLError, OSError) as exc:
            self.problems.append(f"{urlsplit(url).hostname}: {getattr(exc, 'reason', exc)}")
            if started:                                              # half a file is on its way: only hanging up says that it is broken
                handler.close_connection = True
            else:
                self._say(handler, 502)

    def _note(self, url: str, size: int, digest: str) -> None:
        with self._lock:
            self.left -= size
            if re.search(r"\.(?:whl|gz|zip|tgz|jar|pom|mod|info)$", urlsplit(url).path):
                self.downloads.append({"url": url, "bytes": size, "sha256": digest})

    @staticmethod
    def _head(handler, kind: str, length: int) -> None:
        handler.send_response(200)
        handler.send_header("Content-Type", kind)
        handler.send_header("Content-Length", str(length))
        handler.end_headers()

    @staticmethod
    def _say(handler, code: int) -> None:
        try:
            handler.send_response(code)
            handler.send_header("Content-Length", "0")
            handler.end_headers()
        except OSError:
            pass


def split_host(url: str) -> Tuple[str, int]:
    parts = urlsplit(url)
    return parts.hostname or "", parts.port or 80
