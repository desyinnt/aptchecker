"""A small HTTP server for the web UI. Standard library only.

It can start audits, which costs money, and it holds unpublished code. So:
  * it only ever listens on this machine (for remote use, an SSH tunnel does the job),
  * the Host header has to be a local one, which stops DNS rebinding,
  * every change needs a token that only our own page knows, which stops other sites from posting here,
  * API keys are never shown, asked for or accepted; they come from the environment, as on the command line.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import secrets
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from typing import Any, Callable
from urllib.parse import parse_qs, quote, urlsplit

from .. import __version__
from ..llm import PROVIDERS, LLMProvider, get_provider
from ..llm.anthropic_provider import DEFAULT_ANTHROPIC_MODEL
from ..llm.openai_provider import PRESETS
from ..report import to_html, to_markdown, to_sarif
from ..tools.static import tool_available
from .jobs import FINISHED, JobStore

log = logging.getLogger("aptchecker.web")

MAX_BODY = 10_000_000
ASSETS = {"app.js": "text/javascript", "texts.js": "text/javascript", "examples.js": "text/javascript",
          "style.css": "text/css"}
DOWNLOADS: dict[str, tuple[str, Callable]] = {
    "json": ("application/json", lambda r: r.model_dump_json(indent=2)),
    "md": ("text/markdown", to_markdown),
    "html": ("text/html", to_html),
    "sarif": ("application/json", lambda r: json.dumps(to_sarif(r), indent=2)),
}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class ApiError(Exception):
    def __init__(self, status: HTTPStatus, message: str):
        super().__init__(message)
        self.status = status


def read_asset(name: str) -> str:
    return resources.files(__package__).joinpath("static", name).read_text(encoding="utf-8")


def environment() -> dict:
    """What the page needs to know. For keys that's only whether one is set."""
    keys = {"anthropic": ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"),
            **{name: (preset.key_env,) for name, preset in PRESETS.items()}}
    providers = [{"name": name, "key_env": keys[name][0], "key_set": any(os.environ.get(k) for k in keys[name]),
                  "default_model": DEFAULT_ANTHROPIC_MODEL if name == "anthropic" else PRESETS[name].default_model}
                 for name in PROVIDERS]
    return {"version": __version__, "providers": providers,
            "default_provider": os.environ.get("APTCHECKER_PROVIDER", "anthropic"),
            "tools": {"builtin": True, "slither": tool_available("slither"), "mythril": tool_available("myth")}}


class Handler(BaseHTTPRequestHandler):
    server: "WebServer"
    server_version = "aptchecker"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, format: str, *args: Any) -> None:
        log.info("%s %s", self.address_string(), format % args)

    def _send(self, body: str | bytes, content_type: str, status: int = 200, headers: dict | None = None) -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if self.close_connection:
            self.send_header("Connection", "close")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, value: Any, status: int = 200) -> None:
        self._send(json.dumps(value, ensure_ascii=False), "application/json", status)

    def _dispatch(self, route: Callable[[str, dict], None]) -> None:
        try:
            if self.headers.get("Host", "").lower() not in self.server.allowed_hosts:
                raise ApiError(HTTPStatus.FORBIDDEN, "This server only answers requests for localhost.")
            url = urlsplit(self.path)
            route(url.path, parse_qs(url.query))
        except ApiError as exc:
            self.close_connection = True  # the request body may still be unread
            self._json({"error": str(exc)}, exc.status)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            log.exception("error while handling %s", self.path)
            self.close_connection = True
            self._json({"error": "Internal error, see the terminal."}, 500)

    def do_GET(self) -> None:
        self._dispatch(self._get)

    def do_POST(self) -> None:
        self._dispatch(self._post)

    def _job(self, job_id: str):
        job = self.server.store.get(job_id)
        if job is None:
            raise ApiError(HTTPStatus.NOT_FOUND, "No such audit.")
        return job

    def _get(self, path: str, query: dict) -> None:
        store = self.server.store
        parts = path.strip("/").split("/")
        if path == "/":
            self._send(read_asset("index.html").replace("{{token}}", self.server.token), "text/html")
        elif len(parts) == 2 and parts[0] == "static" and parts[1] in ASSETS:
            self._send(read_asset(parts[1]), ASSETS[parts[1]])
        elif path == "/api/environment":
            self._json(environment())
        elif path == "/api/audits":
            self._json([job.summary() for job in store.list()])
        elif len(parts) == 3 and parts[:2] == ["api", "audits"]:
            job = self._job(parts[2])
            after = query.get("after", ["0"])[0]
            if not after.isdecimal():
                raise ApiError(HTTPStatus.BAD_REQUEST, "after has to be a number.")
            status = job.status  # read before the events, so a finished audit always comes with all of them
            events = store.events(job, int(after))
            report = store.report(job) if status in FINISHED else None
            self._json({**job.summary(), "status": status, "events": events, "next": int(after) + len(events),
                        "report": report.model_dump(mode="json") if report else None})
        elif len(parts) == 4 and parts[:2] == ["api", "audits"] and parts[3] == "source":
            self._json(store.sources(self._job(parts[2])))
        elif len(parts) == 4 and parts[:2] == ["api", "audits"] and parts[3].startswith("report."):
            self._download(self._job(parts[2]), parts[3].removeprefix("report."))
        else:
            raise ApiError(HTTPStatus.NOT_FOUND, "Not found.")

    def _download(self, job, kind: str) -> None:
        report = self.server.store.report(job)
        if kind not in DOWNLOADS or report is None:
            raise ApiError(HTTPStatus.NOT_FOUND, "No such report.")
        content_type, render = DOWNLOADS[kind]
        name = quote(job.name.rsplit("/", 1)[-1].removesuffix(".sol") + "." + kind)
        self._send(render(report), content_type, headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{name}"})

    def _body(self) -> dict:
        length = self.headers.get("Content-Length", "")
        if not length.isdecimal():
            raise ApiError(HTTPStatus.LENGTH_REQUIRED, "Content-Length is missing.")
        if int(length) > MAX_BODY:
            raise ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "That upload is too large.")
        try:
            body = json.loads(self.rfile.read(int(length)) or b"{}")
        except ValueError:
            body = None
        if not isinstance(body, dict):
            raise ApiError(HTTPStatus.BAD_REQUEST, "Expected a JSON object.")
        return body

    def _post(self, path: str, _query: dict) -> None:
        if not hmac.compare_digest(self.headers.get("X-Aptchecker-Token", "").encode(), self.server.token.encode()):
            raise ApiError(HTTPStatus.FORBIDDEN, "Missing or stale token. Reload the page.")
        store = self.server.store
        body = self._body()
        parts = path.strip("/").split("/")
        try:
            if path == "/api/audits":
                job = store.submit(body.get("files"), body.get("main"), body.get("options", {}))
                self._json(job.summary(), HTTPStatus.CREATED)
            elif len(parts) == 4 and parts[:2] == ["api", "audits"] and parts[3] in ("cancel", "delete"):
                job = self._job(parts[2])
                (store.cancel if parts[3] == "cancel" else store.delete)(job)
                self._json({"ok": True})
            else:
                raise ApiError(HTTPStatus.NOT_FOUND, "Not found.")
        except ValueError as exc:
            raise ApiError(HTTPStatus.BAD_REQUEST, str(exc)) from exc


class WebServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int, store: JobStore):
        super().__init__(("127.0.0.1", port), Handler)
        self.store = store
        self.token = secrets.token_urlsafe(24)
        self.allowed_hosts = {f"127.0.0.1:{self.server_port}", f"localhost:{self.server_port}"}

    def server_close(self) -> None:
        super().server_close()
        self.store.close()


def create_server(port: int = 0, *, root: str = "aptchecker-report/web", cache_dir: str | None = None,
                  static_cache: bool | None = None,
                  provider_factory: Callable[..., LLMProvider] = get_provider) -> WebServer:
    return WebServer(port, JobStore(root, provider_factory=provider_factory, cache_dir=cache_dir,
                                    static_cache=static_cache))


def serve(port: int, root: str, cache_dir: str | None = None, static_cache: bool | None = None,
          open_browser: bool = False) -> int:
    server = create_server(port, root=root, cache_dir=cache_dir, static_cache=static_cache)
    url = f"http://127.0.0.1:{server.server_port}/"
    print(f"aptchecker UI on {url}  (Ctrl+C to stop)\nAudits are kept in {server.store.root}", flush=True)
    if open_browser:
        import webbrowser

        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        server.server_close()
    return 0
