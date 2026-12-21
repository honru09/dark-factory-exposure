"""HTTP/1.1 ThreadingHTTPServer for the Exposure Stage 4 backend."""

from __future__ import annotations

import sys
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .errors import ApiError, method_not_allowed, not_found, validation_failed
from .service import ExposureService, HttpResponse
from .store import ExposureStore

MAX_BODY_BYTES = 128 * 1024 * 1024  # 128 MiB safety cap
MAX_DRAIN_BYTES = 64 * 1024  # 64 KiB safe drain cap for 404/405 keep-alive
CLIENT_DISCONNECT_ERRORS = (
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
)


class ExposureHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 256

    def __init__(
        self,
        server_address: tuple[str, int],
        store: ExposureStore,
        service: ExposureService,
    ) -> None:
        self.store = store
        self.service = service
        super().__init__(server_address, ExposureRequestHandler)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.store.close_thread_connection()

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc_type, _exc_val, _exc_tb = sys.exc_info()
        if exc_type is not None and issubclass(exc_type, CLIENT_DISCONNECT_ERRORS):
            return
        super().handle_error(request, client_address)


class ExposureRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    server: ExposureHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _read_body(self) -> bytes:
        te = self.headers.get("Transfer-Encoding", "")
        if "chunked" in te.lower():
            return self._read_chunked_body()

        raw_cl = self.headers.get("Content-Length")
        if raw_cl is None:
            return b""
        try:
            length = int(raw_cl.strip())
        except ValueError as exc:
            self.close_connection = True
            raise validation_failed("Invalid Content-Length header") from exc
        if length < 0 or length > MAX_BODY_BYTES:
            self.close_connection = True
            raise validation_failed("Content-Length out of allowed range")
        if length == 0:
            return b""
        data = self.rfile.read(length)
        if len(data) != length:
            self.close_connection = True
            raise validation_failed("Truncated request body")
        return data

    def _read_chunked_body(self) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            size_line = self.rfile.readline(65536)
            if not size_line:
                self.close_connection = True
                raise validation_failed("Truncated chunked body")
            size_str = size_line.split(b";", 1)[0].strip()
            try:
                chunk_size = int(size_str, 16)
            except ValueError as exc:
                self.close_connection = True
                raise validation_failed("Invalid chunk size") from exc
            if chunk_size < 0 or total + chunk_size > MAX_BODY_BYTES:
                self.close_connection = True
                raise validation_failed("Chunked body exceeds allowed size")
            if chunk_size == 0:
                while True:
                    trailer = self.rfile.readline(65536)
                    if trailer in (b"", b"\r\n", b"\n"):
                        break
                break
            chunk = self.rfile.read(chunk_size)
            if len(chunk) != chunk_size:
                self.close_connection = True
                raise validation_failed("Truncated chunk data")
            crlf = self.rfile.read(2)
            if crlf != b"\r\n":
                self.close_connection = True
                raise validation_failed("Malformed chunk terminator")
            chunks.append(chunk)
            total += chunk_size
        return b"".join(chunks)

    def _send_http_response(self, resp: HttpResponse, head_only: bool = False) -> None:
        self.send_response(resp.status)
        if self.close_connection:
            self.send_header("Connection", "close")
        if resp.status == 204 or resp.body is None:
            self.end_headers()
            return
        self.send_header("Content-Type", resp.content_type)
        self.send_header("Content-Length", str(len(resp.body)))
        self.end_headers()
        if not head_only:
            self.wfile.write(resp.body)

    def _drain_or_close_unread_body(self) -> None:
        """Keep HTTP/1.1 framing synchronized when a route rejects before reading body."""
        te = self.headers.get("Transfer-Encoding")
        if te:
            self.close_connection = True
            return
        raw_cl = self.headers.get("Content-Length")
        if raw_cl is None:
            return
        try:
            length = int(raw_cl.strip())
        except ValueError:
            self.close_connection = True
            return
        if length == 0:
            return
        if length < 0 or length > MAX_DRAIN_BYTES:
            self.close_connection = True
            return
        try:
            drained = self.rfile.read(length)
        except OSError:
            self.close_connection = True
            return
        if len(drained) != length:
            self.close_connection = True

    def _dispatch(self, method: str) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        parts = path.split("/")
        service = self.server.service
        auth_headers = self.headers.get_all("Authorization")
        idem_headers = self.headers.get_all("Idempotency-Key")
        body_consumed = False

        def _consume_body() -> bytes:
            nonlocal body_consumed
            data = self._read_body()
            body_consumed = True
            return data

        try:
            if path == "/health":
                if method not in ("GET", "HEAD"):
                    raise method_not_allowed()
                resp = service.handle_health()
            elif path == "/dashboard":
                if method not in ("GET", "HEAD"):
                    raise method_not_allowed()
                resp = service.handle_dashboard()
            elif path == "/_test/reset":
                if method != "POST":
                    raise method_not_allowed()
                raw_body = _consume_body()
                resp = service.handle_test_reset(raw_body)
            elif path == "/_test/export":
                if method != "GET":
                    raise method_not_allowed()
                resp = service.handle_test_export()
            elif path == "/_test/import":
                if method != "POST":
                    raise method_not_allowed()
                raw_body = _consume_body()
                resp = service.handle_test_import(raw_body)
            elif path == "/tokens":
                if method != "POST":
                    raise method_not_allowed()
                raw_body = _consume_body()
                resp = service.handle_post_tokens(
                    path=path,
                    auth_headers=auth_headers,
                    idempotency_headers=idem_headers,
                    raw_body=raw_body,
                )
            elif path == "/releases":
                if method != "POST":
                    raise method_not_allowed()
                raw_body = _consume_body()
                resp = service.handle_post_releases(
                    path=path,
                    auth_headers=auth_headers,
                    idempotency_headers=idem_headers,
                    raw_body=raw_body,
                )
            elif path == "/advisories":
                if method != "POST":
                    raise method_not_allowed()
                raw_body = _consume_body()
                resp = service.handle_post_advisories(
                    path=path,
                    auth_headers=auth_headers,
                    idempotency_headers=idem_headers,
                    raw_body=raw_body,
                )
            elif len(parts) == 3 and parts[1] == "advisories" and parts[2]:
                if method != "GET":
                    raise method_not_allowed()
                adv_id = urllib.parse.unquote(parts[2])
                resp = service.handle_get_advisory(
                    advisory_id=adv_id,
                    auth_headers=auth_headers,
                )
            elif (
                len(parts) == 4
                and parts[1] == "advisories"
                and parts[2]
                and parts[3] == "exploited"
            ):
                if method != "POST":
                    raise method_not_allowed()
                adv_id = urllib.parse.unquote(parts[2])
                raw_body = _consume_body()
                resp = service.handle_post_advisory_exploited(
                    advisory_id=adv_id,
                    path=f"/advisories/{adv_id}/exploited",
                    auth_headers=auth_headers,
                    idempotency_headers=idem_headers,
                    raw_body=raw_body,
                )
            elif (
                len(parts) == 4
                and parts[1] == "advisories"
                and parts[2]
                and parts[3] == "amendments"
            ):
                if method != "POST":
                    raise method_not_allowed()
                adv_id = urllib.parse.unquote(parts[2])
                raw_body = _consume_body()
                resp = service.handle_post_advisory_amendments(
                    advisory_id=adv_id,
                    path=f"/advisories/{adv_id}/amendments",
                    auth_headers=auth_headers,
                    idempotency_headers=idem_headers,
                    raw_body=raw_body,
                )
            elif (
                len(parts) == 4
                and parts[1] == "advisories"
                and parts[2]
                and parts[3] == "withdrawal"
            ):
                if method != "POST":
                    raise method_not_allowed()
                adv_id = urllib.parse.unquote(parts[2])
                raw_body = _consume_body()
                resp = service.handle_post_advisory_withdrawal(
                    advisory_id=adv_id,
                    path=f"/advisories/{adv_id}/withdrawal",
                    auth_headers=auth_headers,
                    idempotency_headers=idem_headers,
                    raw_body=raw_body,
                )
            elif len(parts) == 3 and parts[1] == "deployments" and parts[2]:
                if method != "GET":
                    raise method_not_allowed()
                dep_id = urllib.parse.unquote(parts[2])
                resp = service.handle_get_deployment(
                    deployment_id=dep_id,
                    auth_headers=auth_headers,
                    raw_query=parsed.query,
                )
            elif (
                len(parts) == 4
                and parts[1] == "deployments"
                and parts[2]
                and parts[3] == "scans"
            ):
                if method != "POST":
                    raise method_not_allowed()
                dep_id = urllib.parse.unquote(parts[2])
                raw_body = _consume_body()
                resp = service.handle_post_deployment_scans(
                    deployment_id=dep_id,
                    path=f"/deployments/{dep_id}/scans",
                    auth_headers=auth_headers,
                    idempotency_headers=idem_headers,
                    raw_body=raw_body,
                )
            elif (
                len(parts) == 4
                and parts[1] == "deployments"
                and parts[2]
                and parts[3] == "changes"
            ):
                if method != "POST":
                    raise method_not_allowed()
                dep_id = urllib.parse.unquote(parts[2])
                raw_body = _consume_body()
                resp = service.handle_post_deployment_changes(
                    deployment_id=dep_id,
                    path=f"/deployments/{dep_id}/changes",
                    auth_headers=auth_headers,
                    idempotency_headers=idem_headers,
                    raw_body=raw_body,
                )
            elif path == "/exposures":
                if method != "GET":
                    raise method_not_allowed()
                resp = service.handle_get_exposures(
                    raw_query=parsed.query,
                    auth_headers=auth_headers,
                )
            elif path == "/summary":
                if method != "GET":
                    raise method_not_allowed()
                resp = service.handle_get_summary(
                    auth_headers=auth_headers,
                    raw_query=parsed.query,
                )
            elif path == "/yanks":
                if method != "POST":
                    raise method_not_allowed()
                raw_body = _consume_body()
                resp = service.handle_post_yanks(
                    path=path,
                    auth_headers=auth_headers,
                    idempotency_headers=idem_headers,
                    raw_body=raw_body,
                )
            elif path == "/freezes":
                if method != "POST":
                    raise method_not_allowed()
                raw_body = _consume_body()
                resp = service.handle_post_freezes(
                    path=path,
                    auth_headers=auth_headers,
                    idempotency_headers=idem_headers,
                    raw_body=raw_body,
                )
            elif path == "/acceptances":
                if method != "POST":
                    raise method_not_allowed()
                raw_body = _consume_body()
                resp = service.handle_post_acceptances(
                    path=path,
                    auth_headers=auth_headers,
                    idempotency_headers=idem_headers,
                    raw_body=raw_body,
                )
            elif path == "/plans":
                if method != "POST":
                    raise method_not_allowed()
                raw_body = _consume_body()
                resp = service.handle_post_plans(
                    path=path,
                    auth_headers=auth_headers,
                    idempotency_headers=idem_headers,
                    raw_body=raw_body,
                )
            else:
                raise not_found()
        except CLIENT_DISCONNECT_ERRORS:
            self.close_connection = True
            return
        except ApiError as err:
            resp = HttpResponse.from_error(err)
        except Exception:
            traceback.print_exc(file=sys.stderr)
            resp = HttpResponse.from_error(
                ApiError(500, "internal_error", "Internal server error")
            )

        if not body_consumed and not self.close_connection:
            self._drain_or_close_unread_body()

        try:
            self._send_http_response(resp, head_only=(method == "HEAD"))
        except CLIENT_DISCONNECT_ERRORS:
            self.close_connection = True

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def do_OPTIONS(self) -> None:
        self._dispatch("OPTIONS")


def create_server(host: str, port: int, data_dir: str) -> ExposureHTTPServer:
    store = ExposureStore(data_dir)
    service = ExposureService(store)
    return ExposureHTTPServer((host, port), store, service)
