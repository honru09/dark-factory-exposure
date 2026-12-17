"""HTTP/1.1 ThreadingHTTPServer for the Exposure Stage 1 backend."""

from __future__ import annotations

import sys
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .errors import ApiError, method_not_allowed, not_found, validation_failed
from .service import ExposureService, HttpResponse
from .store import ExposureStore

MAX_BODY_BYTES = 64 * 1024 * 1024  # 64 MiB safety cap


class ExposureHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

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


class ExposureRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: ExposureHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        # Never log tokens or request payloads; keep stdout/stderr quiet under load.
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
                raise validation_failed("Truncated chunked body")
            size_str = size_line.split(b";", 1)[0].strip()
            try:
                chunk_size = int(size_str, 16)
            except ValueError as exc:
                raise validation_failed("Invalid chunk size") from exc
            if chunk_size < 0 or total + chunk_size > MAX_BODY_BYTES:
                raise validation_failed("Chunked body exceeds allowed size")
            if chunk_size == 0:
                while True:
                    trailer = self.rfile.readline(65536)
                    if trailer in (b"", b"\r\n", b"\n"):
                        break
                break
            chunk = self.rfile.read(chunk_size)
            if len(chunk) != chunk_size:
                raise validation_failed("Truncated chunk data")
            crlf = self.rfile.read(2)
            if crlf != b"\r\n":
                raise validation_failed("Malformed chunk terminator")
            chunks.append(chunk)
            total += chunk_size
        return b"".join(chunks)

    def _send_http_response(self, resp: HttpResponse, head_only: bool = False) -> None:
        self.send_response(resp.status)
        if resp.status == 204 or resp.body is None:
            self.end_headers()
            return
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(resp.body)))
        self.end_headers()
        if not head_only:
            self.wfile.write(resp.body)

    def _dispatch(self, method: str) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        service = self.server.service

        try:
            if path == "/health":
                if method not in ("GET", "HEAD"):
                    raise method_not_allowed()
                resp = service.handle_health()
            elif path == "/_test/reset":
                if method != "POST":
                    raise method_not_allowed()
                raw_body = self._read_body()
                resp = service.handle_test_reset(raw_body)
            elif path == "/tokens":
                if method != "POST":
                    raise method_not_allowed()
                raw_body = self._read_body()
                resp = service.handle_post_tokens(
                    path=path,
                    auth_headers=self.headers.get_all("Authorization"),
                    idempotency_headers=self.headers.get_all("Idempotency-Key"),
                    raw_body=raw_body,
                )
            elif path == "/releases":
                if method != "POST":
                    raise method_not_allowed()
                raw_body = self._read_body()
                resp = service.handle_post_releases(
                    path=path,
                    auth_headers=self.headers.get_all("Authorization"),
                    idempotency_headers=self.headers.get_all("Idempotency-Key"),
                    raw_body=raw_body,
                )
            else:
                raise not_found()
        except ApiError as err:
            resp = HttpResponse.from_error(err)
        except Exception:
            traceback.print_exc(file=sys.stderr)
            resp = HttpResponse.from_error(
                ApiError(500, "internal_error", "Internal server error")
            )

        self._send_http_response(resp, head_only=(method == "HEAD"))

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
