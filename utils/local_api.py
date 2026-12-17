"""Loopback HTTPS transport for the external read use cases."""

import json
import os
import socket
import ssl
from contextlib import suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import TCPServer
from threading import BoundedSemaphore, Thread, Timer

from password_safe.application import MAX_VAULT_PAGE_SIZE, PasswordSafe
from password_safe.ports import VaultLockedError

API_HOST = "127.0.0.1"
API_PORT = 37651
API_CIPHER = "ECDHE-PSK-CHACHA20-POLY1305"
RECORDS_PATH = "/v1/records/search"
PASSWORD_PATH = "/v1/records/password"
VAULT_RECORDS_PATH = "/v1/vault/records"
MAX_REQUEST_BYTES = 4096
MAX_RESPONSE_BYTES = 256 * 1024


def configure_tls(context: ssl.SSLContext) -> None:
    if not ssl.HAS_PSK:
        raise OSError("Эта сборка Python не поддерживает TLS-PSK")
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.options |= ssl.OP_NO_TICKET | ssl.OP_NO_RENEGOTIATION
    context.set_ciphers(API_CIPHER)


def interrupt_connection(connection: socket.socket) -> None:
    with suppress(OSError):
        connection.shutdown(socket.SHUT_RDWR)


class _Server(ThreadingHTTPServer):
    def __init__(self, app: PasswordSafe, port: int):
        self.app = app
        self._workers = BoundedSemaphore(4)
        super().__init__((API_HOST, port), _Handler)

    def server_bind(self) -> None:
        # Windows SO_REUSEADDR can let a second process bind the same address.
        if os.name == "nt":
            self.allow_reuse_address = False
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        TCPServer.server_bind(self)
        self.server_name = API_HOST
        self.server_port = self.server_address[1]

    def process_request(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        if not self._workers.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except RuntimeError:
            self._workers.release()
            self.shutdown_request(request)

    def process_request_thread(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            configure_tls(context)
            client_id = ""

            def lookup(identity: str | None) -> bytes:
                nonlocal client_id
                client_id = identity or ""
                return self.app.external_key_for(client_id)

            context.set_psk_server_callback(lookup)
            with context.wrap_socket(request, server_side=True, do_handshake_on_connect=False) as connection:
                connection.settimeout(2)
                deadline = Timer(5, interrupt_connection, args=(connection,))
                deadline.daemon = True
                deadline.start()
                try:
                    connection.do_handshake()
                    connection.psk_client_id = client_id
                    self.finish_request(connection, client_address)
                finally:
                    deadline.cancel()
        except (OSError, ValueError):
            # Parsing and TLS failures can contain client-supplied data.
            pass
        finally:
            self.shutdown_request(request)
            self._workers.release()


class _Handler(BaseHTTPRequestHandler):
    server: _Server
    request: ssl.SSLSocket

    def log_message(self, format: str, *args: object) -> None:
        pass

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        self._json(code, {"error": "invalid_request"})

    def do_POST(self) -> None:
        hosts = self.headers.get_all("Host")
        if hosts != [f"{API_HOST}:{self.server.server_port}"] or "Origin" in self.headers:
            self.send_error(400)
            return
        if self.path not in (RECORDS_PATH, PASSWORD_PATH, VAULT_RECORDS_PATH):
            self.send_error(404)
            return
        if (
            "Transfer-Encoding" in self.headers
            or self.headers.get_all("Content-Type") != ["application/json"]
            or len(self.headers.get_all("Content-Length", [])) != 1
        ):
            self.send_error(400)
            return
        try:
            length = int(self.headers["Content-Length"])
            if not 0 < length <= MAX_REQUEST_BYTES:
                raise ValueError
            body = json.loads(self.rfile.read(length))
            if not isinstance(body, dict):
                raise ValueError
        except (ValueError, RecursionError):
            self.send_error(400)
            return

        try:
            with self._read(body) as result:
                if result is None:
                    self._json(404, {"error": "record_not_found"})
                else:
                    self._json(200, result)
        except ValueError:
            self.send_error(400)
        except (VaultLockedError, PermissionError):
            self._json(403, {"error": "access_denied"})

    def _read(self, body: dict[str, object]):
        app = self.server.app
        client_id = self.request.psk_client_id
        if self.path == VAULT_RECORDS_PATH:
            if body.keys() - {"offset", "limit", "include_passwords"}:
                raise ValueError
            return app.external_vault_page(
                client_id, body.get("offset", 0), body.get("limit", MAX_VAULT_PAGE_SIZE),
                body.get("include_passwords", False),
            )
        site = body.get("site")
        if "site" in body and not isinstance(site, str):
            raise ValueError
        if self.path == RECORDS_PATH:
            if body.keys() != {"site"}:
                raise ValueError
            return app.external_read(client_id, site, None)
        record_id = body.get("id")
        if body.keys() not in ({"id"}, {"id", "site"}) or not isinstance(record_id, str) or not record_id:
            raise ValueError
        return app.external_read(client_id, site, record_id)

    def _json(self, code: int, body: dict[str, object]) -> None:
        payload = json.dumps(body).encode("ascii")
        if len(payload) > MAX_RESPONSE_BYTES:
            code, payload = 413, b'{"error":"response_too_large"}'
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)


class LocalApiServer:
    def __init__(self, app: PasswordSafe, port: int = API_PORT):
        self._app = app
        self._port = port
        self._server: _Server | None = None

    @property
    def port(self) -> int | None:
        return self._server.server_port if self._server else None

    def start(self) -> None:
        if self._server is not None:
            return
        configure_tls(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
        server = _Server(self._app, self._port)
        try:
            Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        except RuntimeError:
            server.server_close()
            raise OSError("Не удалось запустить локальный API") from None
        self._server = server

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
