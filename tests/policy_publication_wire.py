"""Loopback S3 wire fixture with one conditional create and independent reader."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ssl
from threading import Thread

from acquisition_wire import certificate

POLICY = b'{"apiVersion":"performance.perfeng.io/v1","kind":"PerformancePolicy","metadata":{"name":"checkout-api","version":"1.0.0"}}\n'
PATH = "/perfeng-artifacts/policies/checkout-api/1.0.0/performance-policy.json"


class Store:
    def __init__(self):
        self.object = None
        self.calls = []
        self.writes = 0
        self.lose_reply = True
        self.drop_write = False
        self.read_error = None
        self.race = None

    def request(self, method, path, headers, body):
        actor = headers["Authorization"].split("Credential=")[1].split("/")[0]
        self.calls.append((method, actor, path))
        if path != PATH:
            return 403, b"<Error><Code>AccessDenied</Code></Error>", {}
        if method == "PUT":
            if actor != "fixture-writer":
                return 403, b"<Error><Code>AccessDenied</Code></Error>", {}
            if self.drop_write:
                return None, b"", {}
            if self.race is not None:
                self.object = self.race
            if self.object is not None and headers.get("If-None-Match") == "*":
                return 412, b"<Error><Code>PreconditionFailed</Code></Error>", {}
            self.object = body
            self.writes += 1
            return (None if self.lose_reply else 200), b"", {}
        assert actor == "fixture-reader"
        if self.read_error:
            return self.read_error
        if self.object is None:
            return 404, b"<Error><Code>NoSuchKey</Code></Error>", {}
        end = len(self.object) - 1
        assert headers.get("Range") == f"bytes=0-{len(POLICY) - 1}"
        return 206, self.object, {"Content-Range": f"bytes 0-{end}/{end + 1}"}


@contextmanager
def s3_server(directory, store):
    class Handler(BaseHTTPRequestHandler):
        def execute(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            status, data, headers = store.request(
                self.command, self.path, self.headers, body
            )
            if status is None:
                self.close_connection = True
                return
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = execute
        do_PUT = execute

        def log_message(self, _format, *_args):
            pass

    cert = certificate(directory, "IP:127.0.0.1")
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"https://127.0.0.1:{server.server_port}", cert
        finally:
            server.shutdown()
            thread.join()
