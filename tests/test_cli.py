import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from awsscan import cli


@contextmanager
def serve(body: bytes):
    """A tiny web server on 127.0.0.1 that answers every request with `body`."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def test_starting_twice_reuses_the_running_dashboard(tmp_path, capsys):
    with serve(b"<title>Overview \xc2\xb7 AWS Misconfiguration Scanner</title>") as port:
        assert not cli._port_is_free(port)
        assert cli._dashboard_running_on(port)
        code = cli.main(["--port", str(port), "--no-browser", "--data-dir", str(tmp_path)])
    assert code == 0
    assert "already running" in capsys.readouterr().out


def test_port_used_by_another_program(tmp_path, capsys):
    with serve(b"<title>Something else</title>") as port:
        assert not cli._dashboard_running_on(port)
        code = cli.main(["--port", str(port), "--no-browser", "--data-dir", str(tmp_path)])
    assert code == 1
    assert "in use by another program" in capsys.readouterr().err
