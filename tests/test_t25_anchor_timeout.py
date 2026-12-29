"""T25: Der Anker, der langsamer als TGH_ANCHOR_TIMEOUT_S antwortet (R47, R49, R48).

Echte Ausführung: ein kleiner HTTP-Server mit Zeitverzögerung, httpx als Anker-Client.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import support
from support import DEFAULT_SERVER, DEFAULT_TOOL, make_gateway, make_session, make_store
from toolgatehouse import audit as tgh_audit


class SlowAnchorHandler(BaseHTTPRequestHandler):
    """POST: antwortet erst nach einer Frist; GET: liefert alle Einträge."""

    delay_s = 5.0  # > TGH_ANCHOR_TIMEOUT_S der Tests
    entries: list = []
    sleep_after_n = 10**9  # normal: nie

    def _sleep(self):
        current = len(self.__class__.entries) + 1
        if current > self.__class__.sleep_after_n:
            self.delay_s = 0.0

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        self._sleep()
        import time

        time.sleep(self.delay_s)
        self.__class__.entries.append(body)
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        payload = json.dumps(self.__class__.entries).encode("utf-8")
        self.wfile.write(payload)

    def log_message(self, *args):  # Ruhe im Testlauf
        return


def start_server(delay_s: float, sleep_after_n: int = 10**9) -> tuple[str, object, type]:
    handler = type("H", (SlowAnchorHandler,), {"delay_s": delay_s, "sleep_after_n": sleep_after_n})
    httpd = HTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return f"http://127.0.0.1:{httpd.server_port}", httpd, handler


def test_t25_slow_anchor_fails_before_execution_and_closes_chain(tmp_path):
    url, httpd, _handler = start_server(delay_s=1.0)
    try:
        config = support.read_config(
            tmp_path,
            anchor_path="",
            anchor_url=url,
            anchor_timeout_s=0.2,
        )
        executor = support.SpyExecutor(result={"x": 1})
        gateway = make_gateway(tmp_path, config=config, executor=executor)
        _, session = make_session(make_store(tmp_path))
        result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
        # Vor der Ausführung endet der Aufruf (R49); nichts läuft.
        assert result.ok is False
        assert result.code == "audit_failed"
        assert executor.calls == []
        lines = support.read_audit(tmp_path / "audit.jsonl")
        assert [line["decision"] for line in lines][-2:] == ["allowed", "audit_failed"]
        ok, message = tgh_audit.verify_chain(str(tmp_path / "audit.jsonl"))
        assert ok is True, message
        # `audit verify --anchor` besteht: beide Zeilen brauchen keinen Ankereintrag.
        ok, message = tgh_audit.verify_anchor(
            str(tmp_path / "audit.jsonl"), url, config.anchor_timeout_s
        )
        assert ok is True, (ok, message)
    finally:
        httpd.shutdown()


def test_t25_after_execution_result_line_stays_and_result_reaches_caller(tmp_path):
    """Scheitert der Anker auf der tool_result-Zeile, bleibt die Zeile stehen und
    der Aufruf liefert sein Ergebnis (R49)."""
    sink = support.FaultySink(
        str(tmp_path / "audit.jsonl"),
        anchor_path=str(tmp_path / "anchor.jsonl"),
        fail_anchor=("tool_result",),
    )
    gateway = make_gateway(
        tmp_path, auditor=sink, executor=support.SpyExecutor(result={"fertig": 7})
    )
    _, session = make_session(make_store(tmp_path))
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    # Die Antwort ändert sich nicht.
    assert result.ok is True
    assert result.value == {"fertig": 7}
    lines = support.read_audit(tmp_path / "audit.jsonl")
    assert [line["decision"] for line in lines] == ["session_start", "allowed", "tool_result"]
