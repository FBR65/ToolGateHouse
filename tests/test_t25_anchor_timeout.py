"""T25: Der Anker, der langsamer als TGH_ANCHOR_TIMEOUT_S antwortet (R47, R49, R48).

Echte Ausführung: ein kleiner HTTP-Server mit Zeitverzögerung, httpx als Anker-Client.
"""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import support
from support import DEFAULT_SERVER, DEFAULT_TOOL, make_gateway, make_session, make_store

from toolgatehouse import audit as tgh_audit


class SlowAnchorHandler(BaseHTTPRequestHandler):
    """POST: verzögert ab einer Eintragsnummer; GET: liefert alle Einträge."""

    delay_s = 5.0  # > TGH_ANCHOR_TIMEOUT_S der Tests
    slow_from_n = 10**9  # normal: nie langsam

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        if len(type(self).entries) + 1 >= type(self).slow_from_n:
            time.sleep(type(self).delay_s)
        type(self).entries.append(body)
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        payload = json.dumps(type(self).entries).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):  # Ruhe im Testlauf
        return


def start_server(delay_s: float, slow_from_n: int = 10**9):
    handler = type(
        "H", (SlowAnchorHandler,), {"delay_s": delay_s, "slow_from_n": slow_from_n, "entries": []}
    )
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return f"http://127.0.0.1:{httpd.server_port}", httpd, handler


def test_t25_slow_anchor_fails_before_execution_and_closes_chain(tmp_path):
    """Erste Zeile geht schnell durch; die allowed-Zeile hängt > Zeitlimit.
    Darauf folgt die Schliesszeile; nichts läuft (R49); die Paarung braucht
    keinen Ankereintrag, die Prüfung besteht (R48)."""
    url, httpd, _handler = start_server(delay_s=1.0, slow_from_n=2)
    try:
        config = support.read_config(
            tmp_path, anchor_path="", anchor_url=url, anchor_timeout_s=0.2,
        )
        executor = support.SpyExecutor(result={"x": 1})
        gateway = make_gateway(tmp_path, config=config, executor=executor)
        _, session = make_session(make_store(tmp_path))
        result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
        assert result.ok is False, result.text
        assert result.code == "audit_failed"
        assert executor.calls == []
        lines = support.read_audit(tmp_path / "audit.jsonl")
        assert [line["decision"] for line in lines][-2:] == ["allowed", "audit_failed"]
        ok, message = tgh_audit.verify_chain(str(tmp_path / "audit.jsonl"))
        assert ok is True, message
        # Prüfung gegen den echten Anker-URL: beide Zeilen brauchen keinen Eintrag.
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
    assert [line["decision"] for line in lines] == [
        "session_start", "allowed", "tool_result", "evidence"
    ]


def test_t25_verification_reads_anchor_via_get(tmp_path):
    """Ein schneller Anker-URL-Endpunkt trägt alle Einträge; GET liefert die Liste."""
    url, httpd, _handler = start_server(delay_s=0.0, slow_from_n=10**9)
    try:
        config = support.read_config(
            tmp_path, anchor_path="", anchor_url=url, anchor_timeout_s=2.0,
        )
        gateway = make_gateway(tmp_path, config=config, executor=support.SpyExecutor())
        _, session = make_session(make_store(tmp_path))
        gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
        entries = tgh_audit._read_anchor_entries(url, 2.0)
        assert isinstance(entries, list) and len(entries) == 4
        ok, message = tgh_audit.verify_anchor(str(tmp_path / "audit.jsonl"), url, 2.0)
        assert ok is True, message
    finally:
        httpd.shutdown()
