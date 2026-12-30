"""T26 (R29, R30): Anlegen liefert `id` und Digest; gleiche Werte, gleicher Digest."""

from __future__ import annotations

import support
from support import ref_args_sha256, ref_digest
from support_approval import post_request, service, sqlite_state

SERVER = support.DEFAULT_SERVER
TOOL = support.DEFAULT_TOOL


def test_t26_creation_returns_id_digest_and_pending(tmp_path):
    with service(tmp_path) as (_app, client):
        response = post_request(client, args={"n": 1})
        assert response.status_code == 200
        body = response.json()
        assert body.keys() == {"id", "digest", "state", "request_reason", "decision_reason"}
        assert body["state"] == "pending"
        assert body["decision_reason"] == ""
        assert body["request_reason"]
        assert body["id"]
        assert body["digest"] == ref_digest("bot", SERVER, TOOL, {"n": 1})


def test_t26_same_values_same_digest_and_same_id(tmp_path):
    """Zweiter Aufruf mit denselben Werten liefert dieselbe Anfrage (R29)."""
    with service(tmp_path) as (_app, client):
        first = post_request(client, args={"n": 1}).json()
        second = post_request(client, args={"n": 1}).json()
        assert first["id"] == second["id"]
        assert first["digest"] == second["digest"]


def test_t26_changed_arg_changes_digest_and_id(tmp_path):
    with service(tmp_path) as (_app, client):
        first = post_request(client, args={"n": 1}).json()
        second = post_request(client, args={"n": 2}).json()
        assert first["id"] != second["id"]
        assert first["digest"] != second["digest"]
        assert second["digest"] == ref_digest("bot", SERVER, TOOL, {"n": 2})


def test_t26_args_sha256_stays_in_the_store(tmp_path):
    """args_sha256 steht nur in der Ablage, nicht in der Antwort (R29, R30)."""
    with service(tmp_path) as (_app, client):
        body = post_request(client, args={"n": 7}).json()
    rows = sqlite_state(str(tmp_path / "sessions.db"), "SELECT args_sha256 FROM approvals")
    assert len(rows) == 1
    assert rows[0][0] == ref_args_sha256({"n": 7})
    assert "args_sha256" not in body
