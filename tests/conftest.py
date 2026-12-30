"""Prüflauf-Abschluss: schliesst Ablagen, die ST4-Prüfstände im Test eröffnen (R57).

Die Menge der sonst unbesorgten SQLite-Verbindungen aus den Proxy-Prüfständen
wurde in ST1 bis ST3 durch `finally: store.close()` am Rand gehalten; hier läuft
das gleiche Sammeln über einen Beobachter der Helferdatei.
"""

from __future__ import annotations

import pytest
import support_proxy


@pytest.fixture(autouse=True)
def close_tracked_stores():
    yield
    support_proxy.close_tracked_stores()
