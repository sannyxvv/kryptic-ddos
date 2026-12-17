"""Headless drive of the dashboard path: fake tty, stub key reader, real engine.

    $env:DASH_OUT="dash_l4.out"; python test_dash.py l4
    $env:DASH_OUT="dash_l7.out"; python test_dash.py l7 http://127.0.0.1:8099/
"""
import os
import sys
import time

import ddos
import ui


class DummyKeys:
    def raw(self): pass
    def cooked(self): pass
    def poll(self, timeout=0.0):
        time.sleep(0.1)
        return None
    def blocking(self):
        return "q"


class FakeTTY:
    """Real utf-8 file, claims to be a terminal so the dashboard path engages."""
    def __init__(self, fh):
        self._fh = fh

    def write(self, s):
        return self._fh.write(s)

    def flush(self):
        self._fh.flush()

    @property
    def buffer(self):
        return self._fh.buffer

    @property
    def encoding(self):
        return "utf-8"

    def isatty(self):
        return True


ui.Keys = DummyKeys
ddos.ui.Keys = DummyKeys


def main():
    which = sys.argv[1] if len(sys.argv) > 1 else "l4"
    outpath = os.environ.get("DASH_OUT")
    if outpath:
        sys.stdout = FakeTTY(open(outpath, "w", encoding="utf-8", errors="replace"))

    if which == "l4":
        cfg = ddos.base_cfg(ddos.by_key("udp"), "127.0.0.1", 9999, 3)
        cfg["workers"] = 2
        res = ddos.run_cfg(cfg, "cyan")
    else:
        cfg = ddos.base_cfg(ddos.by_key("get"), None, None, 3)
        cfg = ddos.parse_url(cfg, sys.argv[2])
        cfg["concurrency"] = 20
        cfg["pipeline"] = 4
        cfg["read"] = 128
        res = ddos.run_cfg(cfg, "cyan")

    ui.out("\nDASHBOARD_RESULT=" + str(res) + "\n")


if __name__ == "__main__":
    main()
