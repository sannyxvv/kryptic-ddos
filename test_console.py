"""Drive the wizard end-to-end: help, jump straight to udp, run, exit."""
import os
import sys
import time

import ddos
import ui

SCRIPT = []
for line in ("help", "udp", "127.0.0.1", "9999", "2", "2", "exit"):
    SCRIPT.extend(list(line) + ["enter"])


class ScriptedKeys:
    def __init__(self):
        self.i = 0

    def raw(self): pass

    def cooked(self): pass

    def poll(self, timeout=0.0):
        time.sleep(0.02)
        if self.i < len(SCRIPT):
            k = SCRIPT[self.i]
            self.i += 1
            return k
        time.sleep(0.05)
        return "esc"

    def blocking(self):
        return self.poll()


class FakeTTY:
    def __init__(self, fh):
        self._fh = fh

    def write(self, s):
        return self._fh.write(s)

    def flush(self):
        return self._fh.flush()

    @property
    def buffer(self):
        return self._fh.buffer

    def isatty(self):
        return True


def main():
    outpath = os.environ.get("CON_OUT", "console.out")
    fh = open(outpath, "w", encoding="utf-8", errors="replace")
    real = sys.stdout
    sys.stdout = FakeTTY(fh)
    for target in (ui, ddos.ui):
        target.Keys = ScriptedKeys
    try:
        ddos.console("penguin")
    finally:
        sys.stdout = real
        fh.close()
    print("CONSOLE_EXIT ok, bytes:", os.path.getsize(outpath))


if __name__ == "__main__":
    main()
