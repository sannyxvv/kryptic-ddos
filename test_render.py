"""Headless render check: art tiers, prompt style, nothing over-width."""
import random
import re
import sys

import ddos
import ui


def strip(s):
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", s)


def main():
    ui.init()
    sys.stdout.isatty = lambda: True
    theme = ui.Theme("penguin")
    print("theme:", theme.name, "| themes:", ui.THEMES)

    sizes = ((140, 40), (120, 38), (108, 38), (100, 30), (96, 26), (90, 24))
    for W, H in sizes:
        hist = []
        v = 210000
        random.seed(7)
        for _ in range(W - 14):
            v += random.randint(-46000, 50000)
            hist.append(max(0, v))
        st = dict(layer="l4", method_label="UDP flood", target="10.0.0.5:53",
                  source="local socket", sent=34112882, errors=0, workers=8,
                  alive=8, paused=False, elapsed=83, rate=hist[-1],
                  peak=max(hist), history=hist, held=0)
        fd = ui.render_dashboard(st, theme, W, H, 0.15)
        s = ddos.new_state("penguin")
        ddos.answer(s, "udp")
        s["buf"] = "127.0.0.1"
        s["question"] = ddos.question_for(s)
        fc = ui.render_console(s, theme, W, H, 0.4)
        for name, frame in (("dash", fd), ("console", fc)):
            lines = frame.split("\n")
            over = [i for i, l in enumerate(lines) if ui.vlen(l) > W]
            plain = strip(frame)
            art = ("combo" if "⣰⣶⣶" in plain and "⢀⡖⡓⢄" in plain else
                   "figure" if "⢀⡖⡓⢄" in plain else
                   "logo" if "⣰⣶⣶" in plain else "compact")
            tail_ok = True
            if name == "console":
                tail_ok = "{?}" in strip(lines[-2]) and "->" in strip(lines[-1])
            print("%-7s %3dx%-2d lines %2d over %-3s art %-7s tail %s" % (
                name, W, H, len(lines), "yes" if over else "-", art, tail_ok))

    s = ddos.new_state("penguin")
    ddos.answer(s, "udp")
    s["buf"] = "127.0.0.1"
    s["question"] = ddos.question_for(s)
    print()
    print(strip(ui.render_console(s, theme, 140, 40, 0.4)))


if __name__ == "__main__":
    main()
