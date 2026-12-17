"""ui.py - minimal truecolor terminal UI: art header, thin rules, big rate
readout, clean console prompt, dashboard, summary.

No curses, no wheels. Windows 10+ VT sequences, written as UTF-8 bytes so the
console codepage never decides whether a glyph renders.
"""

import math
import os
import re
import shutil
import sys

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
IS_WIN = os.name == "nt"
R = "\x1b[0m"
B = "\x1b[1m"
D = "\x1b[2m"

# ----------------------------------------------------------------------------- console io

def init():
    if IS_WIN:
        try:
            import ctypes
            k = ctypes.windll.kernel32
            h = k.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if k.GetConsoleMode(h, ctypes.byref(mode)):
                k.SetConsoleMode(h, mode.value | 0x0004)
            k.SetConsoleOutputCP(65001)
        except Exception:
            pass
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def size():
    try:
        s = shutil.get_terminal_size((104, 36))
    except Exception:
        return 104, 36
    return s.columns, s.lines


def vlen(s):
    return len(ANSI_RE.sub("", s))


def pad(s, w):
    n = vlen(s)
    return s + " " * (w - n) if n < w else s


def clip(s, w):
    if vlen(s) <= w:
        return s
    out, vis, i = [], 0, 0
    while i < len(s):
        m = ANSI_RE.match(s, i)
        if m:
            out.append(m.group(0))
            i = m.end()
            continue
        if vis >= w:
            break
        out.append(s[i])
        vis += 1
        i += 1
    return "".join(out) + R


def _out(s):
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        try:
            buf.write(s.encode("utf-8", "replace"))
            buf.flush()
            return
        except Exception:
            pass
    sys.stdout.write(s)
    sys.stdout.flush()


def out(s):
    _out(s)


def draw(frame):
    """Repaint from the top-left. Each line is erased to its end and the
    remaining screen below is wiped, so a shorter line (backspace, shorter
    frame) never leaves old glyphs behind."""
    body = "\x1b[K\n".join(frame.split("\n"))
    _out("\x1b[H" + body + "\x1b[K\x1b[J" + R)


def enter_alt():
    _out("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H")


def exit_alt():
    _out(R + "\x1b[?25h\x1b[?1049l")

# ----------------------------------------------------------------------------- color

def col(c, bold=False):
    return ("\x1b[1;38;2;%d;%d;%dm" % c) if bold else ("\x1b[38;2;%d;%d;%dm" % c)


def lerp3(a, b, k):
    k = 0.0 if k < 0 else (1.0 if k > 1 else k)
    return (int(a[0] + (b[0] - a[0]) * k),
            int(a[1] + (b[1] - a[1]) * k),
            int(a[2] + (b[2] - a[2]) * k))


def grad(text, c1, c2, phase=0.0):
    out = []
    for i, ch in enumerate(text):
        if ch == " ":
            out.append(" ")
            continue
        k = 0.5 + 0.5 * math.sin(i * 0.22 - phase * 2.0 * math.pi)
        r, g, b = lerp3(c1, c2, k)
        out.append("\x1b[38;2;%d;%d;%dm%s" % (r, g, b, ch))
    out.append(R)
    return "".join(out)


class Theme:
    def __init__(self, name="penguin"):
        P = {
            "penguin": ((0, 255, 110), (0, 185, 70), (0, 255, 70), (255, 64, 64), (230, 255, 230)),
            "cyan":   ((0, 225, 255), (150, 90, 255), (0, 255, 170), (255, 70, 96), (255, 205, 70)),
            "matrix": ((0, 255, 130), (0, 150, 80), (0, 255, 130), (255, 60, 60), (200, 255, 80)),
            "ember":  ((255, 210, 60), (255, 70, 40), (255, 190, 70), (255, 60, 60), (255, 232, 120)),
            "violet": ((205, 130, 255), (90, 60, 255), (140, 255, 220), (255, 80, 140), (255, 205, 255)),
        }
        self.name = name if name in P else "penguin"
        self.c1, self.c2, self.good, self.bad, self.warn = P[self.name]
        self.ink = (225, 232, 245)
        self.dimc = (108, 116, 136)
        self.rulec = (56, 62, 78)
        self.reset = R
        self.bold = B
        self.dim = D

    def fg(self, c, s, bold=False):
        return col(c, bold) + s + R

    def pulse(self, phase, lo=0.72):
        k = lo + (1.0 - lo) * (0.5 + 0.5 * math.sin(phase * 2.0 * math.pi))
        return tuple(int(v * k) for v in self.c1)


THEMES = ("penguin", "cyan", "matrix", "ember", "violet")

# ----------------------------------------------------------------------------- numbers

def _short(n):
    n = float(n)
    for unit in ("", "k", "M", "G", "T"):
        if abs(n) < 1000:
            return ("%d" % n) if unit == "" else ("%.1f%s" % (n, unit))
        n /= 1000.0
    return "%.1fP" % n


def _hms(sec):
    sec = int(sec)
    return "%02d:%02d:%02d" % (sec // 3600, (sec % 3600) // 60, sec % 60)

# ----------------------------------------------------------------------------- banner

# art from the penguin/IODO visual: word logo, braille figure, and the two combined.
ART_LOGO = [
    '        ⣰⣶⣶⣶⣶⡆⢠⣴⣾⣷⣶⡄⠀⢀⣴⣾⣿⣶⣄⠀⠀⠀⣠⣶⣾⣷⡆⢰⣶⣶⡆⣴⣶⣶⣶⣶⣆⣶⣶⣶⣶⣶⣶⣶⣶⣆⢀⣶⣶⡶⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⣿⣿⡿⠿⠿⢁⣿⣿⡿⠻⣿⠁⣰⣿⣿⣿⣿⣿⣿⣆⠀⣼⣿⣿⣿⣿⡇⢸⣿⣿⠀⣿⣿⡿⠿⠿⢸⣿⣿⣿⣿⣿⡇⢿⣿⣿⣾⣿⡿⠁⠀⠀⠀⠀  ',
    '⠀⠀⠀⠀⠀⠀⣿⣿⣧⣤⡄⠘⣿⣿⣷⣤⡀⢠⣿⣿⡟⠀⠈⣿⣿⣿⢸⣿⣿⠏⠀⠀⠁⣾⣿⣿⢀⣿⣿⣷⣶⡆⠀⠀⣿⣿⡏⠀⠀⠘⣿⣿⣿⡿⠁⠀⠀⠀⠀⠀  ',
    '⠀⠀⠀⠀⠀⢸⣿⣿⣿⣿⠇⠀⠈⠛⣿⣿⣿⢸⣿⣿⡇⠀⢠⣿⣿⡏⢸⣿⣿⡀⠀⢀⠀⣿⣿⡇⢸⣿⣿⠿⠿⠇⠀⢰⣿⣿⡇⠀⠀⠀⣿⣿⣿⠁⠀⠀⠀⠀⠀⠀  ',
    '⠀⠀⠀⠀⠀⣸⣿⣿⠀⠀⠀⣼⣷⣴⣿⣿⡿⠘⣿⣿⣿⣿⣿⣿⡟⠀⢸⣿⣿⣿⣿⡿⢸⣿⣿⡇⣼⣿⣿⣤⣤⡄⠀⢸⣿⣿⠁⠀⠀⠀⣿⣿⡏⠀⠀⠀⠀⠀⠀⠀  ',
    '⠀⠀⠀⠀⠀⣿⣿⡿⠀⠀⠘⠿⢿⣿⡿⠟⠁⠀⠘⠿⣿⣿⠿⠋⠀⠀⠀⠹⢿⣿⡿⠇⢸⣿⣿⠃⣿⣿⣿⣿⣿⠀⠀⣾⣿⣿⠀⠀⠀⢠⣿⣿⡇⠀⠀⠀⠀⠀⠀⠀  ',
    '          ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀                             ',
]

ART_FIGURE = [
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⡖⡓⢄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡠⠤⡄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡎⠀⠈⠠⡑⡄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⠎⠐⠉⠈⡆⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⢰⠀⠀⣉⠐⡑⡌⢢⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡰⡱⠢⣒⣉⠄⢃⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⠀⠀⢤⢉⣀⡁⠀⠱⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡜⠰⠑⣉⡤⠌⠀⢸⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⡿⡀⠠⠤⠒⣉⠈⢢⠘⣄⠀⠀⠀⡀⣀⣀⠀⡀⠀⠀⢀⠎⢠⠐⠉⠠⣒⠁⠀⢸⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢰⠸⠀⠐⠒⠠⠌⣢⠇⠈⠊⠉⠉⠁⠀⠀⠀⠉⠁⠶⠋⠀⢢⣀⠉⠉⠅⠀⠆⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⠘⢤⡐⣠⠀⠀⠈⠀⠀⢔⠤⠀⣠⢴⣤⣤⡀⢄⠄⠀⠀⠈⠈⠀⣤⡂⠀⠀⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⡀⠀⠁⠀⠀⢀⠀⢀⠀⠀⠐⠾⡁⢸⣿⠀⡿⠆⠁⠀⠀⡀⠀⠀⠀⠉⠘⠀⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢠⠁⠀⡰⡠⠓⠀⠉⠊⠒⠂⠀⠄⠩⠒⡓⡎⠠⠀⠊⠂⠊⠢⠢⢖⢀⠄⠀⢰⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣩⣁⠀⠀⠀⠰⢾⠉⢩⣿⠲⡀⠀⠀⢀⠁⡀⠀⢠⠴⣿⡛⠲⣦⠄⠑⠀⠀⡏⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⢸⠀⠀⣩⡄⠈⢆⠻⡿⠀⣱⡄⠘⠉⠉⠁⢠⣏⠸⣿⠇⣠⠁⠀⠞⠀⢸⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⡆⠀⠀⠬⡄⣀⠉⠉⠉⠉⢠⠰⠘⠄⠦⠀⠈⠁⠙⠊⡁⡀⡾⠉⠀⢸⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢣⠀⠀⠠⠈⠌⡠⡀⠀⠀⠀⡀⠀⠀⠀⠀⠀⠀⣠⠈⡈⠌⠐⠀⠀⣇⢀⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠒⠀⠈⠉⠉⠫⡁⠀⠀⢲⠂⠕⠄⠀⠘⢪⠉⠩⠚⠀⠀⠠⡀⢥⠀⠂⠈⢁⠎⠂⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⢀⠀⠄⠀⠂⠈⠀⠉⡲⢌⠸⠤⠥⠧⠀⠀⠀⣩⠀⠄⠀⠀⡪⠐⢺⠀⢈⣡⠋⠈⠁⠀⠂⠠⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠁⠀⠀⠀⠠⠐⠀⠈⠀⡠⠀⠊⠹⠴⣀⣀⠤⠒⠻⠗⠢⣄⣈⣀⠿⠯⠒⠋⠀⡀⠈⠐⠠⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⠠⠂⠁⠀⡠⠊⠀⠀⠀⠑⠢⣀⣀⣀⣀⠔⠃⠀⠀⠀⠀⠑⠠⡀⠐⠠⠀⠀⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀                                            ',
]

ART_COMBO = [
    '                                                                 ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '                                                                 ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '                                                                 ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '                                                                 ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⡖⡓⢄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡠⠤⡄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '                                                                 ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡎⠀⠈⠠⡑⡄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⠎⠐⠉⠈⡆⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '                                                                 ⠀⠀⠀⠀⠀⠀⠀⠀⠀⢰⠀⠀⣉⠐⡑⡌⢢⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡰⡱⠢⣒⣉⠄⢃⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '                                                                 ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⠀⠀⢤⢉⣀⡁⠀⠱⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡜⠰⠑⣉⡤⠌⠀⢸⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '                                                                 ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⡿⡀⠠⠤⠒⣉⠈⢢⠘⣄⠀⠀⠀⡀⣀⣀⠀⡀⠀⠀⢀⠎⢠⠐⠉⠠⣒⠁⠀⢸⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '        ⣰⣶⣶⣶⣶⡆⢠⣴⣾⣷⣶⡄⠀⢀⣴⣾⣿⣶⣄⠀⠀⠀⣠⣶⣾⣷⡆⢰⣶⣶⡆⣴⣶⣶⣶⣶⣆⣶⣶⣶⣶⣶⣶⣶⣶⣆⢀⣶⣶⡶⠀⠀⠀⠀   ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢰⠸⠀⠐⠒⠠⠌⣢⠇⠈⠊⠉⠉⠁⠀⠀⠀⠉⠁⠶⠋⠀⢢⣀⠉⠉⠅⠀⠆⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⣿⣿⡿⠿⠿⢁⣿⣿⡿⠻⣿⠁⣰⣿⣿⣿⣿⣿⣿⣆⠀⣼⣿⣿⣿⣿⡇⢸⣿⣿⠀⣿⣿⡿⠿⠿⢸⣿⣿⣿⣿⣿⡇⢿⣿⣿⣾⣿⡿⠁⠀⠀⠀⠀     ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⠘⢤⡐⣠⠀⠀⠈⠀⠀⢔⠤⠀⣠⢴⣤⣤⡀⢄⠄⠀⠀⠈⠈⠀⣤⡂⠀⠀⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⠀⣿⣿⣧⣤⡄⠘⣿⣿⣷⣤⡀⢠⣿⣿⡟⠀⠈⣿⣿⣿⢸⣿⣿⠏⠀⠀⠁⣾⣿⣿⢀⣿⣿⣷⣶⡆⠀⠀⣿⣿⡏⠀⠀⠘⣿⣿⣿⡿⠁⠀⠀⠀⠀⠀     ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⡀⠀⠁⠀⠀⢀⠀⢀⠀⠀⠐⠾⡁⢸⣿⠀⡿⠆⠁⠀⠀⡀⠀⠀⠀⠉⠘⠀⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⢸⣿⣿⣿⣿⠇⠀⠈⠛⣿⣿⣿⢸⣿⣿⡇⠀⢠⣿⣿⡏⢸⣿⣿⡀⠀⢀⠀⣿⣿⡇⢸⣿⣿⠿⠿⠇⠀⢰⣿⣿⡇⠀⠀⠀⣿⣿⣿⠁⠀⠀⠀⠀⠀⠀     ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢠⠁⠀⡰⡠⠓⠀⠉⠊⠒⠂⠀⠄⠩⠒⡓⡎⠠⠀⠊⠂⠊⠢⠢⢖⢀⠄⠀⢰⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⣸⣿⣿⠀⠀⠀⣼⣷⣴⣿⣿⡿⠘⣿⣿⣿⣿⣿⣿⡟⠀⢸⣿⣿⣿⣿⡿⢸⣿⣿⡇⣼⣿⣿⣤⣤⡄⠀⢸⣿⣿⠁⠀⠀⠀⣿⣿⡏⠀⠀⠀⠀⠀⠀⠀     ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣩⣁⠀⠀⠀⠰⢾⠉⢩⣿⠲⡀⠀⠀⢀⠁⡀⠀⢠⠴⣿⡛⠲⣦⠄⠑⠀⠀⡏⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '⠀⠀⠀⠀⠀⣿⣿⡿⠀⠀⠘⠿⢿⣿⡿⠟⠁⠀⠘⠿⣿⣿⠿⠋⠀⠀⠀⠹⢿⣿⡿⠇⢸⣿⣿⠃⣿⣿⣿⣿⣿⠀⠀⣾⣿⣿⠀⠀⠀⢠⣿⣿⡇⠀⠀⠀⠀⠀⠀⠀     ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⢸⠀⠀⣩⡄⠈⢆⠻⡿⠀⣱⡄⠘⠉⠉⠁⢠⣏⠸⣿⠇⣠⠁⠀⠞⠀⢸⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '          ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀                                ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⡆⠀⠀⠬⡄⣀⠉⠉⠉⠉⢠⠰⠘⠄⠦⠀⠈⠁⠙⠊⡁⡀⡾⠉⠀⢸⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '                                                                 ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢣⠀⠀⠠⠈⠌⡠⡀⠀⠀⠀⡀⠀⠀⠀⠀⠀⠀⣠⠈⡈⠌⠐⠀⠀⣇⢀⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '                                                                 ⠀⠀⠀⠀⠀⠀⠀⠀⠒⠀⠈⠉⠉⠫⡁⠀⠀⢲⠂⠕⠄⠀⠘⢪⠉⠩⠚⠀⠀⠠⡀⢥⠀⠂⠈⢁⠎⠂⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '                                                                 ⠀⠀⠀⠀⠀⠀⠀⢀⠀⠄⠀⠂⠈⠀⠉⡲⢌⠸⠤⠥⠧⠀⠀⠀⣩⠀⠄⠀⠀⡪⠐⢺⠀⢈⣡⠋⠈⠁⠀⠂⠠⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '                                                                 ⠀⠀⠀⠀⠀⠀⠁⠀⠀⠀⠠⠐⠀⠈⠀⡠⠀⠊⠹⠴⣀⣀⠤⠒⠻⠗⠢⣄⣈⣀⠿⠯⠒⠋⠀⡀⠈⠐⠠⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '                                                                 ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⠠⠂⠁⠀⡠⠊⠀⠀⠀⠑⠢⣀⣀⣀⣀⠔⠃⠀⠀⠀⠀⠑⠠⡀⠐⠠⠀⠀⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '                                                                 ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '                                                                 ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '                                                                 ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀',
    '                                                                 ⠀⠀⠀⠀⠀⠀                                            ',
]

BANNER = ART_COMBO
BANNER_H = len(ART_COMBO)


def _art_for(W, H, console=True):
    """Pick the biggest art that leaves the screen usable."""
    min_h = 37 if console else 40
    if W >= 118 and H >= min_h:
        return ART_COMBO
    if W >= 52 and H >= min_h:
        return ART_FIGURE
    if W >= 62 and H >= (20 if console else 23):
        return ART_LOGO
    if (not console) and W >= 52 and H >= 30:
        return ART_FIGURE
    return None


def _paint_art(rows, W, t, phase):
    """White-to-accent diagonal gradient, like the pystyle Diagonal pass."""
    maxw = max(len(r) for r in rows)
    lead = max(0, (W - maxw) // 2)
    n = len(rows)
    span = max(1.0, maxw * 0.7 + n * 1.3)
    out = []
    for y, row in enumerate(rows):
        buf = [' ' * lead]
        for x, ch in enumerate(row):
            if ch in (' ', '\u2800'):
                buf.append(' ')
                continue
            d = (x * 0.7 + y * 1.3) / span
            k = 0.5 + 0.5 * math.sin(d * 3.2 + phase * 2.0 * math.pi)
            base = lerp3((248, 250, 255), t.c1, min(1.0, 0.12 + d * 1.30))
            c = lerp3(base, t.c2, 0.10 + 0.22 * k)
            buf.append('\x1b[38;2;%d;%d;%dm%s' % (c[0], c[1], c[2], ch))
        buf.append(R)
        out.append(''.join(buf))
    return out


def banner_lines(t, W, phase, H=99, console=True):
    rows = _art_for(W, H, console)
    if rows is None:
        return ['  ' + col(t.c1, True) + 'D D O S   S U I T E' + R +
                '   ' + col(t.dimc) + 'v3.0' + R]
    return _paint_art(rows, W, t, phase)



def rule(W, t, label=""):
    if label:
        lead = "  " + col(t.dimc) + label + " " + R
        n = max(0, W - vlen(lead) - 2)
        return lead + col(t.rulec) + "─" * n + R
    return "  " + col(t.rulec) + "─" * max(0, W - 4) + R

# ----------------------------------------------------------------------------- big digits

BIG = {
    "0": ["███", "█ █", "█ █", "█ █", "███"],
    "1": [" █ ", "██ ", " █ ", " █ ", "███"],
    "2": ["███", "  █", "███", "█  ", "███"],
    "3": ["███", "  █", "███", "  █", "███"],
    "4": ["█ █", "█ █", "███", "  █", "  █"],
    "5": ["███", "█  ", "███", "  █", "███"],
    "6": ["███", "█  ", "███", "█ █", "███"],
    "7": ["███", "  █", "  █", "  █", "  █"],
    "8": ["███", "█ █", "███", "█ █", "███"],
    "9": ["███", "█ █", "███", "  █", "███"],
    ".": ["   ", "   ", "   ", "   ", " █ "],
    "k": ["█ █", "█ █", "██ ", "█ █", "█ █"],
    "M": ["█   █", "██ ██", "█ █ █", "█   █", "█   █"],
    "G": ["███", "█  ", "█ █", "█ █", "███"],
    " ": ["   ", "   ", "   ", "   ", "   "],
}


def big_text(s):
    rows = ["", "", "", "", ""]
    for ch in s:
        g = BIG.get(ch, BIG[" "])
        for r in range(5):
            rows[r] += g[r] + " "
    return rows

# ----------------------------------------------------------------------------- graph

def graph_rows(hist, gw, gh, t):
    hist = list(hist)[-gw:] or [0]
    mx = max(hist) or 1
    out = []
    for r in range(gh):
        thr = mx * (gh - r) / gh
        label = _short(thr)
        k = r / max(1, gh - 1)
        c = lerp3(t.c2, t.c1, k)
        bar = "".join("█" if v >= thr else " " for v in hist)
        out.append("  " + col(t.dimc) + "%6s " % label + R + col(t.rulec) + "┤" + R +
                   col(c) + bar + R)
    out.append("  " + col(t.dimc) + "%6s " % "0" + R + col(t.rulec) +
               "└" + "─" * len(hist) + R)
    return out

# ----------------------------------------------------------------------------- dashboard

def render_dashboard(st, t, W, H, phase=0.0):
    lines = [""]
    art = banner_lines(t, W, phase, H, console=False)
    lines += art
    lines.append("")
    lines.append(rule(W, t))

    rate = st.get("rate", 0)
    peak = st.get("peak", 0)
    total = st.get("sent", 0)
    errs = st.get("errors", 0)
    loss = (errs / total * 100.0) if total else 0.0
    unit = "pkt/s" if st.get("layer") != "l7" else "req/s"
    paused = st.get("paused")
    elapsed = col(t.ink) + _hms(st.get("elapsed", 0)) + R

    # --- status line: method · target · source ......... elapsed
    left = ("  " + col(t.c1, True) + st.get("method_label", "-") + R +
            col(t.dimc) + "  ·  " + R + col(t.ink, True) + st.get("target", "-") + R +
            col(t.dimc) + "  ·  " + R + col(t.dimc) + st.get("source", "-") + R)
    lines.append(pad(left, W - vlen(elapsed) - 2) + elapsed)
    lines.append("")

    # --- rate, large (only when the art + graph still leave room)
    art_h = len(art)
    if W >= 96 and (H >= 50 or (H >= 34 and art_h <= 10)):
        for i, row in enumerate(big_text(_short(rate).replace(" ", ""))):
            c = lerp3(t.c2, t.c1, i / 4.0)
            tail = ("  " + col(t.dimc) + unit + R) if i == 4 else ""
            lines.append("  " + col(c) + row + R + tail)
    else:
        lines.append("  " + col(t.c1, True) + _short(rate) + R + "  " +
                     col(t.dimc) + unit + R)
    lines.append("")

    # --- stats line
    dot = col(t.dimc) + "  ·  " + R
    state = (col(t.bad if paused else t.good) + ("PAUSED" if paused else "ONLINE") + R)
    parts = [
        col(t.dimc) + "sent " + R + col(t.ink) + "{:,}".format(total) + R,
        col(t.dimc) + "peak " + R + col(t.ink) + "%s %s" % (_short(peak), unit) + R,
        col(t.dimc) + "err " + R + col(t.bad if errs else t.good) + "{:,}".format(errs) + R,
        col(t.dimc) + "loss " + R + col(t.bad if loss > 1 else t.good) + "%.2f%%" % loss + R,
        col(t.dimc) + "workers " + R + col(t.ink) + "%d/%d" % (st.get("alive", 0), st.get("workers", 0)) + R,
        state,
    ]
    held = st.get("held")
    if held:
        parts.insert(4, col(t.dimc) + "held " + R + col(t.ink) + "{:,}".format(held) + R)
    lines.append("  " + dot.join(parts))
    lines.append("")

    # --- throughput
    lines.append(rule(W, t, "THROUGHPUT"))
    gw = W - 14
    room = (H - 1) - len(lines) - 2
    gh = max(1, min(7, room))
    lines += graph_rows(st.get("history") or [0], gw, gh, t)
    lines.append("")

    # --- footer keys pinned to the bottom line
    keys = (col(t.c1, True) + "q" + R + col(t.dimc) + " stop    " + R +
            col(t.c1, True) + "p" + R + col(t.dimc) + " pause    " + R +
            col(t.c1, True) + "r" + R + col(t.dimc) + " reset    " + R +
            col(t.c1, True) + "t" + R + col(t.dimc) + " theme" + R)
    while len(lines) < H - 2:
        lines.append("")
    lines.append("  " + keys)

    return "\n".join(clip(l, W) for l in lines[:H - 1])

# ----------------------------------------------------------------------------- console

def render_console(state, t, W, H, phase=0.0):
    lines = [""]
    lines += banner_lines(t, W, phase, H, console=True)
    lines.append("")
    lines.append(rule(W, t))
    sep = col(t.rulec) + "  ·  " + R
    cmds = "  " + col(t.dimc) + "available commands:  " + R + sep.join(
        col(t.c1) + x + R for x in ("help", "theme <name>", "clear", "exit", "back", "reset"))
    dash = "  " + col(t.dimc) + "dashboard:  " + R + sep.join(
        col(t.c1) + a + " " + col(t.dimc) + b + R
        for a, b in (("q", "stop"), ("p", "pause"), ("r", "reset"), ("t", "theme")))
    if vlen(cmds + "   " + dash) <= W:
        lines.append(cmds + "   " + dash)
    else:
        lines.append(cmds)
        lines.append(dash)
    lines.append(rule(W, t))

    q = state.get("question", "")
    tail = [""]
    if q:
        tail.append("  " + col(t.c1, True) + "{?}" + R + " " + col(t.ink) + q + R)
    buf = state.get("buf", "")
    tail.append("  " + col(t.good, True) + "{.}" + R + " " + col(t.c1, True) + "-> " + R +
                col(t.ink) + buf + R + col(t.pulse(phase)) + "_" + R)

    budget = H - 1
    room = budget - len(lines) - len(tail)
    log_h = max(0, room)
    entries = state.get("log", [])
    if log_h:
        for kind, text in entries[-log_h:]:
            if kind == "cmd":
                lines.append("  " + col(t.c1, True) + "{.}" + R + " " + col(t.ink, True) + text + R)
            elif kind == "err":
                lines.append("  " + col(t.bad, True) + "{!}" + R + " " + col(t.bad) + text + R)
            elif kind == "ok":
                lines.append("  " + col(t.good, True) + "{+}" + R + " " + col(t.good) + text + R)
            elif kind == "head":
                lines.append("  " + col(t.c2, True) + text + R)
            elif kind in ("key", "info"):
                lines.append("  " + col(t.ink) + text + R)
            else:
                lines.append("  " + col(t.dimc) + text + R)

    while len(lines) < budget - len(tail):
        lines.append("")
    lines += tail
    return "\n".join(clip(l, W) for l in lines[:budget])

# ----------------------------------------------------------------------------- summary

def render_summary(st, t, W):
    rate = st.get("peak", 0)
    total = st.get("sent", 0)
    errs = st.get("errors", 0)
    loss = (errs / total * 100.0) if total else 0.0
    avg = total / st.get("elapsed", 1) if st.get("elapsed") else 0
    unit = "pkt/s" if st.get("layer") != "l7" else "req/s"

    inner = max(20, W - 4)
    out = ["", rule(W, t, "SESSION COMPLETE")]
    out.append("  " + col(t.dimc) + "method   " + R + col(t.ink, True) + st.get("method_label", "-") + R +
               col(t.dimc) + "    target   " + R + col(t.ink) + st.get("target", "-") + R +
               col(t.dimc) + "    duration   " + R + col(t.ink) + _hms(st.get("elapsed", 0)) + R)
    out.append("  " + col(t.dimc) + "sent     " + R + col(t.ink) + "{:,}".format(total) + R +
               col(t.dimc) + "    peak     " + R + col(t.ink) + "%s %s" % (_short(rate), unit) + R +
               col(t.dimc) + "    average    " + R + col(t.ink) + "%s %s" % (_short(avg), unit) + R)
    out.append("  " + col(t.dimc) + "errors   " + R + col(t.bad if errs else t.good) + "{:,}".format(errs) + R +
               col(t.dimc) + "    loss     " + R + col(t.bad if loss > 1 else t.good) + "%.2f%%" % loss + R)
    out.append(rule(W, t))
    out.append("")
    return "\n".join(clip(l, W) for l in out)

# ----------------------------------------------------------------------------- keys

class Keys:
    def __init__(self):
        self.is_win = IS_WIN
        self._raw = False
        self._fd = None
        self._old = None

    def raw(self):
        if self._raw:
            return
        if self.is_win:
            import msvcrt
            self._msvcrt = msvcrt
        else:
            import termios
            import tty
            self._fd = sys.stdin.fileno()
            self._old = termios.tcgetattr(self._fd)
            tty.setcbreak(self._fd)
        self._raw = True

    def cooked(self):
        if self._raw and not self.is_win:
            import termios
            try:
                termios.tcsetattr(self._fd, termios.TCSADRAIN, self._old)
            except Exception:
                pass
        self._raw = False

    def _decode_win(self, ch):
        if ch in (b"\x00", b"\xe0"):
            nxt = self._msvcrt.getch()
            return {b"H": "up", b"P": "down", b"K": "left", b"M": "right"}.get(nxt, "")
        if ch in (b"\r", b"\n"):
            return "enter"
        if ch == b"\x1b":
            return "esc"
        if ch == b"\t":
            return "tab"
        if ch in (b"\x08", b"\x7f"):
            return "backspace"
        try:
            return ch.decode("utf-8", "ignore")
        except Exception:
            return ""

    def poll(self, timeout=0.0):
        if not self._raw:
            self.raw()
        if self.is_win:
            if self._msvcrt.kbhit():
                return self._decode_win(self._msvcrt.getch())
            return None
        import select
        r, _, _ = select.select([sys.stdin], [], [], timeout)
        if not r:
            return None
        ch = sys.stdin.read(1)
        if ch == "\x1b":
            r2, _, _ = select.select([sys.stdin], [], [], 0.01)
            if r2:
                more = sys.stdin.read(1)
                if more == "[":
                    r3, _, _ = select.select([sys.stdin], [], [], 0.01)
                    if r3:
                        code = sys.stdin.read(1)
                        return {"A": "up", "B": "down", "C": "right", "D": "left"}.get(code, "")
                return ""
            return "esc"
        if ch == "\t":
            return "tab"
        if ch in ("\r", "\n"):
            return "enter"
        if ch in ("\x7f", "\x08"):
            return "backspace"
        return ch

    def blocking(self):
        while True:
            k = self.poll(0.05)
            if k:
                return k
