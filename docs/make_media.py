"""Run shor-scan on examples/demo and draw its real output into docs/capture.png and docs/demo.gif.

Needs Pillow (only for this script, not for the tool): python3 docs/make_media.py
"""
import os
import re
import subprocess
import sys

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
FONT_B = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
BG, FG, DIM = (24, 26, 33), (214, 218, 228), (120, 126, 142)
PALETTE = {"31": (255, 107, 107), "33": (240, 192, 96), "36": (92, 200, 220)}
COMMAND = "shor-scan examples/demo"


def run():
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
    res = subprocess.run([sys.executable, "-m", "shor_scan", "examples/demo", "--color", "always"],
                         cwd=ROOT, env=env, capture_output=True, text=True, check=True)
    return res.stdout.rstrip("\n").split("\n")


def parse(line):
    """Split a line with ANSI codes into (text, color, bold) runs."""
    runs, color, bold, pos = [], FG, False, 0
    for m in re.finditer(r"\033\[([0-9;]*)m", line):
        if m.start() > pos:
            runs.append((line[pos:m.start()], color, bold))
        code = m.group(1)
        if code in ("", "0"):
            color, bold = FG, False
        elif code == "2":
            color = DIM
        elif code.startswith("1;"):
            color, bold = PALETTE[code[2:]], True
        pos = m.end()
    if pos < len(line):
        runs.append((line[pos:], color, bold))
    return runs


def draw(lines, typed, size=17):
    font, bold = ImageFont.truetype(FONT, size), ImageFont.truetype(FONT_B, size)
    cw = font.getlength("M")
    lh = int(size * 1.45)
    widest = max(len(re.sub(r"\033\[[0-9;]*m", "", ln)) for ln in lines + ["$ " + COMMAND])
    W, H = int(cw * (widest + 4)), lh * (len(lines) + 3) + 24
    return W, H, font, bold, cw, lh


def frame(size_info, visible, typed):
    W, H, font, bold, cw, lh = size_info
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    y = 16
    d.text((cw, y), "$ ", font=font, fill=(110, 200, 140))
    d.text((cw * 3, y), COMMAND[:typed], font=font, fill=FG)
    y += lh
    for ln in visible:
        x = cw * 1
        for text, color, b in parse(ln):
            d.text((x, y), text, font=bold if b else font, fill=color)
            x += cw * len(text)
        y += lh
    return img


def main():
    lines = run()
    info = draw(lines, len(COMMAND))
    frames, times = [], []
    for n in range(0, len(COMMAND) + 1, 3):
        frames.append(frame(info, [], n)); times.append(60)
    frames.append(frame(info, [], len(COMMAND))); times.append(500)
    for i in range(1, len(lines) + 1):
        frames.append(frame(info, lines[:i], len(COMMAND)))
        times.append(140 if lines[i - 1].strip() else 60)
    times[-1] = 4000
    full = frames[-1]
    full.save(os.path.join(ROOT, "docs", "capture.png"))
    pal = [f.convert("P", palette=Image.ADAPTIVE, colors=32) for f in frames]
    pal[0].save(os.path.join(ROOT, "docs", "demo.gif"), save_all=True, append_images=pal[1:],
                duration=times, loop=0, optimize=True)
    print("wrote docs/capture.png and docs/demo.gif (%dx%d, %d frames)" % (full.width, full.height, len(frames)))


if __name__ == "__main__":
    main()
