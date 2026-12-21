#!/usr/bin/env python3
"""Redraws the m365tool icon pack into static/ from the vector icon in icons.py.

    static/m365tool-<size>.png   16 to 512 px (browser tab, phone home screen, installed web app, README)
    static/favicon.ico           16, 24, 32, 48, 64 and 256 px in one file (older browsers, desktop shortcuts)

The VM has no image tools, so this runs on a Windows PC: Microsoft Edge draws each size (headless, nothing is
installed). Run from the repo folder:  python tools/make_icons.py
The line icons need no files: they are drawn in the page from icons.SYMBOLS.
"""
import os, struct, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import icons  # noqa: E402

SIZES = [16, 24, 32, 48, 64, 128, 180, 192, 256, 512]
ICO_SIZES = [16, 24, 32, 48, 64, 256]
KEEP = {16, 32, 48, 64, 128, 180, 192, 256, 512}
EDGE = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"]


def render(size, out, work):
    page = os.path.join(work, f"icon{size}.html")
    with open(page, "w", encoding="utf-8") as fh:
        fh.write(f'<!doctype html><html><body style="margin:0;background:transparent">'
                 f'<div style="width:{size}px;height:{size}px">{icons.APP_SVG.replace("<svg ", f"<svg width=\"{size}\" height=\"{size}\" ", 1)}</div>'
                 f'</body></html>')
    edge = next(p for p in EDGE if os.path.exists(p))
    subprocess.run([edge, "--headless", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1",
                    f"--user-data-dir={os.path.join(work, 'profile')}", "--default-background-color=00000000",
                    f"--window-size={size},{size}", f"--screenshot={out}", "file:///" + page.replace("\\", "/")],
                   check=True, capture_output=True, timeout=60)
    with open(out, "rb") as fh:
        data = fh.read()
    w, h = struct.unpack(">II", data[16:24])
    if (w, h) != (size, size):
        raise SystemExit(f"{out}: Edge drew {w}x{h}, expected {size}x{size}")
    return data


def write_ico(path, pngs):
    """An .ico file is a small directory followed by the PNG images themselves."""
    head = struct.pack("<HHH", 0, 1, len(pngs))
    offset, dirs, blobs = 6 + 16 * len(pngs), b"", b""
    for size, data in pngs:
        dirs += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
        blobs += data
    with open(path, "wb") as fh:
        fh.write(head + dirs + blobs)


def main():
    out_dir = os.path.join(ROOT, "static")
    os.makedirs(out_dir, exist_ok=True)
    with tempfile.TemporaryDirectory() as work:
        pngs = {}
        for size in SIZES:
            tmp = os.path.join(work, f"{size}.png")
            pngs[size] = render(size, tmp, work)
            if size in KEEP:
                with open(os.path.join(out_dir, f"m365tool-{size}.png"), "wb") as fh:
                    fh.write(pngs[size])
        write_ico(os.path.join(out_dir, "favicon.ico"), [(s, pngs[s]) for s in ICO_SIZES])
    print(f"Icon pack written to {out_dir}")


if __name__ == "__main__":
    main()
