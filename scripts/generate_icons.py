#!/usr/bin/env python3
"""Generate PWA PNG icons (192/512/maskable) into static/icons/.

Binary icons are generated rather than committed through text-only tooling.
Run before deploy:  python3 scripts/generate_icons.py
Requires Pillow.
"""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parent.parent / "src/qsc_wallet_web/static/icons"
BG = (10, 15, 28, 255)
GOLD = (227, 178, 74, 255)
LIGHT = (255, 241, 198, 255)


def draw(size, pad_ratio):
    img = Image.new("RGBA", (size, size), BG)
    d = ImageDraw.Draw(img)
    pad = int(size * pad_ratio)
    box = [pad, pad, size - pad, size - pad]
    # Shield outline
    cx = size / 2
    top, bottom = box[1], box[3]
    left, right = box[0], box[2]
    shield = [(cx, top), (right, top + size * 0.08), (right, top + size * 0.42),
              (cx, bottom), (left, top + size * 0.42), (left, top + size * 0.08)]
    d.polygon(shield, fill=GOLD)
    inset = size * 0.045
    inner = [(cx, top + inset), (right - inset, top + size * 0.08 + inset * 0.6),
             (right - inset, top + size * 0.42), (cx, bottom - inset),
             (left + inset, top + size * 0.42), (left + inset, top + size * 0.08 + inset * 0.6)]
    d.polygon(inner, fill=BG)
    # Q letter
    try:
        font = ImageFont.load_default(size=int(size * 0.42))
    except TypeError:
        font = ImageFont.load_default()
    d.text((cx, size * 0.47), "Q", font=font, fill=LIGHT, anchor="mm")
    return img


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    draw(192, 0.06).save(OUT / "icon-192.png")
    draw(512, 0.06).save(OUT / "icon-512.png")
    draw(512, 0.18).save(OUT / "icon-maskable-512.png")
    print("wrote icons to", OUT)


if __name__ == "__main__":
    main()
