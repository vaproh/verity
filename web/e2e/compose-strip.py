#!/usr/bin/env python3
"""Compose widget state screenshots into the README/docs strips.

Usage: compose-strip.py TMP_DIR OUT_PNG [states|cognitive]
  states     checkbox (dark), passive approval, matching-pairs popup, arithmetic dark
  cognitive  eight cognitive puzzle popups in two rows (4 + 4)
"""
import os
import sys
from PIL import Image, ImageDraw, ImageFont

LAYOUTS = {
    "states": {
        "height": 380,
        "per_row": 4,
        "items": [
            ("state-checkbox.png", "Checkbox · dark", "click to start → popup"),
            ("state-passive.png", "Passive approval", "verified inline"),
            ("state-image.png", "Matching pairs · popup", "real asset pack"),
            ("state-arithmetic.png", "Arithmetic · dark", "accessible input"),
        ],
    },
    "cognitive": {
        "height": 360,
        "per_row": 4,
        "items": [
            ("state-hidden.png", "Hidden clicks", "fully visible eyes"),
            ("state-path.png", "Path trace", "follow the swatch color"),
            ("state-rotate.png", "Rotate match", "±7° rotation slider"),
            ("state-order.png", "Click order", "ordered pins"),
            ("state-count.png", "Dot count", "visible shape count"),
            ("state-choose.png", "Block fit", "complete the 3×3"),
            ("state-slider.png", "Slide-to-fit", "±18 px slider"),
            ("state-sequence.png", "Sequence recall", "watch → repeat order"),
        ],
    },
}


def main() -> None:
    if len(sys.argv) < 3:
        raise SystemExit("usage: compose-strip.py TMP_DIR OUT_PNG [states|cognitive]")
    tmp, out = sys.argv[1], sys.argv[2]
    layout_name = sys.argv[3] if len(sys.argv) > 3 else "states"
    layout = LAYOUTS.get(layout_name)
    if not layout:
        raise SystemExit(f"unknown layout {layout_name!r}; use one of {', '.join(LAYOUTS)}")

    height = layout["height"]
    per_row = layout["per_row"]
    gap = 34
    row_gap = 24
    pad_x = 44
    pad_top = 40
    caption_h = 72
    pad_bottom = 10

    tiles = []
    for fname, title, sub in layout["items"]:
        img = Image.open(os.path.join(tmp, fname)).convert("RGB")
        scale = height / img.height
        img = img.resize((max(1, round(img.width * scale)), height), Image.LANCZOS)
        tiles.append((img, title, sub))

    rows = [tiles[i : i + per_row] for i in range(0, len(tiles), per_row)]
    row_widths = [sum(t[0].width for t in row) + gap * (len(row) - 1) for row in rows]
    width = pad_x * 2 + max(row_widths)
    row_h = height + caption_h
    total_h = pad_top + len(rows) * row_h + row_gap * (len(rows) - 1) + pad_bottom

    canvas = Image.new("RGB", (width, total_h), "#f4f3ef")
    draw = ImageDraw.Draw(canvas)

    font_dir = "/usr/share/fonts/truetype/dejavu"
    try:
        title_font = ImageFont.truetype(os.path.join(font_dir, "DejaVuSans-Bold.ttf"), 17)
        sub_font = ImageFont.truetype(os.path.join(font_dir, "DejaVuSans.ttf"), 13)
    except OSError:
        title_font = ImageFont.load_default()
        sub_font = ImageFont.load_default()

    y = pad_top
    for row, row_w in zip(rows, row_widths):
        x = (width - row_w) // 2
        for img, title, sub in row:
            shadow = Image.new("RGBA", (img.width + 28, img.height + 28), (0, 0, 0, 0))
            sd = ImageDraw.Draw(shadow)
            sd.rounded_rectangle((10, 12, img.width + 18, img.height + 20), radius=18, fill=(20, 20, 30, 34))
            canvas.paste(shadow, (x - 14, y - 14), shadow)
            canvas.paste(img, (x, y))
            draw.text((x + 2, y + height + 16), title, fill="#18181b", font=title_font)
            draw.text((x + 2, y + height + 40), sub.upper(), fill="#71717a", font=sub_font)
            x += img.width + gap
        y += row_h + row_gap

    mask = Image.new("L", (width, total_h), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, width - 1, total_h - 1), radius=26, fill=255)
    rounded = Image.new("RGB", (width, total_h), "#f4f3ef")
    rounded.paste(canvas, (0, 0), mask)
    rounded.save(out, optimize=True)
    print("wrote", out, rounded.size)


if __name__ == "__main__":
    main()
