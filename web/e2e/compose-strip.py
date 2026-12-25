#!/usr/bin/env python3
"""Compose the three widget state screenshots into one README strip."""
import os
import sys
from PIL import Image, ImageDraw, ImageFont


def main() -> None:
    tmp, out = sys.argv[1], sys.argv[2]
    items = [
        ("state-passive.png", "Passive approval", "no interaction"),
        ("state-image.png", "Matching pairs", "real asset pack"),
        ("state-arithmetic.png", "Arithmetic · dark", "accessible input"),
    ]
    height = 380
    gap = 34
    pad_x = 44
    pad_top = 40
    caption_h = 72
    tiles = []
    for fname, title, sub in items:
        img = Image.open(os.path.join(tmp, fname)).convert("RGB")
        scale = height / img.height
        img = img.resize((round(img.width * scale), height), Image.LANCZOS)
        tiles.append((img, title, sub))
    width = pad_x * 2 + sum(t[0].width for t in tiles) + gap * (len(tiles) - 1)
    total_h = pad_top + height + caption_h + 8
    canvas = Image.new("RGB", (width, total_h), "#f4f3ef")
    draw = ImageDraw.Draw(canvas)

    font_dir = "/usr/share/fonts/truetype/dejavu"
    try:
        title_font = ImageFont.truetype(os.path.join(font_dir, "DejaVuSans-Bold.ttf"), 17)
        sub_font = ImageFont.truetype(os.path.join(font_dir, "DejaVuSans.ttf"), 13)
    except OSError:
        title_font = ImageFont.load_default()
        sub_font = ImageFont.load_default()

    x = pad_x
    for img, title, sub in tiles:
        # soft shadow + rounded card backing
        shadow = Image.new("RGBA", (img.width + 28, img.height + 28), (0, 0, 0, 0))
        sd = ImageDraw.Draw(shadow)
        sd.rounded_rectangle((10, 12, img.width + 18, img.height + 20), radius=18, fill=(20, 20, 30, 34))
        canvas.paste(shadow, (x - 14, pad_top - 14), shadow)
        # The widget screenshot already includes its own card; paste it directly.
        canvas.paste(img, (x, pad_top))
        draw.text((x + 2, pad_top + height + 16), title, fill="#18181b", font=title_font)
        draw.text((x + 2, pad_top + height + 40), sub.upper(), fill="#71717a", font=sub_font)
        x += img.width + gap

    # Round the outer corners by compositing a rounded mask.
    mask = Image.new("L", (width, total_h), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, width - 1, total_h - 1), radius=26, fill=255)
    rounded = Image.new("RGB", (width, total_h), "#f4f3ef")
    rounded.paste(canvas, (0, 0), mask)
    rounded.save(out, optimize=True)
    print("wrote", out, rounded.size)


if __name__ == "__main__":
    main()
