#!/usr/bin/env python3
"""Regenerate the checked-in social previews after changing article titles.

Requires Pillow, PyYAML and a CJK-capable font; BLOG_SOCIAL_FONT may override
the detected font. Article screenshots and other original images are untouched.
"""
from pathlib import Path
import os

from PIL import Image, ImageDraw, ImageFont, ImageOps
import yaml

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / 'static/social'
AVATAR = ROOT / 'assets/img/github-avatar.jpg'
FONT_CANDIDATES = [
    os.environ.get('BLOG_SOCIAL_FONT', ''),
    '/usr/local/share/fonts/PingFang.ttc',
    '/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc',
    '/System/Library/Fonts/PingFang.ttc',
]
FONT = next((Path(p) for p in FONT_CANDIDATES if p and Path(p).is_file()), None)
if not FONT:
    raise SystemExit('Set BLOG_SOCIAL_FONT to a CJK-capable font file.')
OUT.mkdir(parents=True, exist_ok=True)


def font(size):
    return ImageFont.truetype(str(FONT), size)


def wrap(draw, text, face, width):
    # Character wrapping also works for Chinese titles without spaces.
    lines, current = [], ''
    for char in text:
        candidate = current + char
        if current and draw.textlength(candidate, font=face) > width:
            split = current.rfind(' ')
            if split > len(current) // 2:
                lines.append(current[:split].rstrip())
                current = current[split + 1:] + char
            else:
                lines.append(current.rstrip())
                current = char.lstrip()
        else:
            current = candidate
    if current.strip():
        lines.append(current.rstrip())
    return lines


def card(title, category, filename):
    image = Image.new('RGB', (1200, 630), '#111a2a')
    draw = ImageDraw.Draw(image)
    # A subtle, reproducible gradient keeps the preview readable at small sizes.
    for y in range(630):
        t = y / 629
        color = tuple(round(a + (b - a) * t) for a, b in zip((17, 26, 42), (28, 36, 55)))
        draw.line((0, y, 1199, y), fill=color)
    draw.rounded_rectangle((28, 28, 1171, 601), radius=22, outline='#35425a', width=2)
    draw.rounded_rectangle((78, 72, 310, 117), radius=12, fill='#263b53')
    draw.text((98, 79), category, font=font(22), fill='#9cd2f2')
    for size in (68, 62, 56, 50, 44, 40):
        face = font(size)
        lines = wrap(draw, title, face, 1040)
        if len(lines) <= 3:
            break
    top = 163
    for line in lines[:4]:
        draw.text((78, top), line, font=face, fill='#f4f7fb', stroke_width=0)
        top += round(size * 1.38)
    draw.line((78, 492, 1122, 492), fill='#3b4961', width=2)
    avatar = ImageOps.fit(Image.open(AVATAR).convert('RGB'), (58, 58), method=Image.Resampling.LANCZOS)
    mask = Image.new('L', (58, 58), 0)
    ImageDraw.Draw(mask).ellipse((0, 0, 57, 57), fill=255)
    image.paste(avatar, (80, 521), mask)
    draw.text((153, 516), '疏狂', font=font(30), fill='#f4f7fb')
    draw.text((153, 553), 'SHUKUANG.FYI', font=font(20), fill='#a9b8cc')
    image.save(OUT / filename, format='PNG', optimize=True)


card('疏狂 · Security Notes', 'SHUKUANG.FYI', 'default.png')
for file in sorted((ROOT / 'content/post').glob('*/index*.md')):
    text = file.read_text(encoding='utf-8')
    if not text.startswith('---\n'):
        continue
    meta = yaml.safe_load(text.split('---', 2)[1])
    if meta.get('draft') or not meta.get('slug'):
        continue
    lang = 'en' if file.name == 'index.en.md' else 'zh'
    category = 'CTF WRITEUP' if 'CTF' in (meta.get('categories') or []) else 'SECURITY NOTES'
    card(meta['title'], category, f"{meta['slug']}.{lang}.png")
print(f'Generated {len(list(OUT.glob("*.png")))} social preview cards in {OUT.relative_to(ROOT)}')
