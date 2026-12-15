#!/usr/bin/env python3
"""Render the original project bot mark as Telegram-compatible JPEG (Pillow)."""
from math import cos, sin, pi
from pathlib import Path
from PIL import Image, ImageDraw

SIZE = 1024
SCALE = 2
image = Image.new("RGB", (SIZE, SIZE))
pixels = image.load()
for y in range(SIZE):
    for x in range(SIZE):
        distance = min(1.0, (((x - 307) / 1024) ** 2 + ((y - 154) / 1024) ** 2) ** .5)
        pixels[x, y] = tuple(round(a + (b - a) * distance) for a, b in zip((38, 52, 91), (8, 13, 27)))
image = image.resize((SIZE * SCALE, SIZE * SCALE))
draw = ImageDraw.Draw(image)


def points(values):
    return [(round(x * SCALE), round(y * SCALE)) for x, y in values]


def line(values, color, width):
    draw.line(points(values), fill=color, width=width * SCALE, joint="curve")


def circle(x, y, radius, color):
    draw.ellipse(((x-radius)*SCALE, (y-radius)*SCALE, (x+radius)*SCALE, (y+radius)*SCALE), fill=color)


def orbit(start=0, stop=360):
    angle = -28 * pi / 180
    result = []
    for degree in range(start, stop + 1):
        t = degree * pi / 180
        x, y = 395 * cos(t), 174 * sin(t)
        result.append((512+x*cos(angle)-y*sin(angle), 512+x*sin(angle)+y*cos(angle)))
    return result


draw.ellipse((150*SCALE, 150*SCALE, 874*SCALE, 874*SCALE), outline="#25314b", width=2*SCALE)
line(orbit(), "#f99a3c", 29)
# The curved shield outline is sampled from its quadratic Bezier segments.
shield = [(512, 212), (738, 301), (738, 497)]
for p0, p1, p2 in [((738,497),(738,705),(512,818)), ((512,818),(286,705),(286,497))]:
    for step in range(1, 41):
        t = step / 40
        shield.append(((1-t)**2*p0[0]+2*(1-t)*t*p1[0]+t*t*p2[0], (1-t)**2*p0[1]+2*(1-t)*t*p1[1]+t*t*p2[1]))
shield.extend([(286,301), (512,212)])
draw.polygon(points(shield), fill="#101b33")
line(shield, "#9cbeff", 23)
line([(414,548),(512,416),(610,548),(414,548)], "#abc9ff", 17)
line([(512,416),(512,636)], "#abc9ff", 17)
for x, y, r, color in [(512,416,34,"#a9eaff"),(414,548,30,"#8da6ff"),(610,548,30,"#8da6ff"),(512,636,30,"#a9eaff")]:
    circle(x,y,r,color)
line(orbit(96, 156), "#f99a3c", 29)
circle(818,315,34,"#1c2847")
circle(818,315,24,"#ffb34e")
destination = Path(__file__).resolve().parents[1] / "static" / "telegram-bot-avatar.jpg"
image.resize((SIZE, SIZE), Image.Resampling.LANCZOS).save(destination, quality=95, optimize=True)
print(f"Rendered {SIZE}x{SIZE} original bot artwork: {destination.name}")
