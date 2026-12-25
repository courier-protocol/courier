"""Builds the Homing typeface (Regular and Medium) from stroke skeletons.

Usage: python build.py    Needs: fonttools, brotli, shapely
Each glyph is a list of centre lines. The script expands them to the stroke
width, merges them and writes TTF and WOFF2 next to this file. Horizontal
strokes are thinner than vertical ones, and round letters overshoot the
base line and the cap line, so that all letters look equally heavy and tall.
"""
import math
import os
from fontTools.feaLib.builder import addOpenTypeFeaturesFromString
from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
from shapely.affinity import scale
from shapely.geometry import LineString, Polygon, box
from shapely.geometry.polygon import orient
from shapely.ops import unary_union

HERE = os.path.dirname(os.path.abspath(__file__))
CAP, XH, ASC, DESC = 700, 510, 735, -190
SQ = 0.60      # curve tension: 0.55 is an ellipse, higher is squarer
THIN = 0.87    # weight of horizontal strokes relative to vertical ones
F = 9999       # radius "as large as the edges allow": gives elliptical bowls
OV = 9         # overshoot of round letters


def corner(p0, c, p1, r0, r1):
    def toward(a, b, d):
        n = math.dist(a, b) or 1
        return (a[0] + (b[0] - a[0]) * d / n, a[1] + (b[1] - a[1]) * d / n)
    a, b = toward(c, p0, r0), toward(c, p1, r1)
    h1, h2 = toward(a, c, r0 * SQ), toward(b, c, r1 * SQ)
    out = []
    for i in range(33):
        t = i / 32
        k = ((1 - t) ** 3, 3 * t * (1 - t) ** 2, 3 * t * t * (1 - t), t ** 3)
        out.append(tuple(sum(w * q[j] for w, q in zip(k, (a, h1, h2, b))) for j in (0, 1)))
    return out


def path(pts, closed=False):
    """pts: (x, y) or (x, y, radius). Two rounded corners share their edge."""
    n, out = len(pts), []

    def rad(i):
        i %= n
        return pts[i][2] if len(pts[i]) > 2 and (closed or 0 < i < n - 1) else 0

    for i, p in enumerate(pts):
        r = rad(i)
        if not r:
            out.append(tuple(p[:2]))
            continue
        rr = []
        for j in (i - 1, i + 1):
            edge = math.dist(p[:2], pts[j % n][:2])
            other = rad(j)
            if not other:
                rr.append(min(r, edge * 0.96))
            elif r + other <= edge:
                rr.append(r)
            elif (r < F) == (other < F):
                rr.append(edge * r / (r + other))
            else:  # a fixed radius next to a full bowl gets at most half
                rr.append(min(r, edge / 2) if r < F else edge - min(other, edge / 2))
        out += corner(pts[i - 1][:2], p[:2], pts[(i + 1) % n][:2], *rr)
    if closed:
        out.append(out[0])
    return [p for i, p in enumerate(out) if i == 0 or math.dist(p, out[i - 1]) > 0.5]


def glyphs(s):
    h, m = s / 2, CAP / 2
    v = h * THIN              # half weight of horizontal strokes
    T, B, t, xm = CAP - v, v, XH - v, XH / 2
    To, Bo, to = T + OV, B - OV, t + OV
    G = {}

    def widen(g, d):
        """Buffer with an elliptical pen: h wide, v high."""
        g = scale(g, 1, 1 / THIN, origin=(0, 0))
        g = g.buffer(d, cap_style=2, join_style=2, mitre_limit=5)
        return scale(g, 1, THIN, origin=(0, 0))

    def st(*pts, c=False, clip=None):
        line = path(pts, c)
        g = widen(Polygon(line), h).difference(widen(Polygon(line), -h)) if c else widen(LineString(line), h)
        return g.intersection(box(-500, clip[0], 2000, clip[1])) if clip else g

    def add(ch, w, *parts, l=74, r=74):
        G[ch] = (w, l, r, unary_union(parts))

    def dia(x0, y0, x1, y1, lo, hi, e=90):
        n = math.dist((x0, y0), (x1, y1))
        dx, dy = (x1 - x0) / n * e, (y1 - y0) / n * e
        return st((x0 - dx, y0 - dy), (x1 + dx, y1 + dy), clip=(lo, hi))

    def ring(x0, y0, x1, y1):
        return st((x0, y0, F), (x0, y1, F), (x1, y1, F), (x1, y0, F), c=True)

    def stem(x, y0, y1):
        return box(x - h, y0, x + h, y1)

    def bar(x0, x1, y):
        return box(x0, y - v, x1, y + v)

    d = s * 0.58

    def dot(x, y):
        return box(x - d, y - d, x + d, y + d)

    RD, DG = 46, 16   # side bearings: round, diagonal

    # capitals
    add("A", 660, st((h * 1.05 - 34, -100), (330, CAP - v * .55), (660 - h * 1.05 + 34, -100), clip=(0, CAP)), bar(150, 510, 212), l=DG, r=DG)
    add("B", 560, stem(h, 0, CAP), st((h, T), (532 - h, T, 215), (532 - h, 372, 215), (h, 372)), st((h, 372), (560 - h, 372, 225), (560 - h, B, 225), (h, B)), r=50)
    add("C", 672, st((672 - h, 474), (672 - h, To, F), (h, To, F), (h, Bo, F), (672 - h, Bo, F), (672 - h, 226)), l=RD, r=42)
    add("D", 640, stem(h, 0, CAP), st((h, T), (640 - h, T, 345), (640 - h, B, 345), (h, B)), r=RD)
    add("E", 500, stem(h, 0, CAP), bar(h, 500, T), bar(h, 500, B), bar(h, 466, m + 8), r=48)
    add("F", 486, stem(h, 0, CAP), bar(h, 486, T), bar(h, 450, m - 6), r=34)
    add("G", 700, st((694 - h, 486), (694 - h, To, F), (h, To, F), (h, Bo, F), (694 - h, Bo, F), (694 - h, 330)), bar(400, 694, 330), l=RD, r=60)
    add("H", 600, stem(h, 0, CAP), stem(600 - h, 0, CAP), bar(h, 600 - h, m + 8))
    add("I", s, stem(h, 0, CAP), l=78, r=78)
    add("J", 440, st((440 - h, CAP), (440 - h, Bo, 250), (h, Bo, F), (h, 214)), l=34)
    add("K", 588, stem(h, 0, CAP), dia(h, 218, 560 - h * 1.1, CAP, 0, CAP).intersection(box(h, 0, 900, CAP)), dia(262, 398, 588 - h * 1.25, 0, 0, 470, 60).intersection(box(200, 0, 900, 470)), r=DG)
    add("L", 460, stem(h, 0, CAP), bar(h, 460, B), r=30)
    add("M", 760, stem(h, 0, CAP), stem(760 - h, 0, CAP), st((h * .8 - 30, CAP + 60), (380, 118), (760 - h * .8 + 30, CAP + 60), clip=(0, CAP)).intersection(box(0, 0, 760, CAP)))
    add("N", 620, stem(h, 0, CAP), stem(620 - h, 0, CAP), dia(h * 1.1, CAP, 620 - h * 1.1, 0, 0, CAP, 40).intersection(box(0, 0, 620, CAP)))
    add("O", 730, ring(h, Bo, 730 - h, To), l=RD, r=RD)
    add("P", 550, stem(h, 0, CAP), st((h, T), (550 - h, T, 235), (550 - h, 288, 235), (h, 288)), r=36)
    add("Q", 730, ring(h, Bo, 730 - h, To), dia(452, 206, 676, -26, -44, 230, 40), l=RD, r=RD)
    add("R", 574, stem(h, 0, CAP), st((h, T), (556 - h, T, 230), (556 - h, 306, 230), (h, 306)), dia(318, 306, 574 - h * 1.15, 0, 0, 306, 60), r=30)
    add("S", 560, st((552 - h, 508), (552 - h, To, F), (h + 12, To, F), (h + 12, m + 58, F), (560 - h, m - 40, F), (560 - h, Bo, F), (h, Bo, F), (h, 196)), l=44, r=44)
    add("T", 580, stem(290, 0, CAP), bar(0, 580, T), l=26, r=26)
    add("U", 610, st((h, CAP), (h, Bo, 330), (610 - h, Bo, 330), (610 - h, CAP)))
    add("V", 640, st((h * 1.05 - 34, CAP + 100), (320, v * .55), (640 - h * 1.05 + 34, CAP + 100), clip=(0, CAP)), l=DG, r=DG)
    add("W", 960, st((h * 1.05 - 24, CAP + 100), (258, v * .5), (480, CAP - v * .5), (702, v * .5), (960 - h * 1.05 + 24, CAP + 100), clip=(0, CAP)), l=DG, r=DG)
    add("X", 610, dia(h * 1.25, 0, 590 - h * 1.25, CAP, 0, CAP), dia(20 + h * 1.25, CAP, 610 - h * 1.25, 0, 0, CAP), l=DG, r=DG)
    add("Y", 610, st((h * 1.1 - 62, CAP + 86), (305, 286), (610 - h * 1.1 + 62, CAP + 86), clip=(0, CAP)), stem(305, 0, 300), l=10, r=10)
    add("Z", 550, bar(12, 536, T), bar(0, 550, B), dia(h * 1.3, 0, 536 - h * 1.3, CAP, B - v, T + v), l=42, r=42)

    # lower case
    def arch(x0, x1, y0=0, flip=False):
        """Arch that leaves the stem in a curve, as in n and h."""
        mid = 250
        if flip:
            return st((x0, y0), (x0, B - OV, 250), (x1, B - OV, 250), (x1, XH - mid))
        return st((x0, mid), (x0, to, 250), (x1, to, 250), (x1, y0))

    n = 490; e = n - h
    add("a", 468, st((h + 14, 372), (h + 14, to, F), (468 - h, to, 215), (468 - h, 0)), st((468 - h, 300), (h, 300, F), (h, Bo, F), (468 - h, Bo, F), (468 - h, 210)), l=44)
    add("b", 530, stem(h, 0, ASC), ring(h, Bo, 530 - h, to), r=RD)
    add("c", 482, st((482 - h, 346), (482 - h, to, F), (h, to, F), (h, Bo, F), (482 - h, Bo, F), (482 - h, 164)), l=RD, r=36)
    add("d", 530, stem(530 - h, 0, ASC), ring(h, Bo, 530 - h, to), l=RD)
    add("e", 520, st((520 - h, xm - v), (520 - h, to, F), (h, to, F), (h, Bo, F), (508 - h, Bo, F), (508 - h, 150)), bar(h, 520 - h, xm), l=RD, r=42)
    add("f", 312, st((312, ASC - v), (104 + h, ASC - v, 150), (104 + h, 0)), bar(0, 296, t), l=20, r=10)
    add("g", 530, ring(h, Bo, 530 - h, to), st((530 - h, XH), (530 - h, DESC + v, 215), (h + 14, DESC + v, F), (h + 14, -64)), l=RD)
    add("h", n, stem(h, 0, ASC), arch(h, e))
    add("i", 2 * d, stem(d, 0, XH), dot(d, ASC - d), l=68, r=68)
    add("j", 180, st((180 - d, XH), (180 - d, DESC + v, 130), (0, DESC + v)), dot(180 - d, ASC - d), l=-34, r=68)
    add("k", 474, stem(h, 0, ASC), dia(h, 142, 452 - h * 1.15, XH, 0, XH).intersection(box(h, 0, 900, XH)), dia(204, 280, 474 - h * 1.3, 0, 0, 330, 50).intersection(box(160, 0, 900, 330)), r=12)
    add("l", s, stem(h, 0, ASC))
    add("m", 770, stem(h, 0, XH), arch(h, 385), arch(385, 770 - h))
    add("n", n, stem(h, 0, XH), arch(h, e))
    add("o", 540, ring(h, Bo, 540 - h, to), l=RD, r=RD)
    add("p", 530, stem(h, DESC, XH), ring(h, Bo, 530 - h, to), r=RD)
    add("q", 530, stem(530 - h, DESC, XH), ring(h, Bo, 530 - h, to), l=RD)
    add("r", 306, stem(h, 0, XH), st((h, 240), (h, to - 4, F), (306, to - 4)), r=8)
    add("s", 440, st((430 - h, 366), (430 - h, to, F), (h + 8, to, F), (h + 8, xm + 44, F), (440 - h, xm - 32, F), (440 - h, Bo, F), (h, Bo, F), (h, 146)), l=38, r=38)
    add("t", 316, st((100 + h, 654), (100 + h, B, 150), (316, B)), bar(0, 306, t), l=18, r=22)
    add("u", n, stem(e, 0, XH), arch(h, e, XH, True))
    add("v", 500, st((h * 1.05 - 38, XH + 90), (250, v * .55), (500 - h * 1.05 + 38, XH + 90), clip=(0, XH)), l=10, r=10)
    add("w", 760, st((h * 1.05 - 26, XH + 90), (206, v * .5), (380, XH - v * .5), (554, v * .5), (760 - h * 1.05 + 26, XH + 90), clip=(0, XH)), l=10, r=10)
    add("x", 486, dia(h * 1.25, 0, 474 - h * 1.25, XH, 0, XH), dia(12 + h * 1.25, XH, 486 - h * 1.25, 0, 0, XH), l=12, r=12)
    add("y", 500, dia(h * 1.05, XH, 262, 0, 24, XH), st((500 - h * 1.05 + 40, XH + 100), (212, -72), (150, DESC + v, 120), (52, DESC + v), clip=(DESC, XH)), l=10, r=10)
    add("z", 440, bar(10, 430, t), bar(0, 440, B), dia(h * 1.35, 0, 430 - h * 1.35, XH, 0, XH), l=38, r=38)

    # figures, all on one width
    w = 560; e = w - h
    fig = dict(l=38, r=38)
    add("0", w, ring(h, Bo, e, To), dia(222, m - 92, 338, m + 92, m - 108, m + 108, 30), **fig)
    add("1", w, stem(318, 0, CAP), dia(120, 540, 318, CAP - v * .4, 0, CAP, 10).intersection(box(0, 0, 318, CAP)), bar(96, 520, B), **fig)
    add("2", w, st((h + 6, 494), (h + 6, To, F), (e - 4, To, F), (e - 4, 408, 210), (h * 1.5, -20), clip=(0, 800)), bar(12, w - 8, B), **fig)
    add("3", w, st((h + 12, 520), (h + 12, To, F), (e - 20, To, F), (e - 20, 374, F), (220, 374)), st((220, 374), (e, 374, F), (e, Bo, F), (h, Bo, F), (h, 188)), **fig)
    add("4", w, dia(372, CAP, h * 1.2, 170, 170 - v, CAP), stem(408, 0, CAP), bar(8, w, 170), **fig)
    add("5", w, bar(76, 506, T), dia(76 + h, CAP, 56 + h, 330, 300, CAP, 20), st((56 + h, 330), (56 + h, 440, F), (e, 440, F), (e, Bo, F), (h, Bo, F), (h, 180)), **fig)
    add("6", w, ring(h, Bo, e, 440), st((h, 230), (h, To, 330), (e - 14, To, F), (e - 14, 530)), **fig)
    add("7", w, bar(14, w - 14, T), dia(w - 14 - h * 1.15, CAP, 176, 0, 0, T + v), **fig)
    add("8", w, ring(h + 22, 376, e - 22, To), ring(h, Bo, e, 376), **fig)
    add("9", w, ring(h, 260, e, To), st((e, 470), (e, Bo, 330), (h + 14, Bo, F), (h + 14, 170)), **fig)

    # punctuation
    add(".", 2 * d, dot(d, d), l=56, r=56)
    tail = Polygon([(d * .7, 0), (2 * d, 0), (d * 1.1, -118), (d * .1, -118)])
    add(",", 2 * d, dot(d, d), tail, l=56, r=56)
    add(":", 2 * d, dot(d, d), dot(d, XH - d), l=62, r=62)
    add(";", 2 * d, dot(d, d), dot(d, XH - d), tail, l=62, r=62)
    add("-", 270, bar(0, 270, 262), l=50, r=50)
    add("\u2013", 420, bar(0, 420, 262), l=50, r=50)
    add("/", 340, dia(h, -60, 340 - h, ASC, -70, ASC + 10), l=20, r=20)
    add("(", 190, st((190, ASC + 20), (h, ASC + 20, F), (h, DESC, F), (190, DESC)), l=54, r=20)
    add(")", 190, st((0, ASC + 20), (190 - h, ASC + 20, F), (190 - h, DESC, F), (0, DESC)), l=20, r=54)
    add("!", 2 * d, stem(d, 220, CAP), dot(d, d), l=74, r=74)
    add("?", 470, st((h, 500), (h, To, F), (470 - h, To, F), (470 - h, 372, F), (232, 340, 90), (232, 206)), dot(232, d), l=40, r=40)
    for q in "'\u2019":
        add(q, s, stem(h, 480, ASC), l=54, r=54)
    add('"', s * 2.9, stem(h, 480, ASC), stem(s * 2.9 - h, 480, ASC), l=54, r=54)
    add("+", 440, bar(0, 440, 290), stem(220, 70, 510), l=54, r=54)
    add("=", 440, bar(0, 440, 376), bar(0, 440, 204), l=54, r=54)
    add("&", 660, st((600, 380), (600, Bo, F), (h, Bo, F), (h, 372, F), (360, 372)), st((360, 372), (h + 34, 372, F), (h + 34, To, F), (450, To, F), (450, 540)), bar(340, 660, 372), l=44, r=30)
    add("%", 800, ring(h, 400, 300, To), ring(500, Bo, 800 - h, 300), dia(230, 0, 570, CAP, 0, CAP), l=44, r=44)
    add("\u00b7", 2 * d, dot(d, 270), l=60, r=60)
    add("\u2192", 640, bar(0, 600, 290), st((384, 510), (604, 290), (384, 70)), l=50, r=50)
    for base, ch, y in (("a", "ä", 660), ("o", "ö", 660), ("u", "ü", 660), ("A", "Ä", 826), ("O", "Ö", 826), ("U", "Ü", 826)):
        bw, l, r, g = G[base]
        add(ch, bw, g, dot(bw / 2 - 102, y), dot(bw / 2 + 102, y), l=l, r=r)
    add("ß", 510, st((h, 0), (h, ASC - v, 230), (470 - h, ASC - v, 230), (470 - h, 412, F), (250, 412)), st((250, 412), (510 - h, 412, F), (510 - h, Bo, F), (196, Bo)), r=RD)
    return G


KERN = {("A", "V"): -70, ("V", "A"): -70, ("A", "T"): -60, ("T", "A"): -60, ("A", "y"): -36, ("A", "v"): -36, ("T", "o"): -76, ("T", "a"): -70,
        ("T", "e"): -76, ("T", "r"): -56, ("T", "h"): -6, ("V", "o"): -40, ("V", "e"): -40, ("W", "h"): -4, ("W", "o"): -24, ("Y", "o"): -70,
        ("P", "."): -100, ("P", ","): -100, ("r", "."): -70, ("r", ","): -70, ("y", "."): -60, ("y", ","): -60, ("v", "."): -60, ("w", "."): -50,
        ("L", "T"): -80, ("L", "V"): -70, ("r", "o"): -10, ("r", "e"): -10, ("r", "a"): -6, ("f", "o"): -12, ("f", "f"): -4, ("k", "e"): -16,
        ("k", "o"): -16, ("v", "e"): -12, ("e", "v"): -10, ("w", "a"): -8, ("a", "y"): -10, ("7", "."): -80, ("t", "e"): -4, ("e", "y"): -10}


def build(style, s, weight):
    G = glyphs(s)
    names = {ch: "uni%04X" % ord(ch) for ch in G}
    order = [".notdef", "space"] + [names[c] for c in G]
    tt, met = {}, {".notdef": (500, 0), "space": (250, 0)}
    for nm in order[:2]:
        tt[nm] = TTGlyphPen(None).glyph()
    for ch, (w, lsb, rsb, shape) in G.items():
        pen = TTGlyphPen(None)
        shape = shape.buffer(0).simplify(0.25)
        for poly in getattr(shape, "geoms", [shape]):
            poly = orient(poly, -1)  # outer contour clockwise
            for ring in (poly.exterior, *poly.interiors):
                pts = [(round(x + lsb), round(y)) for x, y in ring.coords[:-1]]
                pen.moveTo(pts[0])
                for p in pts[1:]:
                    pen.lineTo(p)
                pen.closePath()
        tt[names[ch]] = pen.glyph()
        met[names[ch]] = (round(w + lsb + rsb), 0)
    fb = FontBuilder(1000, isTTF=True)
    fb.setupGlyphOrder(order)
    cmap = {ord(c): n for c, n in names.items()}
    cmap[32] = cmap[0xA0] = "space"
    fb.setupCharacterMap(cmap)
    fb.setupGlyf(tt)
    glyf = fb.font["glyf"]
    fb.setupHorizontalMetrics({n: (a, getattr(glyf[n], "xMin", 0) or 0) for n, (a, _) in met.items()})
    fb.setupHorizontalHeader(ascent=930, descent=-250)
    fb.setupNameTable({"familyName": "Homing", "styleName": style, "uniqueFontIdentifier": f"Homing-{style}-2.0",
                       "fullName": f"Homing {style}", "psName": f"Homing-{style}", "version": "Version 2.000"})
    fb.setupOS2(sTypoAscender=930, sTypoDescender=-250, sTypoLineGap=0, usWinAscent=930, usWinDescent=250,
                sxHeight=XH, sCapHeight=CAP, usWeightClass=weight, fsSelection=0x40)
    fb.setupPost()
    fea = "feature kern {\n" + "".join(f"  pos {names[a]} {names[b]} {v};\n" for (a, b), v in KERN.items()) + "} kern;\n"
    addOpenTypeFeaturesFromString(fb.font, fea)
    base = os.path.join(HERE, f"Homing-{style}")
    fb.save(base + ".ttf")
    fb.font.flavor = "woff2"
    fb.font.save(base + ".woff2")
    print(base, len(G), "glyphs", os.path.getsize(base + ".woff2"), "bytes")


build("Regular", 72, 400)
build("Medium", 94, 500)
