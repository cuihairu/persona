#!/usr/bin/env python3
"""Build branded installer artwork for the Persona desktop packages.

Regenerates, from the master brand geometry in docs/branding/logo.svg:

- desktop/src-tauri/icons/*.png   (16..1024, brand-gradient tile + white glyph)
- desktop/src-tauri/icons/icon.ico  (multi-size: 16/24/32/48/64/128/256)
- desktop/src-tauri/icons/icon.icns (multi-size incl. retina 512@2x=1024)
- desktop/src-tauri/nsis/sidebar.bmp + header.bmp (NSIS wizard branding)
- desktop/src-tauri/macos/dmg-background.png (Finder window background)

Design rationale (docs/branding/brand-guidelines.md): the master logo is a
viewfinder frame + person glyph. For installers and high-DPI surfaces the
glyph sits on a rounded tile filled with the brand gradient
(#4C6FFF -> #00D1B2, top-left -> bottom-right) so the icon reads on light
and dark surfaces alike; the glyph itself is the exact SVG geometry,
rasterized at 4x supersampling and Lanczos-downsampled for crisp edges.

The script is dependency-light (Pillow only) and deterministic — the same
inputs always produce the same bytes.
"""

from __future__ import annotations

import math
import os
import re
import struct
import zlib
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
ICONS = ROOT / "desktop" / "src-tauri" / "icons"
NSIS = ROOT / "desktop" / "src-tauri" / "nsis"
MACOS = ROOT / "desktop" / "src-tauri" / "macos"

# Brand palette (docs/branding/color-palette.md)
BRAND_INDIGO = (0x4C, 0x6F, 0xFF)
BRAND_TEAL = (0x00, 0xD1, 0xB2)

# Master logo paths, verbatim from docs/branding/logo.svg (single-color fills,
# no holes; each subpath is a simple polygon).
FRAME_PATH = (
    "M184.2688 622.0288v218.88h218.88v109.4656H184.2688a109.4656 109.4656 0 0 1-109.4144-109.4656v-218.88h109.4144z "
    "m0-437.76v218.88H74.8544V184.2688a109.4144 109.4144 0 0 1 109.4144-109.4144h218.88v109.4144H184.2688z "
    "m656.64-109.4144a109.4144 109.4144 0 0 1 109.4656 109.4144v218.88h-109.4656V184.2688h-218.88V74.8544h218.88z "
    "m0 766.0544v-218.88h109.4656v218.88c0 60.416-48.9984 109.4656-109.4656 109.4656h-218.88v-109.4656h218.88z"
)
PERSON_PATH = (
    "M431.616 566.272a148.7872 148.7872 0 0 1-57.4464-117.248c0-82.688 67.7888-149.7088 151.3984-149.7088 "
    "83.6608 0 151.5008 67.0208 151.5008 149.6576 0 48.128-23.04 90.9312-58.7264 118.272 "
    "61.696 25.5488 108.6976 75.264 124.416 136.704 3.6864 14.4896 5.5296 29.3376 5.5296 44.3392h-71.2192 "
    "c0-10.752-2.048-23.3472-4.608-33.6896-16.4352-64.3584-73.3696-92.5696-148.6336-92.5696 "
    "-88.576 0-149.6576 47.5648-149.6576 126.2592H299.3152c0-80.9472 54.272-150.6816 132.2496-181.9648z "
    "m94.464-44.7488a74.8544 74.8544 0 1 0 0-149.6576 74.8544 74.8544 0 0 0 0 149.6576z"
)


# --------------------------------------------------------------------------
# Minimal SVG path parser -> polygons (M/L/H/V/C/A/Z, absolute + relative)
# --------------------------------------------------------------------------

_TOKEN = re.compile(r"([MmLlHhVvCcAaZz])|(-?\d*\.?\d+(?:e[+-]?\d+)?)")


def _tokens(path: str):
    out = []
    for cmd, num in _TOKEN.findall(path):
        out.append(cmd or num)
    return out


def _arc_to_points(x1, y1, rx, ry, phi_deg, large_arc, sweep, x2, y2, n=24):
    """SVG elliptical-arc endpoint parameterization -> sampled polyline."""
    if rx == 0 or ry == 0 or (x1 == x2 and y1 == y2):
        return [(x2, y2)]
    phi = math.radians(phi_deg)
    cos_phi, sin_phi = math.cos(phi), math.sin(phi)
    dx, dy = (x1 - x2) / 2.0, (y1 - y2) / 2.0
    x1p = cos_phi * dx + sin_phi * dy
    y1p = -sin_phi * dx + cos_phi * dy
    rx, ry = abs(rx), abs(ry)
    lam = (x1p**2) / (rx**2) + (y1p**2) / (ry**2)
    if lam > 1.0:
        s = math.sqrt(lam)
        rx, ry = rx * s, ry * s
    num = rx * rx * ry * ry - rx * rx * y1p * y1p - ry * ry * x1p * x1p
    den = rx * rx * y1p * y1p + ry * ry * x1p * x1p
    coef = math.sqrt(max(0.0, num / den))
    if large_arc == sweep:
        coef = -coef
    cxp = coef * rx * y1p / ry
    cyp = -coef * ry * x1p / rx
    cx = cos_phi * cxp - sin_phi * cyp + (x1 + x2) / 2.0
    cy = sin_phi * cxp + cos_phi * cyp + (y1 + y2) / 2.0

    def angle(ux, uy, vx, vy):
        dot = ux * vx + uy * vy
        mag = math.hypot(ux, uy) * math.hypot(vx, vy)
        a = math.acos(max(-1.0, min(1.0, dot / mag)))
        return -a if ux * vy - uy * vx < 0 else a

    theta1 = angle(1, 0, (x1p - cxp) / rx, (y1p - cyp) / ry)
    dtheta = angle((x1p - cxp) / rx, (y1p - cyp) / ry, (-x1p - cxp) / rx, (-y1p - cyp) / ry)
    if not sweep and dtheta > 0:
        dtheta -= 2 * math.pi
    elif sweep and dtheta < 0:
        dtheta += 2 * math.pi
    steps = max(4, int(abs(dtheta) / (math.pi / 180 * 6)) * n // 24 + 1)
    pts = []
    for i in range(1, steps + 1):
        t = theta1 + dtheta * i / steps
        x = cx + rx * cos_phi * math.cos(t) - ry * sin_phi * math.sin(t)
        y = cy + rx * sin_phi * math.cos(t) + ry * cos_phi * math.sin(t)
        pts.append((x, y))
    return pts


def _cubic(p0, p1, p2, p3, n=24):
    pts = []
    for i in range(1, n + 1):
        t = i / n
        mt = 1 - t
        x = mt**3 * p0[0] + 3 * mt**2 * t * p1[0] + 3 * mt * t**2 * p2[0] + t**3 * p3[0]
        y = mt**3 * p0[1] + 3 * mt**2 * t * p1[1] + 3 * mt * t**2 * p2[1] + t**3 * p3[1]
        pts.append((x, y))
    return pts


def parse_svg_path(path: str):
    """Return a list of subpaths; each subpath is a list of (x, y) points."""
    toks = _tokens(path)
    i, n = 0, len(toks)
    subpaths: list[list[tuple[float, float]]] = []
    cur: list[tuple[float, float]] = []
    x = y = 0.0
    start = (0.0, 0.0)

    def num():
        nonlocal i
        tok = toks[i]
        i += 1
        return float(tok)

    while i < n:
        cmd = toks[i]
        i += 1
        if cmd in "Zz":
            if cur:
                subpaths.append(cur)
            cur = []
            x, y = start
            continue
        rel = cmd.islower()
        c = cmd.upper()
        if c == "M":
            x0, y0 = num(), num()
            x, y = (x + x0, y + y0) if rel else (x0, y0)
            start = (x, y)
            if cur:
                subpaths.append(cur)
            cur = [(x, y)]
            # implicit lineto pairs after M
            while i < n and toks[i] not in "MmLlHhVvCcAaZz":
                x0, y0 = num(), num()
                x, y = (x + x0, y + y0) if rel else (x0, y0)
                cur.append((x, y))
        elif c == "L":
            while i < n and toks[i] not in "MmLlHhVvCcAaZz":
                x0, y0 = num(), num()
                x, y = (x + x0, y + y0) if rel else (x0, y0)
                cur.append((x, y))
        elif c == "H":
            while i < n and toks[i] not in "MmLlHhVvCcAaZz":
                x0 = num()
                x = x + x0 if rel else x0
                cur.append((x, y))
        elif c == "V":
            while i < n and toks[i] not in "MmLlHhVvCcAaZz":
                y0 = num()
                y = y + y0 if rel else y0
                cur.append((x, y))
        elif c == "C":
            while i < n and toks[i] not in "MmLlHhVvCcAaZz":
                p1 = (num(), num())
                p2 = (num(), num())
                p3 = (num(), num())
                if rel:
                    p1 = (x + p1[0], y + p1[1])
                    p2 = (x + p2[0], y + p2[1])
                    p3 = (x + p3[0], y + p3[1])
                cur.extend(_cubic((x, y), p1, p2, p3))
                x, y = p3
        elif c == "A":
            while i < n and toks[i] not in "MmLlHhVvCcAaZz":
                rx, ry, rot, laf, swp = num(), num(), num(), num(), num()
                x0, y0 = num(), num()
                x2, y2 = (x + x0, y + y0) if rel else (x0, y0)
                cur.extend(_arc_to_points(x, y, rx, ry, rot, int(laf), int(swp), x2, y2))
                x, y = x2, y2
        else:
            raise ValueError(f"unsupported command {cmd}")
    if cur:
        subpaths.append(cur)
    return subpaths


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------

def _lerp(c0, c1, t):
    return tuple(int(round(c0[k] + (c1[k] - c0[k]) * t)) for k in range(3))


def gradient_tile(size: int, radius_frac: float = 0.225) -> Image.Image:
    """Rounded-square tile filled with the brand gradient (TL -> BR)."""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    grad = Image.new("RGBA", (size, size))
    gp = grad.load()
    for yy in range(size):
        for xx in range(size):
            t = (xx + yy) / (2 * (size - 1))
            gp[xx, yy] = _lerp(BRAND_INDIGO, BRAND_TEAL, t) + (255,)
    mask = Image.new("L", (size, size), 0)
    d = ImageDraw.Draw(mask)
    d.rounded_rectangle([0, 0, size - 1, size - 1], radius=size * radius_frac, fill=255)
    img.paste(grad, (0, 0), mask)
    return img


def draw_glyph(size: int, color=(255, 255, 255, 255), pad_frac: float = 0.19) -> Image.Image:
    """The brand glyph (frame + person) drawn at full brand geometry scale."""
    frame = parse_svg_path(FRAME_PATH)
    person = parse_svg_path(PERSON_PATH)
    glyph = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(glyph)
    scale = size / 1024.0
    for poly in frame + person:
        pts = [(px * scale, py * scale) for px, py in poly]
        d.polygon(pts, fill=color)
    return glyph


def app_icon(size: int, ss: int = 4) -> Image.Image:
    """One app-icon size: gradient tile + white glyph, supersampled."""
    big = size * ss
    img = gradient_tile(big)
    glyph = draw_glyph(big)
    pad = int(big * pad_frac(size))
    inner = big - 2 * pad
    glyph = glyph.resize((inner, inner), Image.LANCZOS)
    img.paste(glyph, (pad, pad), glyph)
    return img.resize((size, size), Image.LANCZOS)


def pad_frac(size: int) -> float:
    """Glyph inset: slightly tighter on very small icons so the frame stays legible."""
    if size <= 32:
        return 0.14
    if size <= 64:
        return 0.16
    return 0.19


# --------------------------------------------------------------------------
# ICNS writer (Pillow lacks an ICNS encoder on some builds)
# --------------------------------------------------------------------------

def _png_bytes(img: Image.Image) -> bytes:
    import io

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def write_icns(path: Path, sizes):
    """Write a modern PNG-based .icns.

    OSType -> pixel size, per the classic icns spec:
      is32=16, il32=32, ih32=48, ic07=128, ic08=256, ic09=512, ic10=1024,
      ic11=32 (16@2x), ic12=64 (32@2x), ic13=256 (128@2x), ic14=512 (256@2x).
    """
    entries = [
        ("is32", 16),
        ("il32", 32),
        ("ih32", 48),
        ("ic07", 128),
        ("ic08", 256),
        ("ic09", 512),
        ("ic10", 1024),
        ("ic11", 32),
        ("ic12", 64),
        ("ic13", 256),
        ("ic14", 512),
    ]
    body = b""
    for ostype, px in entries:
        data = _png_bytes(app_icon(px))
        body += ostype.encode("ascii") + struct.pack(">I", len(data) + 8) + data
    path.write_bytes(b"icns" + struct.pack(">I", len(body) + 8) + body)


# --------------------------------------------------------------------------
# NSIS wizard images + DMG background
# --------------------------------------------------------------------------

def find_font(candidates, size):
    for name in candidates:
        for base in [Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts", Path("/usr/share/fonts"), Path("/System/Library/Fonts")]:
            p = base / name
            if p.exists():
                try:
                    return ImageFont.truetype(str(p), size)
                except Exception:
                    continue
    return ImageFont.load_default()


def text_width(font, text):
    box = font.getbbox(text)
    return box[2] - box[0]


def nsis_sidebar(path: Path, w=164, h=314, ss=4):
    """NSIS welcome/finish sidebar: full-height brand panel + white glyph + wordmark."""
    W, H = w * ss, h * ss
    img = Image.new("RGB", (W, H))
    gp = img.load()
    for yy in range(H):
        for xx in range(W):
            t = yy / (H - 1)
            gp[xx, yy] = _lerp(BRAND_INDIGO, BRAND_TEAL, t)
    glyph = draw_glyph(int(W * 0.62))
    gw = int(W * 0.62)
    img.paste(glyph, ((W - gw) // 2, int(H * 0.16)), glyph)
    font = find_font(["segoeui.ttf", "segoeuib.ttf", "DejaVuSans.ttf", "Arial.ttf"], int(W * 0.16))
    d = ImageDraw.Draw(img)
    label = "Persona"
    tw = text_width(font, label)
    d.text(((W - tw) // 2, int(H * 0.16 + gw + H * 0.045)), label, font=font, fill=(255, 255, 255))
    sub = "Identity vault"
    f2 = find_font(["segoeui.ttf", "DejaVuSans.ttf", "Arial.ttf"], int(W * 0.085))
    tw2 = text_width(f2, sub)
    d.text(((W - tw2) // 2, int(H * 0.16 + gw + H * 0.045) + int(W * 0.19)), sub, font=f2, fill=(235, 242, 255))
    img.resize((w, h), Image.LANCZOS).save(path, format="BMP")


def nsis_header(path: Path, w=150, h=57, ss=4):
    """NSIS header image: compact tile + wordmark on a dark slate."""
    W, H = w * ss, h * ss
    img = Image.new("RGB", (W, H), (0x0F, 0x17, 0x2A))  # brand text-primary dark slate
    tile = app_icon(int(H * 0.82))
    img.paste(tile, (int(H * 0.09), int(H * 0.09)), tile)
    font = find_font(["segoeui.ttf", "segoeuib.ttf", "DejaVuSans.ttf", "Arial.ttf"], int(H * 0.42))
    d = ImageDraw.Draw(img)
    d.text((int(H * 1.05), int(H * 0.28)), "Persona", font=font, fill=(255, 255, 255))
    img.resize((w, h), Image.LANCZOS).save(path, format="BMP")


def dmg_background(path: Path, w=658, h=498, ss=2):
    """DMG Finder background: soft brand field with a faint watermark."""
    W, H = w * ss, h * ss
    img = Image.new("RGB", (W, H))
    gp = img.load()
    # soft, lightened gradient so the white window text/icons stay readable
    for yy in range(H):
        for xx in range(W):
            t = (xx + yy) / (2 * (W - 1))
            base = _lerp(BRAND_INDIGO, BRAND_TEAL, t)
            gp[xx, yy] = _lerp(base, (255, 255, 255), 0.82)
    wm = draw_glyph(int(W * 0.34))
    alpha = wm.split()[3].point(lambda a: int(a * 0.08))
    wm.putalpha(alpha)
    img.paste(wm, (int(W * 0.62), int(H * 0.30)), wm)
    img.resize((w, h), Image.LANCZOS).save(path)


# --------------------------------------------------------------------------

def main() -> None:
    ICONS.mkdir(parents=True, exist_ok=True)
    NSIS.mkdir(parents=True, exist_ok=True)
    MACOS.mkdir(parents=True, exist_ok=True)

    png_sizes = [16, 24, 32, 48, 64, 128, 256, 512, 1024]
    for s in png_sizes:
        app_icon(s).save(ICONS / f"{s}x{s}.png")
    # Tauri's conventional aliases
    app_icon(32).save(ICONS / "32x32.png")
    app_icon(128).save(ICONS / "128x128.png")
    app_icon(256).save(ICONS / "128x128@2x.png")
    app_icon(512).save(ICONS / "512x512.png")
    app_icon(1024).save(ICONS / "512x512@2x.png")
    app_icon(256).save(ICONS / "icon.png")

    # Windows Store / MSIX logo tiles (same design language, square plate).
    for s in [30, 44, 71, 89, 107, 142, 150, 284, 310]:
        app_icon(s).save(ICONS / f"Square{s}x{s}Logo.png")
    app_icon(150).save(ICONS / "StoreLogo.png")

    # Multi-size ICO (Pillow writes it natively)
    app_icon(256).save(
        ICONS / "icon.ico",
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )

    write_icns(ICONS / "icon.icns", png_sizes)

    nsis_sidebar(NSIS / "sidebar.bmp")
    nsis_header(NSIS / "header.bmp")
    dmg_background(MACOS / "dmg-background.png")

    print("icons written:")
    for f in sorted(ICONS.glob("*.png")):
        print(" ", f.name)
    print(" ", "icon.ico", "icon.icns", "nsis/sidebar.bmp", "nsis/header.bmp", "macos/dmg-background.png")


if __name__ == "__main__":
    main()
