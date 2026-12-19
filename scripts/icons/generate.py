#!/usr/bin/env python3
"""Turns the icons in scripts/icons/iconoir into Swift.

    python3 scripts/icons/generate.py

The app draws its icons itself, from the lines written here, and carries no
picture files. To add an icon, put its SVG from https://iconoir.com (the
"regular" set) into scripts/icons/iconoir and run this again: the file name
becomes the case of `Icon`, `shield-check.svg` as `.shieldCheck`.

Every path is rewritten with the three commands the app reads: M, L and C,
with absolute coordinates, and Z. Needs nothing but Python 3.
"""
import math
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

HERE = pathlib.Path(__file__).resolve().parent
SOURCE = HERE / "iconoir"
TARGET = HERE.parents[1] / "Sources" / "CredValetApp" / "Support" / "IconDrawings.swift"
BOX = 24.0

NUMBER = re.compile(r"[-+]?(?:\d*\.\d+|\d+\.?)(?:[eE][-+]?\d+)?")
ARGUMENTS = {"M": 2, "L": 2, "H": 1, "V": 1, "C": 6, "S": 4, "Q": 4, "T": 2, "A": 7, "Z": 0}


def tokens(d):
    """The commands of a path, each with its numbers: ("M", [x, y]), …"""
    at, out, command = 0, [], None
    while at < len(d):
        ch = d[at]
        if ch in " ,\t\r\n":
            at += 1
        elif ch.upper() in ARGUMENTS:
            command, at = ch, at + 1
            if ch in "Zz":
                out.append((ch, []))
        else:
            if command is None or command in "Zz":
                raise ValueError(f"a number where a command should be, at {at} in {d!r}")
            numbers = []
            for index in range(ARGUMENTS[command.upper()]):
                while at < len(d) and d[at] in " ,\t\r\n":
                    at += 1
                # The two flags of an arc are single digits and may be
                # written without anything between them and the next number.
                if command in "Aa" and index in (3, 4):
                    if d[at] not in "01":
                        raise ValueError(f"an arc flag that is not 0 or 1, at {at} in {d!r}")
                    numbers.append(float(d[at]))
                    at += 1
                    continue
                match = NUMBER.match(d, at)
                if not match:
                    raise ValueError(f"no number at {at} in {d!r}")
                numbers.append(float(match.group()))
                at = match.end()
            out.append((command, numbers))
            # More numbers after a move are lines.
            if command == "M":
                command = "L"
            elif command == "m":
                command = "l"
    return out


def arc(x0, y0, rx, ry, rotation, large, sweep, x, y):
    """An elliptical arc as cubic curves: a list of (x1, y1, x2, y2, x, y)."""
    if (x0, y0) == (x, y):
        return []
    rx, ry = abs(rx), abs(ry)
    if rx == 0 or ry == 0:
        return [(x0, y0, x, y, x, y)]
    phi = math.radians(rotation)
    cos, sin = math.cos(phi), math.sin(phi)
    dx, dy = (x0 - x) / 2, (y0 - y) / 2
    xp, yp = cos * dx + sin * dy, -sin * dx + cos * dy
    scale = xp * xp / (rx * rx) + yp * yp / (ry * ry)
    if scale > 1:
        rx, ry = rx * math.sqrt(scale), ry * math.sqrt(scale)
    top = rx * rx * ry * ry - rx * rx * yp * yp - ry * ry * xp * xp
    bottom = rx * rx * yp * yp + ry * ry * xp * xp
    factor = math.sqrt(max(0.0, top / bottom)) * (-1 if large == sweep else 1)
    cxp, cyp = factor * rx * yp / ry, -factor * ry * xp / rx
    cx, cy = cos * cxp - sin * cyp + (x0 + x) / 2, sin * cxp + cos * cyp + (y0 + y) / 2

    def angle(ux, uy, vx, vy):
        value = math.atan2(ux * vy - uy * vx, ux * vx + uy * vy)
        return value

    start = angle(1, 0, (xp - cxp) / rx, (yp - cyp) / ry)
    delta = angle((xp - cxp) / rx, (yp - cyp) / ry, (-xp - cxp) / rx, (-yp - cyp) / ry)
    if not sweep and delta > 0:
        delta -= 2 * math.pi
    elif sweep and delta < 0:
        delta += 2 * math.pi

    pieces = max(1, math.ceil(abs(delta) / (math.pi / 2) - 1e-9))
    step = delta / pieces
    handle = 4 / 3 * math.tan(step / 4)
    curves = []
    for index in range(pieces):
        a, b = start + index * step, start + (index + 1) * step

        def point(t, dt=0.0):
            px = rx * (math.cos(t) - dt * math.sin(t))
            py = ry * (math.sin(t) + dt * math.cos(t))
            return cos * px - sin * py + cx, sin * px + cos * py + cy

        x1, y1 = point(a, handle)
        x2, y2 = point(b, -handle)
        ex, ey = point(b)
        curves.append((x1, y1, x2, y2, ex, ey))
    # End exactly where the path says, not where the arithmetic lands.
    last = curves[-1]
    curves[-1] = (last[0], last[1], last[2], last[3], x, y)
    return curves


def plain(d):
    """A path with M, L, C and Z only, in absolute coordinates."""
    out = []
    x = y = startx = starty = 0.0
    control = None  # the last control point, for S and T
    previous = ""
    for command, n in tokens(d):
        relative = command.islower()
        kind = command.upper()
        ox, oy = (x, y) if relative else (0.0, 0.0)
        if kind == "M":
            x, y = n[0] + ox, n[1] + oy
            startx, starty = x, y
            out.append(("M", [x, y]))
        elif kind == "L":
            x, y = n[0] + ox, n[1] + oy
            out.append(("L", [x, y]))
        elif kind == "H":
            x = n[0] + ox
            out.append(("L", [x, y]))
        elif kind == "V":
            y = n[0] + oy
            out.append(("L", [x, y]))
        elif kind == "C":
            p = [n[0] + ox, n[1] + oy, n[2] + ox, n[3] + oy, n[4] + ox, n[5] + oy]
            out.append(("C", p))
            control, (x, y) = (p[2], p[3]), (p[4], p[5])
        elif kind == "S":
            first = (2 * x - control[0], 2 * y - control[1]) if previous in "CS" and control else (x, y)
            p = [first[0], first[1], n[0] + ox, n[1] + oy, n[2] + ox, n[3] + oy]
            out.append(("C", p))
            control, (x, y) = (p[2], p[3]), (p[4], p[5])
        elif kind in "QT":
            if kind == "Q":
                qx, qy, ex, ey = n[0] + ox, n[1] + oy, n[2] + ox, n[3] + oy
            else:
                qx, qy = (2 * x - control[0], 2 * y - control[1]) if previous in "QT" and control else (x, y)
                ex, ey = n[0] + ox, n[1] + oy
            out.append(("C", [x + 2 / 3 * (qx - x), y + 2 / 3 * (qy - y),
                              ex + 2 / 3 * (qx - ex), ey + 2 / 3 * (qy - ey), ex, ey]))
            control, (x, y) = (qx, qy), (ex, ey)
        elif kind == "A":
            ex, ey = n[5] + ox, n[6] + oy
            for curve in arc(x, y, n[0], n[1], n[2], n[3] != 0, n[4] != 0, ex, ey):
                out.append(("C", list(curve)))
            x, y = ex, ey
        elif kind == "Z":
            out.append(("Z", []))
            x, y = startx, starty
        if kind not in "CSQT":
            control = None
        previous = kind
    return out


def number(value):
    text = f"{value:.3f}".rstrip("0").rstrip(".")
    return "0" if text in ("-0", "") else text


def written(commands):
    return "".join(kind + " ".join(number(v) for v in values) for kind, values in commands)


def drawing(path):
    """The lines and the filled shapes of one SVG, as two strings."""
    text = path.read_text()
    # An icon declares no entities. A file that does is not read at all,
    # so nothing in it can be expanded or fetched by the parser.
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ValueError(f"{path.name}: a DOCTYPE or an entity, which an icon has no use for")
    root = ET.fromstring(text)
    if root.get("viewBox") != "0 0 24 24":
        raise ValueError(f"{path.name}: the icons are drawn in a box of 24 by 24")
    lines, shapes = [], []
    for element in root.iter():
        tag = element.tag.split("}")[-1]
        if tag == "svg":
            continue
        if tag != "path" or element.get("transform"):
            raise ValueError(f"{path.name}: <{tag}> or a transform, which this script does not read")
        commands = plain(element.get("d", ""))
        for kind, values in commands:
            for value in values:
                if not -1 <= value <= BOX + 1:
                    raise ValueError(f"{path.name}: a point outside the box: {value}")
        if element.get("stroke", root.get("stroke", "none")) != "none":
            lines.append(written(commands))
        if element.get("fill", root.get("fill", "none")) != "none":
            shapes.append(written(commands))
    if not lines and not shapes:
        raise ValueError(f"{path.name}: nothing to draw")
    return "".join(lines), "".join(shapes)


def case(name):
    first, *rest = name.split("-")
    return first + "".join(part.capitalize() for part in rest)


def main():
    files = sorted(SOURCE.glob("*.svg"))
    if not files:
        sys.exit(f"no icons in {SOURCE}")
    out = [
        "// Written by scripts/icons/generate.py from the icons in scripts/icons/iconoir.",
        "// Do not edit: add or change an icon there and run the script again.",
        "//",
        "// The icons are from Iconoir, https://iconoir.com, under the MIT license.",
        "// Copyright (c) 2021 Luca Burgio. See NOTICE.",
        "",
        "/// An icon of the app, named as in the Iconoir set.",
        "enum Icon: String, CaseIterable, Hashable, Sendable {",
    ]
    for path in files:
        out.append(f'    case {case(path.stem)} = "{path.stem}"')
    out += [
        "",
        "    /// What to draw, in a box of 24 by 24: the lines, and the shapes that",
        "    /// are filled. Each is a path of `M`, `L`, `C` and `Z` with absolute",
        "    /// coordinates.",
        "    var source: (lines: String, shapes: String) {",
        "        switch self {",
    ]
    for path in files:
        lines, shapes = drawing(path)
        out.append(f"        case .{case(path.stem)}:")
        out.append(f'            return ("{lines}", "{shapes}")')
    out += ["        }", "    }", "}", ""]
    TARGET.write_text("\n".join(out))
    print(f"wrote {len(files)} icons to {TARGET.relative_to(HERE.parents[1])}")


if __name__ == "__main__":
    main()
