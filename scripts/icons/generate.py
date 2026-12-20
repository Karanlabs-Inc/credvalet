#!/usr/bin/env python3
"""Turns the icons in scripts/icons/iconoir and the logos in
scripts/icons/services into Swift.

    python3 scripts/icons/generate.py

The app draws its icons itself, from the lines written here, and carries no
picture files. To add an icon, put its SVG from https://iconoir.com (the
"regular" set) into scripts/icons/iconoir and run this again: the file name
becomes the case of `Icon`, `shield-check.svg` as `.shieldCheck`.

The mark of a service is drawn the same way. To add one, put its SVG into a
folder of scripts/icons/services, as it came, and add a line to logos.json
there: the case of `ServiceLogo` it becomes, the file, the colour of the
brand, and the names of the services it stands in front of. A mark is one
colour and is drawn in a box of 24 by 24.

Every path is rewritten with the three commands the app reads: M, L and C,
with absolute coordinates, and Z. Needs nothing but Python 3.
"""
import json
import math
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

HERE = pathlib.Path(__file__).resolve().parent
SOURCE = HERE / "iconoir"
SUPPORT = HERE.parents[1] / "Sources" / "CredValetApp" / "Support"
TARGET = SUPPORT / "IconDrawings.swift"
LOGOS = HERE / "services"
LOGO_TARGET = SUPPORT / "ServiceLogoDrawings.swift"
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
    root = parsed(path)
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


def parsed(path):
    """The root of an SVG file that declares no entities."""
    text = path.read_text()
    # A drawing declares no entities. A file that does is not read at all,
    # so nothing in it can be expanded or fetched by the parser.
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ValueError(f"{path.name}: a DOCTYPE or an entity, which a drawing has no use for")
    root = ET.fromstring(text)
    if root.get("viewBox") != "0 0 24 24":
        raise ValueError(f"{path.name}: the drawings are made in a box of 24 by 24")
    return root


def mark(path):
    """The shapes of a logo, each with how opaque it is, and whether they
    are filled by the even-odd rule."""
    root = parsed(path)
    # A mark is one colour. A file that names others is a different
    # picture from the one that would be drawn.
    if root.get("fill", "currentColor") != "currentColor" or root.get("stroke", "none") != "none":
        raise ValueError(f"{path.name}: a fill or a stroke on the whole drawing")
    shapes, rules = [], set()
    for element in root.iter():
        tag = element.tag.split("}")[-1]
        if tag in ("svg", "title"):
            continue
        if tag != "path":
            raise ValueError(f"{path.name}: <{tag}>, which this script does not read")
        unread = set(element.keys()) - {"d", "fill-rule", "clip-rule", "fill-opacity"}
        if unread:
            raise ValueError(f"{path.name}: {', '.join(sorted(unread))} on a path, which this script does not read")
        commands = plain(element.get("d", ""))
        for kind, values in commands:
            # Where a line or a curve ends. What bends a curve on its way
            # there may lie outside the box without the curve leaving it.
            for value in values[-2:]:
                if not -1 <= value <= BOX + 1:
                    raise ValueError(f"{path.name}: a point outside the box: {value}")
        opacity = float(element.get("fill-opacity", "1"))
        if not 0 < opacity <= 1:
            raise ValueError(f"{path.name}: a shape that is not seen, or more than opaque: {opacity}")
        rules.add(element.get("fill-rule", root.get("fill-rule", "nonzero")))
        shapes.append((written(commands), opacity))
    if not shapes:
        raise ValueError(f"{path.name}: nothing to draw")
    if len(rules) != 1 or not rules <= {"nonzero", "evenodd"}:
        raise ValueError(f"{path.name}: shapes filled by different rules: {sorted(rules)}")
    return shapes, rules == {"evenodd"}


def folded(name):
    """A name as the app looks it up: its letters and digits, in lower case."""
    return "".join(ch for ch in name.lower() if ch.isascii() and ch.isalnum())


def write_icons():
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


def write_logos():
    listed = json.loads((LOGOS / "logos.json").read_text())
    logos, names, files = [], {}, set()
    for entry in listed["logos"]:
        name, file, color = entry["logo"], entry["file"], entry["color"]
        if not re.fullmatch(r"[a-z][A-Za-z0-9]*", name) or name in {logo[0] for logo in logos}:
            raise ValueError(f"logos.json: {name!r} is not a name a case can have, or is there twice")
        if not re.fullmatch(r"[0-9A-F]{6}", color):
            raise ValueError(f"logos.json: {name}: a colour is six digits, as in 635BFF, not {color!r}")
        if entry["from"] not in listed["sources"]:
            raise ValueError(f"logos.json: {name}: no source called {entry['from']!r}")
        if file in files:
            raise ValueError(f"logos.json: {file} is listed twice")
        files.add(file)
        # Only a file of this folder, whatever the list says.
        source = (LOGOS / file).resolve()
        if LOGOS.resolve() not in source.parents or source.suffix != ".svg":
            raise ValueError(f"logos.json: {name}: {file!r} is not a drawing in {LOGOS.name}")
        shapes, even_odd = mark(source)
        logos.append((name, color, shapes, even_odd))
        if not entry["services"]:
            raise ValueError(f"logos.json: {name} stands in front of no service")
        for service in entry["services"]:
            key = folded(service)
            if not key or names.setdefault(key, name) != name:
                raise ValueError(f"logos.json: {service!r} is empty or has two logos")
    unlisted = {str(p.relative_to(LOGOS)) for p in LOGOS.glob("*/*.svg")} - files
    if unlisted:
        raise ValueError(f"not in logos.json: {', '.join(sorted(unlisted))}")

    credits = "; ".join(
        f"{source['name']} {source['version']} ({source['license']})" for source in listed["sources"].values())
    out = [
        "// Written by scripts/icons/generate.py from the logos in scripts/icons/services.",
        "// Do not edit: add or change a logo there and run the script again.",
        "//",
        f"// The drawings are from {credits}.",
        "// The marks are trademarks of their owners, shown to say which service a",
        "// record is for. See NOTICE.",
        "",
        "/// The mark of a service, drawn in one colour.",
        "enum ServiceLogo: String, CaseIterable, Hashable, Sendable {",
    ]
    out += [f"    case {name}" for name, _, _, _ in logos]
    out += [
        "",
        "    /// The colour of the brand, as `0xRRGGBB`.",
        "    var color: UInt32 {",
        "        switch self {",
    ]
    out += [f"        case .{name}: return 0x{color}" for name, color, _, _ in logos]
    out += [
        "        }",
        "    }",
        "",
        "    /// What to fill, in a box of 24 by 24: the shapes, each a path of `M`,",
        "    /// `L`, `C` and `Z` with absolute coordinates and how opaque it is,",
        "    /// and whether they are filled by the even-odd rule.",
        "    var source: (shapes: [(path: String, opacity: Double)], evenOdd: Bool) {",
        "        switch self {",
    ]
    for name, _, shapes, even_odd in logos:
        out.append(f"        case .{name}:")
        out.append("            return ([")
        out += [f'                ("{path}", {number(opacity)}),' for path, opacity in shapes]
        out.append(f"            ], {'true' if even_odd else 'false'})")
    out += [
        "        }",
        "    }",
        "",
        "    /// The names services go by, as their letters and digits in lower",
        "    /// case, and the logo of each.",
        "    static let names: [String: ServiceLogo] = [",
    ]
    out += [f'        "{key}": .{name},' for key, name in sorted(names.items())]
    out += ["    ]", "}", ""]
    LOGO_TARGET.write_text("\n".join(out))
    print(f"wrote {len(logos)} logos to {LOGO_TARGET.relative_to(HERE.parents[1])}")


def main():
    write_icons()
    write_logos()


if __name__ == "__main__":
    main()
