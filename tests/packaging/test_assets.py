"""Packaging: tray icons in assets/tray/ — spec: tests/SPEC.md §12 (SPEC-12.9, SPEC-12.10).

SVG facts used here come from the W3C SVG specification: the document element
of an SVG file is `svg` in the namespace http://www.w3.org/2000/svg, and
viewBox is "<min-x> <min-y> <width> <height>" (whitespace and/or comma
separated), where a negative width/height is an error and zero disables rendering.

Colours (SPEC-12.10) are read the way a renderer computes them, not by
searching the text. `fill`, `stroke` and `color` are inherited. The initial
fill is black and the initial stroke is none (SVG 2, Painting). A presentation
attribute loses to a matching <style> rule, and a rule loses to the inline
`style` attribute (SVG 2 §6, CSS Cascade). `currentColor` paints with the
element's own `color` (CSS Color 4). Markup the resolver does not model
(`use`, combinators, at-rules, !important, ...) fails loudly; it is never
guessed.

KDE convention (SPEC-12.10): KIconLoader (KF6 KIconThemes, as installed on
the Deck) replaces the text of <style id="current-color-scheme"> with the
panel's colour scheme (".ColorScheme-Text { color:…; } …"). Elements of class
ColorScheme-Text therefore get the panel's text colour in `color`, and
whatever they paint with `currentColor` follows light and dark panels. The
Breeze icons shipped with Plasma are built the same way.
"""

import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[2]
TRAY_DIR = PROJECT_DIR / "assets" / "tray"

ICON_STATES = ("connected", "disconnected", "busy", "warning", "disabled")  # SPEC-12.9
EXPECTED_ICONS = {f"{state}.svg" for state in ICON_STATES}
SVG_NS = "http://www.w3.org/2000/svg"
IMAGE_SUFFIXES = {".svg", ".svgz", ".png", ".ico", ".xpm", ".xbm", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff"}
_NUMBER = r"[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?"


def _split_tag(tag):
    """'{ns}local' -> ('ns', 'local'); 'local' -> (None, 'local')."""
    if tag.startswith("{"):
        ns, local = tag[1:].split("}", 1)
        return ns, local
    return None, tag


class TrayIconsTest(unittest.TestCase):
    def test_exactly_the_five_state_icons(self):
        """SPEC-12.9: assets/tray/ holds exactly five icons: connected, disconnected, busy, warning, disabled (.svg).

        Every image file anywhere under assets/tray/ counts as an icon.
        """
        self.assertTrue(TRAY_DIR.is_dir(), "assets/tray/ is missing")
        icons = {p.relative_to(TRAY_DIR).as_posix() for p in TRAY_DIR.rglob("*")
                 if p.is_file() and p.suffix.lower() in IMAGE_SUFFIXES}
        self.assertEqual(icons, EXPECTED_ICONS,
                         f"missing: {sorted(EXPECTED_ICONS - icons)}, unexpected: {sorted(icons - EXPECTED_ICONS)}")

    def _parse(self, name):
        path = TRAY_DIR / name
        self.assertTrue(path.is_file(), f"assets/tray/{name} is missing")
        try:
            return ET.parse(path).getroot()
        except ET.ParseError as exc:
            self.fail(f"assets/tray/{name} is not well-formed XML: {exc}")

    def test_each_icon_is_well_formed_xml_with_svg_root(self):
        """SPEC-12.9: each icon is well-formed XML whose root element is <svg>."""
        for name in sorted(EXPECTED_ICONS):
            with self.subTest(icon=name):
                root = self._parse(name)
                _ns, local = _split_tag(root.tag)
                self.assertEqual(local, "svg", f"assets/tray/{name}: root element is <{local}>, not <svg>")

    def test_each_icon_root_is_in_the_svg_namespace(self):
        """SPEC-12.9: the <svg> root is an SVG element, i.e. in the http://www.w3.org/2000/svg namespace.

        (W3C SVG: without xmlns="http://www.w3.org/2000/svg" a standalone file is
        plain XML, not an SVG image, for conforming renderers.)
        """
        for name in sorted(EXPECTED_ICONS):
            with self.subTest(icon=name):
                ns, local = _split_tag(self._parse(name).tag)
                self.assertEqual((ns, local), (SVG_NS, "svg"),
                                 f"assets/tray/{name}: root is {{{ns}}}{local}, expected {{{SVG_NS}}}svg")

    def test_each_icon_has_a_valid_viewbox(self):
        """SPEC-12.9: the <svg> root carries a viewBox attribute: four numbers, positive width and height."""
        for name in sorted(EXPECTED_ICONS):
            with self.subTest(icon=name):
                root = self._parse(name)
                view_box = root.get("viewBox")
                self.assertIsNotNone(view_box, f"assets/tray/{name}: <svg> has no viewBox attribute")
                parts = [p for p in re.split(r"[\s,]+", view_box.strip()) if p]
                self.assertEqual(len(parts), 4, f"assets/tray/{name}: viewBox={view_box!r} is not four numbers")
                for part in parts:
                    self.assertRegex(part, rf"^{_NUMBER}$", f"assets/tray/{name}: viewBox={view_box!r}")
                _min_x, _min_y, width, height = (float(p) for p in parts)
                self.assertGreater(width, 0, f"assets/tray/{name}: viewBox width must be > 0 ({view_box!r})")
                self.assertGreater(height, 0, f"assets/tray/{name}: viewBox height must be > 0 ({view_box!r})")


# ── SPEC-12.10: colours ───────────────────────────────────────────────────────

BREEZE_GREEN = "#27ae60"   # SPEC-12.10: connected.svg
BREEZE_BLUE = "#3daee9"    # SPEC-12.10: busy.svg
BREEZE_RED = "#da4453"     # SPEC-12.10: warning.svg, and never in connected.svg
OUTLINE_ICONS = ("disconnected.svg", "disabled.svg")  # SPEC-12.10: drawn in the panel's text colour
SCHEME_STYLE_ID = "current-color-scheme"
SCHEME_TEXT_CLASS = "ColorScheme-Text"
SCHEME_TEXT_SELECTOR = f".{SCHEME_TEXT_CLASS}"

PAINT_PROPS = ("fill", "stroke")
CASCADED_PROPS = ("fill", "stroke", "color")
INITIAL = {"fill": ("black", "initial value"), "stroke": ("none", "initial value"), "color": ("black", "initial value")}
GRAPHICS = {"path", "rect", "circle", "ellipse", "line", "polyline", "polygon", "text", "tspan", "textPath"}
CONTAINERS = {"svg", "g", "a"}
NOT_RENDERED = {"defs", "clipPath", "mask", "marker", "pattern", "symbol", "linearGradient", "radialGradient",
                "filter", "style", "title", "desc", "metadata", "script"}
_SIMPLE_SELECTOR = re.compile(r"^(?P<type>\*|[A-Za-z][\w-]*)?(?P<rest>(?:[.#][A-Za-z_][\w-]*)*)$")
_HEX = re.compile(r"#([0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3,4})(?![0-9a-zA-Z_-])")
_RGB = re.compile(r"rgba?\(\s*([^)]*)\)", re.I)


def _colour(value):
    """CSS colour -> (r, g, b, a) with 0-255 channels and a in 0..1, a lower-case name, or None."""
    v = value.strip()
    m = re.fullmatch(_HEX.pattern, v)
    if m:
        h = m.group(1)
        if len(h) in (3, 4):
            h = "".join(c * 2 for c in h)
        a = int(h[6:8], 16) / 255 if len(h) == 8 else 1.0
        return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), a
    m = re.fullmatch(_RGB.pattern, v, re.I)
    if m:
        parts = [p for p in re.split(r"[\s,/]+", m.group(1).strip()) if p]
        if len(parts) not in (3, 4):
            return None
        rgb = [round(float(p[:-1]) * 2.55) if p.endswith("%") else round(float(p)) for p in parts[:3]]
        a = (float(parts[3][:-1]) / 100 if parts[3].endswith("%") else float(parts[3])) if len(parts) == 4 else 1.0
        return (*rgb, a)
    if re.fullmatch(r"[A-Za-z]+", v) and v.lower() not in ("currentcolor", "inherit", "initial", "unset", "none"):
        return v.lower()  # a named colour
    return None


def _rgb(hex_colour):
    return _colour(hex_colour)[:3]


class _Svg:
    """An icon parsed with its <style> rules; every lookup failure is a test failure."""

    def __init__(self, test, name):
        self.test, self.name = test, name
        path = TRAY_DIR / name
        test.assertTrue(path.is_file(), f"assets/tray/{name} is missing")
        try:
            self.root = ET.parse(path).getroot()
        except ET.ParseError as exc:
            test.fail(f"assets/tray/{name} is not well-formed XML: {exc}")
        self.styles = [e for e in self.root.iter() if _split_tag(e.tag) == (SVG_NS, "style")]
        self.rules = []  # (specificity, order, selector, matcher, declarations, style id)
        for style in self.styles:
            for selector, decls in self._css_rules("".join(style.itertext())):
                spec, matcher = self._selector(selector)
                self.rules.append((spec, len(self.rules), selector, matcher, decls, style.get("id")))

    def fail(self, message):
        self.test.fail(f"assets/tray/{self.name}: {message}")

    # CSS ------------------------------------------------------------------

    def _declarations(self, text):
        out = {}
        for part in text.split(";"):
            if not part.strip():
                continue
            if ":" not in part:
                self.fail(f"cannot read CSS declaration {part.strip()!r}")
            prop, value = part.split(":", 1)
            if "!important" in value.lower():
                self.fail(f"!important is not modelled by this test ({part.strip()!r})")
            out[prop.strip().lower()] = value.strip()
        return out

    def _css_rules(self, css):
        css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
        if "@" in css:
            self.fail(f"CSS at-rules are not modelled by this test: {css.strip()!r}")
        rules = []
        blocks = css.split("}")
        if blocks[-1].strip():
            self.fail(f"unterminated CSS rule {blocks[-1].strip()!r}")
        for block in blocks[:-1]:
            if "{" not in block:
                self.fail(f"cannot read CSS rule {block.strip()!r}")
            selectors, body = block.split("{", 1)
            decls = self._declarations(body)
            for selector in selectors.split(","):
                rules.append((selector.strip(), decls))
        return rules

    def _selector(self, selector):
        m = _SIMPLE_SELECTOR.match(selector)
        if not selector or not m:
            self.fail(f"CSS selector {selector!r} is not modelled by this test (only type, .class, #id)")
        type_ = m.group("type")
        classes = set(re.findall(r"\.([\w-]+)", m.group("rest")))
        ids = set(re.findall(r"#([\w-]+)", m.group("rest")))
        specificity = (len(ids), len(classes), 1 if type_ and type_ != "*" else 0)

        def matches(elem):
            _ns, local = _split_tag(elem.tag)
            return ((not type_ or type_ == "*" or type_ == local)
                    and classes <= set(elem.get("class", "").split())
                    and all(elem.get("id") == i for i in ids))
        return specificity, matches

    # Cascade ------------------------------------------------------------

    def _computed(self, elem, inherited):
        local = {}
        for prop in CASCADED_PROPS:
            if elem.get(prop) is not None:
                local[prop] = (elem.get(prop).strip(), "presentation attribute")
        for _spec, _order, selector, matches, decls, style_id in sorted(self.rules, key=lambda r: (r[0], r[1])):
            if matches(elem):
                for prop in CASCADED_PROPS:
                    if prop in decls:
                        local[prop] = (decls[prop], f"rule {selector!r} of <style id={style_id!r}>")
        inline = self._declarations(elem.get("style", ""))
        for prop in CASCADED_PROPS:
            if prop in inline:
                local[prop] = (inline[prop], "inline style")
        computed = dict(inherited)
        for prop, (value, origin) in local.items():
            if value.lower() != "inherit":
                computed[prop] = (value, origin)
        return computed

    def graphics(self):
        """[(element, computed, ancestors)] for every rendered graphics element."""
        out = []

        def walk(elem, inherited, ancestors):
            ns, local = _split_tag(elem.tag)
            if ns != SVG_NS or local in NOT_RENDERED:
                return  # editor metadata, definitions and styles are not drawn where they stand
            if local not in GRAPHICS | CONTAINERS:
                self.fail(f"<{local}> is not modelled by this test")
            computed = self._computed(elem, inherited)
            if local in GRAPHICS:
                out.append((elem, computed, ancestors))
            for child in elem:
                walk(child, computed, ancestors + [elem])
        walk(self.root, INITIAL, [])
        return out

    def paint(self, elem, computed, prop):
        """'none', 'currentColor' or a colour (tuple / name) for `prop` of a rendered element."""
        value, origin = computed[prop]
        low = value.lower()
        if low in ("none", "transparent"):
            return "none"
        if low == "currentcolor":
            return "currentColor"
        if low.startswith("url("):
            self.fail(f"<{_split_tag(elem.tag)[1]}> {prop}={value!r} ({origin}): paint servers are not modelled")
        colour = _colour(value)
        if colour is None:
            self.fail(f"<{_split_tag(elem.tag)[1]}> {prop}={value!r} ({origin}) is not a colour this test can read")
        return colour

    def document_colours(self):
        """Every colour literal written anywhere in the file (attributes and <style> text)."""
        texts = ["".join(s.itertext()) for s in self.styles]
        for elem in self.root.iter():
            for attr, value in elem.attrib.items():
                if _split_tag(attr)[1] not in ("id", "href", "class"):
                    texts.append(value)
        found = []
        for text in texts:
            text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
            text = re.sub(r"url\([^)]*\)", "", text, flags=re.I)
            found += [_colour("#" + h) for h in _HEX.findall(text)]
            found += [_colour(m.group(0)) for m in _RGB.finditer(text)]
        return [c for c in found if isinstance(c, tuple)]


class TrayIconColoursTest(unittest.TestCase):
    """SPEC-12.10: KDE Breeze colours; outline icons follow the panel's colour scheme."""

    def _fills(self, svg):
        fills = set()
        for elem, computed, _ancestors in svg.graphics():
            paint = svg.paint(elem, computed, "fill")
            if isinstance(paint, tuple) and paint[3] == 1.0:
                fills.add(paint[:3])
        return fills

    def test_connected_is_filled_green_and_has_no_red(self):
        """SPEC-12.10: connected.svg has a #27ae60 fill (Breeze green) and no #da4453 at all."""
        svg = _Svg(self, "connected.svg")
        self.assertIn(_rgb(BREEZE_GREEN), self._fills(svg), f"connected.svg: no shape is filled {BREEZE_GREEN}")
        self.assertNotIn(_rgb(BREEZE_RED), [c[:3] for c in svg.document_colours()],
                         f"connected.svg uses {BREEZE_RED} (red) somewhere")

    def test_busy_is_filled_blue(self):
        """SPEC-12.10: busy.svg has a #3daee9 fill (Breeze blue)."""
        self.assertIn(_rgb(BREEZE_BLUE), self._fills(_Svg(self, "busy.svg")), f"busy.svg: no shape is filled {BREEZE_BLUE}")

    def test_warning_is_filled_red(self):
        """SPEC-12.10: warning.svg has a #da4453 fill (Breeze red)."""
        self.assertIn(_rgb(BREEZE_RED), self._fills(_Svg(self, "warning.svg")), f"warning.svg: no shape is filled {BREEZE_RED}")

    def test_outline_icons_have_the_color_scheme_style(self):
        """SPEC-12.10: disconnected.svg / disabled.svg: <style id="current-color-scheme"> gives
        .ColorScheme-Text a colour."""
        for name in OUTLINE_ICONS:
            with self.subTest(icon=name):
                svg = _Svg(self, name)
                schemes = [s for s in svg.styles if s.get("id") == SCHEME_STYLE_ID]
                self.assertEqual(len(schemes), 1, f"{name}: expected one <style id={SCHEME_STYLE_ID!r}>")
                colours = [decls.get("color") for _s, _o, selector, _m, decls, style_id in svg.rules
                           if style_id == SCHEME_STYLE_ID and selector == SCHEME_TEXT_SELECTOR and "color" in decls]
                self.assertTrue(colours, f"{name}: <style id={SCHEME_STYLE_ID!r}> sets no color for {SCHEME_TEXT_SELECTOR}")
                self.assertIsNotNone(_colour(colours[-1]), f"{name}: {SCHEME_TEXT_SELECTOR} color {colours[-1]!r} is not a colour")

    def test_outline_icons_draw_color_scheme_text_elements_with_current_color(self):
        """SPEC-12.10: in disconnected.svg / disabled.svg elements of class ColorScheme-Text are drawn with
        currentColor, and that colour is the one <style id="current-color-scheme"> gives them."""
        for name in OUTLINE_ICONS:
            with self.subTest(icon=name):
                svg = _Svg(self, name)
                marked = [e for e in svg.root.iter() if SCHEME_TEXT_CLASS in e.get("class", "").split()]
                self.assertTrue(marked, f"{name}: no element has class {SCHEME_TEXT_CLASS!r}")
                drawn = [(elem, computed) for elem, computed, ancestors in svg.graphics()
                         if any(m is elem or m in ancestors for m in marked)
                         and "currentColor" in (svg.paint(elem, computed, p) for p in PAINT_PROPS)]
                self.assertTrue(drawn, f"{name}: nothing of class {SCHEME_TEXT_CLASS!r} is drawn with currentColor")
                for elem, computed in drawn:
                    self.assertEqual(computed["color"][1], f"rule {SCHEME_TEXT_SELECTOR!r} of <style id={SCHEME_STYLE_ID!r}>",
                                     f"{name}: <{_split_tag(elem.tag)[1]}> takes its colour from {computed['color'][1]}")

    def test_outline_icons_set_no_colour_of_their_own(self):
        """SPEC-12.10: disconnected.svg / disabled.svg do not colour their lines themselves: everything
        they draw is currentColor from the colour scheme, never a colour written in the file."""
        for name in OUTLINE_ICONS:
            with self.subTest(icon=name):
                svg = _Svg(self, name)
                for elem, computed, _ancestors in svg.graphics():
                    tag = _split_tag(elem.tag)[1]
                    for prop in PAINT_PROPS:
                        paint = svg.paint(elem, computed, prop)
                        if paint == "none":
                            continue
                        self.assertEqual(paint, "currentColor",
                                         f"{name}: <{tag}> {prop} is {computed[prop][0]!r} ({computed[prop][1]})")
                        self.assertEqual(computed["color"][1],
                                         f"rule {SCHEME_TEXT_SELECTOR!r} of <style id={SCHEME_STYLE_ID!r}>",
                                         f"{name}: <{tag}> {prop} is currentColor, but its colour comes from "
                                         f"{computed['color'][1]}, not from the colour scheme")


if __name__ == "__main__":
    unittest.main()
