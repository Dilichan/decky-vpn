'use strict';
/**
 * Frontend: pure style builders of src/ui/styles.ts —
 * spec: tests/SPEC.md §13 (SPEC-13.3 … SPEC-13.7).
 *
 * Shapes and positions are evaluated from the returned React style objects
 * with CSS rules — CSS 2.1 §8/§10 (box model, absolutely positioned boxes:
 * insets are measured from the containing block's padding edge), CSS UI 3
 * box-sizing, CSS Backgrounds 3 §4–5 (border shorthand, border-radius with
 * §5.5 overlapping-curve scaling), CSS Transforms 1/2 — never with the
 * builders' own formulas. React: a unitless number on a length property is px;
 * properties are applied in declaration order.
 *
 * Unsupported CSS (calc(), scale(), min/max sizes, …) fails loudly instead of
 * being guessed.
 */
const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const BUILD_UI = path.resolve(__dirname, '..', '.build', 'frontend', 'ui');

function load(name) {
  const file = path.join(BUILD_UI, name);
  if (!fs.existsSync(file)) {
    throw new Error(`${file} is missing — tests/run_all.sh compiles src/ui into tests/.build/frontend first`);
  }
  return require(file);
}

const styles = load('styles.js');
const { THEMES } = load('theme.js');

const VARIANTS = ['eva02', 'system'];                                                   // SPEC-13.1
const STATES = ['connected', 'disconnected', 'busy', 'error', 'warning', 'disabled'];    // SPEC-13.6
const EPS = 1e-6;
const near = (a, b) => Math.abs(a - b) < EPS;

// ── CSS values ────────────────────────────────────────────────────────────────

const unset = (v) => v === undefined || v === null || v === '';
const isAuto = (v) => unset(v) || v === 'auto';
const NUM = String.raw`[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?`;

/** CSS length -> px. `basis` resolves percentages (omit it where % is not allowed). */
function lengthPx(value, what, basis) {
  if (typeof value === 'number') {
    if (Number.isFinite(value)) return value;
  } else if (typeof value === 'string') {
    const s = value.trim().toLowerCase();
    let m = new RegExp(`^(${NUM})px$`).exec(s);
    if (m) return Number(m[1]);
    if (/^[+-]?(?:0+\.?0*|\.0+)$/.test(s)) return 0;
    m = new RegExp(`^(${NUM})%$`).exec(s);
    if (m && basis !== undefined) return (Number(m[1]) * basis) / 100;
  }
  return assert.fail(`${what}: cannot evaluate ${JSON.stringify(value)} as a px length`);
}

const SIDES = ['Top', 'Right', 'Bottom', 'Left'];

/** 1–4 value shorthand -> [top, right, bottom, left]. */
function fourSides(value, what) {
  const parts = typeof value === 'number' ? [value] : String(value).trim().split(/\s+/);
  if (parts.length > 4 || parts[0] === '') assert.fail(`${what}: bad value ${JSON.stringify(value)}`);
  const [a, b = a, c = a, d = b] = parts;
  return [a, b, c, d];
}

const BORDER_STYLES = new Set(['none', 'hidden', 'dotted', 'dashed', 'solid', 'double', 'groove', 'ridge', 'inset', 'outset']);
const BORDER_WIDTH_KEYWORDS = { thin: 1, medium: 3, thick: 5 }; // as Chromium (Steam CEF) renders them

function borderWidthPx(value, what) {
  const key = typeof value === 'string' ? value.trim().toLowerCase() : null;
  return key in BORDER_WIDTH_KEYWORDS ? BORDER_WIDTH_KEYWORDS[key] : lengthPx(value, what);
}

/** border / border-<side> shorthand -> { width, style } (omitted width = medium, omitted style = none). */
function borderShorthand(value, what) {
  if (typeof value === 'number') return { width: value, style: 'none' };
  const tokens = String(value).replace(/[a-z-]+\([^)]*\)/gi, ' colour ').trim().split(/\s+/).filter(Boolean);
  const out = { width: BORDER_WIDTH_KEYWORDS.medium, style: 'none' };
  for (const token of tokens) {
    const low = token.toLowerCase();
    if (BORDER_STYLES.has(low)) out.style = low;
    else if (low in BORDER_WIDTH_KEYWORDS || /^[+-]?\.?\d/.test(low)) out.width = borderWidthPx(token, what);
  }
  return out;
}

/** Used border widths, paddings and margins ([top, right, bottom, left]) and box-sizing. */
function boxModel(style, what) {
  const border = SIDES.map(() => ({ width: BORDER_WIDTH_KEYWORDS.medium, style: 'none' }));
  const padding = [0, 0, 0, 0];
  const margin = [0, 0, 0, 0];
  const marginPx = (v, label) => (v === 'auto' ? 0 : lengthPx(v, label));
  for (const [key, value] of Object.entries(style)) {
    if (unset(value)) continue;
    const label = `${what}.${key}`;
    let m;
    if (key === 'border') {
      const b = borderShorthand(value, label);
      border.forEach((_, i) => { border[i] = { ...b }; });
    } else if ((m = /^border(Top|Right|Bottom|Left)$/.exec(key))) {
      border[SIDES.indexOf(m[1])] = borderShorthand(value, label);
    } else if (key === 'borderWidth') {
      fourSides(value, label).forEach((v, i) => { border[i].width = borderWidthPx(v, label); });
    } else if ((m = /^border(Top|Right|Bottom|Left)Width$/.exec(key))) {
      border[SIDES.indexOf(m[1])].width = borderWidthPx(value, label);
    } else if (key === 'borderStyle') {
      fourSides(value, label).forEach((v, i) => { border[i].style = String(v).toLowerCase(); });
    } else if ((m = /^border(Top|Right|Bottom|Left)Style$/.exec(key))) {
      border[SIDES.indexOf(m[1])].style = String(value).toLowerCase();
    } else if (/^border(?:(?:Top|Right|Bottom|Left)?Color|(?:(?:Top|Bottom)(?:Left|Right))?Radius|Image\w*|Collapse|Spacing)$/.test(key)) {
      // no effect on the box size
    } else if (/^border/.test(key)) {
      assert.fail(`${label}: not evaluated by this test`);
    } else if (key === 'padding') {
      fourSides(value, label).forEach((v, i) => { padding[i] = lengthPx(v, label); });
    } else if ((m = /^padding(Top|Right|Bottom|Left)$/.exec(key))) {
      padding[SIDES.indexOf(m[1])] = lengthPx(value, label);
    } else if (key === 'margin') {
      fourSides(value, label).forEach((v, i) => { margin[i] = marginPx(v, label); });
    } else if ((m = /^margin(Top|Right|Bottom|Left)$/.exec(key))) {
      margin[SIDES.indexOf(m[1])] = marginPx(value, label);
    } else if (/^(?:padding|margin)/.test(key)) {
      assert.fail(`${label}: not evaluated by this test`);
    }
  }
  for (const k of ['minWidth', 'maxWidth', 'minHeight', 'maxHeight', 'aspectRatio', 'zoom']) {
    if (!unset(style[k])) assert.fail(`${what}.${k}: not evaluated by this test`);
  }
  return {
    border: border.map((b) => (b.style === 'none' || b.style === 'hidden' ? 0 : b.width)),
    padding,
    margin,
    borderBox: style.boxSizing === 'border-box',
  };
}

/** Border-box size of a box with a definite width and height. */
function borderBoxSize(style, what) {
  const box = boxModel(style, what);
  const [bt, br, bb, bl] = box.border;
  const [pt, pr, pb, pl] = box.padding;
  const w = lengthPx(style.width, `${what}.width`);
  const h = lengthPx(style.height, `${what}.height`);
  return box.borderBox
    ? { w: Math.max(w, bl + br + pl + pr), h: Math.max(h, bt + bb + pt + pb), box }
    : { w: w + bl + br + pl + pr, h: h + bt + bb + pt + pb, box };
}

/** Transform functions of a `transform` value, e.g. [{ name: 'rotate', args: ['45deg'] }]. */
function transformFunctions(value, what) {
  if (unset(value) || value === 'none') return [];
  const source = String(value).trim();
  const re = /([a-zA-Z0-9]+)\(([^)]*)\)/g;
  if (source.replace(re, '').trim() !== '') assert.fail(`${what}: cannot parse transform ${JSON.stringify(value)}`);
  return [...source.matchAll(re)].map((m) => ({ name: m[1].toLowerCase(), args: m[2].split(',').map((a) => a.trim()) }));
}

const ANGLE_UNITS = { deg: 1, grad: 0.9, rad: 180 / Math.PI, turn: 360 };

function angleDeg(value, what) {
  const m = new RegExp(`^\\s*(${NUM})(deg|grad|rad|turn)\\s*$`, 'i').exec(String(value));
  if (m) return Number(m[1]) * ANGLE_UNITS[m[2].toLowerCase()];
  if (/^\s*[+-]?0+\s*$/.test(String(value))) return 0;
  return assert.fail(`${what}: cannot evaluate angle ${JSON.stringify(value)}`);
}

/** 2D offset from translate functions / the `translate` property; any shape-changing transform fails. */
function translation(style, own, what) {
  let x = 0;
  let y = 0;
  for (const { name, args } of transformFunctions(style.transform, what)) {
    if (name === 'translatex') x += lengthPx(args[0], `${what} ${name}`, own.w);
    else if (name === 'translatey') y += lengthPx(args[0], `${what} ${name}`, own.h);
    else if (name === 'translate' || name === 'translate3d') {
      x += lengthPx(args[0], `${what} ${name}`, own.w);
      if (args[1] !== undefined) y += lengthPx(args[1], `${what} ${name}`, own.h);
    } else if (name !== 'translatez') assert.fail(`${what}: transform ${name}() changes the shape; not evaluated by this test`);
  }
  if (!unset(style.translate) && style.translate !== 'none') {
    const [tx, ty] = String(style.translate).trim().split(/\s+/);
    x += lengthPx(tx, `${what} translate`, own.w);
    if (ty !== undefined) y += lengthPx(ty, `${what} translate`, own.h);
  }
  for (const k of ['scale', 'rotate']) {
    if (!unset(style[k]) && style[k] !== 'none') assert.fail(`${what}.${k}: not evaluated by this test`);
  }
  return { x, y };
}

/** Total rotation in degrees (translations allowed, other transforms fail). */
function rotationDeg(style, what) {
  let deg = 0;
  for (const { name, args } of transformFunctions(style.transform, what)) {
    if (name === 'rotate' || name === 'rotatez') deg += angleDeg(args[0], `${what} ${name}`);
    else if (!/^translate(?:x|y|z|3d)?$/.test(name)) assert.fail(`${what}: transform ${name}() not evaluated by this test`);
  }
  if (!unset(style.rotate) && style.rotate !== 'none') deg += angleDeg(style.rotate, `${what}.rotate`);
  if (!unset(style.scale) && style.scale !== 'none') assert.fail(`${what}.scale: not evaluated by this test`);
  return deg;
}

const CORNERS = ['TopLeft', 'TopRight', 'BottomRight', 'BottomLeft'];

/** border-radius corner list -> [tl, tr, br, bl]. */
function fourCorners(list, what) {
  const parts = String(list).trim().split(/\s+/);
  if (parts.length > 4 || parts[0] === '') assert.fail(`${what}: bad border-radius ${JSON.stringify(list)}`);
  const [a, b = a, c = a, d = b] = parts;
  return [a, b, c, d];
}

/** Used corner radii [{x, y}] (tl, tr, br, bl) of a box of border-box size `size`. */
function usedCornerRadii(style, size, what) {
  const radii = CORNERS.map(() => ({ x: 0, y: 0 })); // initial value: 0
  for (const [key, value] of Object.entries(style)) {
    if (unset(value)) continue;
    const label = `${what}.${key}`;
    if (key === 'borderRadius') {
      const [horizontal, vertical = horizontal] = (typeof value === 'number' ? `${value}px` : String(value)).split('/');
      const hs = fourCorners(horizontal, label);
      const vs = fourCorners(vertical, label);
      CORNERS.forEach((_, i) => {
        radii[i] = { x: lengthPx(hs[i], label, size.w), y: lengthPx(vs[i], label, size.h) };
      });
    } else {
      const m = /^border(Top|Bottom)(Left|Right)Radius$/.exec(key);
      if (!m) continue;
      const [rx, ry = rx] = typeof value === 'number' ? [value] : String(value).trim().split(/\s+/);
      radii[CORNERS.indexOf(m[1] + m[2])] = { x: lengthPx(rx, label, size.w), y: lengthPx(ry, label, size.h) };
    }
  }
  const used = radii.map((r) => (r.x > 0 && r.y > 0 ? r : { x: 0, y: 0 })); // a zero length makes a square corner
  const [tl, tr, br, bl] = used;
  const ratio = (length, sum) => (sum > 0 ? length / sum : Infinity);
  const f = Math.min(1, ratio(size.w, tl.x + tr.x), ratio(size.w, bl.x + br.x),
    ratio(size.h, tl.y + bl.y), ratio(size.h, tr.y + br.y)); // CSS Backgrounds 3 §5.5
  return used.map((r) => ({ x: r.x * f, y: r.y * f }));
}

// ── Toggle geometry ───────────────────────────────────────────────────────────

/** Insets (top/right/bottom/left) after `inset` and the longhands, in declaration order. */
function insets(style, what) {
  const out = { top: undefined, right: undefined, bottom: undefined, left: undefined };
  for (const [key, value] of Object.entries(style)) {
    if (unset(value)) continue;
    if (key === 'inset') [out.top, out.right, out.bottom, out.left] = fourSides(value, `${what}.inset`);
    else if (key in out) out[key] = value;
    else if (/^inset/.test(key)) assert.fail(`${what}.${key}: not evaluated by this test`);
  }
  return out;
}

/** One axis of an absolutely positioned box (CSS 2.1 §10.3.7 / §10.6.4, left-to-right). */
function resolveAxis({ start, end, size, marginStart, marginEnd, extra, borderBox, containing, what }) {
  let outer = null;
  if (!isAuto(size)) {
    const s = lengthPx(size, `${what} size`, containing);
    outer = borderBox ? Math.max(s, extra) : s + extra;
  }
  if (!isAuto(start)) {
    const offset = lengthPx(start, `${what} start inset`, containing);
    if (outer === null) {
      if (isAuto(end)) assert.fail(`${what}: auto size with a single inset (shrink-to-fit) is not evaluated`);
      outer = containing - offset - lengthPx(end, `${what} end inset`, containing) - marginStart - marginEnd;
    }
    return { pos: offset + marginStart, size: outer };
  }
  if (!isAuto(end)) {
    if (outer === null) assert.fail(`${what}: size and start inset are both auto`);
    return { pos: containing - lengthPx(end, `${what} end inset`, containing) - marginEnd - outer, size: outer };
  }
  return assert.fail(`${what}: no inset set — the position would depend on the static position`);
}

/**
 * The knob's border box in the coordinates of the track's padding box (the
 * containing block of an absolutely positioned child).
 */
function toggleGeometry(variant, checked, disabled) {
  const t = THEMES[variant];
  const track = styles.toggleTrackStyle(t, variant, checked, disabled);
  const knob = styles.toggleKnobStyle(t, variant, checked, disabled);
  const where = `${variant}, ${checked ? 'on' : 'off'}${disabled ? ', disabled' : ''}`;

  assert.ok(['relative', 'absolute', 'fixed', 'sticky'].includes(track.position),
    `${where}: the track must be positioned to contain the knob (position=${JSON.stringify(track.position)})`);
  assert.equal(knob.position, 'absolute', `${where}: the knob must be absolutely positioned in the track`);

  const trackSize = borderBoxSize(track, 'track');
  const [tbt, tbr, tbb, tbl] = trackSize.box.border;
  const inner = { w: trackSize.w - tbl - tbr, h: trackSize.h - tbt - tbb };

  const kBox = boxModel(knob, 'knob');
  const ins = insets(knob, 'knob');
  const [kbt, kbr, kbb, kbl] = kBox.border;
  const [kpt, kpr, kpb, kpl] = kBox.padding;
  const [kmt, kmr, kmb, kml] = kBox.margin;
  const horizontal = resolveAxis({
    start: ins.left, end: ins.right, size: knob.width, marginStart: kml, marginEnd: kmr,
    extra: kbl + kbr + kpl + kpr, borderBox: kBox.borderBox, containing: inner.w, what: `${where}: knob horizontal`,
  });
  const vertical = resolveAxis({
    start: ins.top, end: ins.bottom, size: knob.height, marginStart: kmt, marginEnd: kmb,
    extra: kbt + kbb + kpt + kpb, borderBox: kBox.borderBox, containing: inner.h, what: `${where}: knob vertical`,
  });
  const shift = translation(knob, { w: horizontal.size, h: vertical.size }, 'knob');
  return {
    where, inner, track: trackSize,
    x: horizontal.pos + shift.x, y: vertical.pos + shift.y, w: horizontal.size, h: vertical.size,
  };
}

// ── SPEC-13.3 ─────────────────────────────────────────────────────────────────

for (const variant of VARIANTS) {
  describe(`SPEC-13.3 toggle knob geometry (${variant})`, () => {
    for (const disabled of [false, true]) {
      const mode = disabled ? 'disabled' : 'enabled';

      test(`SPEC-13.3 ${variant}/${mode}: the knob lies entirely inside the track, on and off`, () => {
        for (const checked of [false, true]) {
          const g = toggleGeometry(variant, checked, disabled);
          assert.ok(g.w > 0 && g.h > 0, `${g.where}: knob has no area (${g.w}×${g.h})`);
          assert.ok(g.x >= -EPS, `${g.where}: knob sticks out ${-g.x}px past the left edge`);
          assert.ok(g.y >= -EPS, `${g.where}: knob sticks out ${-g.y}px past the top edge`);
          assert.ok(g.x + g.w <= g.inner.w + EPS,
            `${g.where}: knob sticks out ${g.x + g.w - g.inner.w}px past the right edge (inner width ${g.inner.w})`);
          assert.ok(g.y + g.h <= g.inner.h + EPS,
            `${g.where}: knob sticks out ${g.y + g.h - g.inner.h}px past the bottom edge (inner height ${g.inner.h})`);
        }
      });

      test(`SPEC-13.3 ${variant}/${mode}: the knob moves only horizontally`, () => {
        const off = toggleGeometry(variant, false, disabled);
        const on = toggleGeometry(variant, true, disabled);
        assert.ok(near(on.y, off.y), `vertical position changes: off top=${off.y}, on top=${on.y}`);
        assert.ok(near(on.h, off.h), `knob height changes: off ${off.h}, on ${on.h}`);
        assert.ok(on.x > off.x + EPS, `the knob must move right when switched on (off x=${off.x}, on x=${on.x})`);
      });

      test(`SPEC-13.3 ${variant}/${mode}: the gap to the edge is the same on and off`, () => {
        const off = toggleGeometry(variant, false, disabled);
        const on = toggleGeometry(variant, true, disabled);
        const gapOff = off.x;                        // off: knob at the left edge
        const gapOn = on.inner.w - (on.x + on.w);    // on: knob at the right edge
        assert.ok(near(gapOff, gapOn), `edge gap off=${gapOff}px (left) vs on=${gapOn}px (right)`);
      });
    }
  });
}

// ── SPEC-13.4 ─────────────────────────────────────────────────────────────────

function trackCorners(variant, checked, disabled) {
  const track = styles.toggleTrackStyle(THEMES[variant], variant, checked, disabled);
  const size = borderBoxSize(track, 'track');
  return { size, radii: usedCornerRadii(track, size, 'track') };
}

describe('SPEC-13.4 toggle track corners', () => {
  test('SPEC-13.4 eva02: the track has square corners (radius 0)', () => {
    for (const checked of [false, true]) {
      for (const disabled of [false, true]) {
        const { radii } = trackCorners('eva02', checked, disabled);
        radii.forEach((r, i) => assert.ok(near(r.x, 0) && near(r.y, 0),
          `checked=${checked} disabled=${disabled}: ${CORNERS[i]} radius ${r.x}/${r.y}px, expected 0`));
      }
    }
  });

  test('SPEC-13.4 system: the track is a pill (radius = half the height)', () => {
    for (const checked of [false, true]) {
      for (const disabled of [false, true]) {
        const { size, radii } = trackCorners('system', checked, disabled);
        const half = size.h / 2;
        radii.forEach((r, i) => assert.ok(near(r.x, half) && near(r.y, half),
          `checked=${checked} disabled=${disabled}: ${CORNERS[i]} radius ${r.x}/${r.y}px, expected ${half}px (track ${size.w}×${size.h})`));
      }
    }
  });
});

// ── SPEC-13.5 ─────────────────────────────────────────────────────────────────

describe('SPEC-13.5 protocolLabel', () => {
  test('SPEC-13.5 wg -> WG, awg -> AWG, hysteria -> HY2, singbox -> SB', () => {
    for (const [protocol, label] of [['wg', 'WG'], ['awg', 'AWG'], ['hysteria', 'HY2'], ['singbox', 'SB']]) {
      assert.equal(styles.protocolLabel(protocol), label, protocol);
    }
  });

  test('SPEC-13.5 any other value -> WG', () => {
    for (const other of ['', 'openvpn', 'wireguard', 'amneziawg', 'vless', 'hy2', 'sb', 'unknown', undefined, null]) {
      assert.equal(styles.protocolLabel(other), 'WG', JSON.stringify(other) ?? String(other));
    }
  });

  test('SPEC-13.5 names inherited from Object.prototype are "any other" too -> WG', () => {
    for (const other of ['constructor', 'toString', 'valueOf', 'hasOwnProperty', 'isPrototypeOf', '__proto__']) {
      const got = styles.protocolLabel(other);
      const shown = typeof got === 'function' ? `function ${got.name || '(anonymous)'}` : typeof got === 'string' ? JSON.stringify(got) : Object.prototype.toString.call(got);
      assert.equal(got, 'WG', `protocolLabel(${JSON.stringify(other)}) returned ${shown}, expected "WG"`);
    }
  });
});

// ── SPEC-13.6 ─────────────────────────────────────────────────────────────────

const STATUS_TOKEN = {
  connected: 'connected',
  busy: 'connecting',
  error: 'textError',
  warning: 'textWarning',
  disabled: 'textDisabled',
  disconnected: 'textSecondary',
};

describe('SPEC-13.6 statusTextColor', () => {
  for (const variant of VARIANTS) {
    test(`SPEC-13.6 ${variant}: every state uses its colour token`, () => {
      const t = THEMES[variant];
      for (const [state, token] of Object.entries(STATUS_TOKEN)) {
        assert.equal(typeof t[token], 'string', `${variant} theme has no ${token} token`);
        assert.equal(styles.statusTextColor(t, state), t[token], `${state} -> ${token}`);
      }
    });
  }

  test('SPEC-13.6 the token is chosen by name, not by a colour that happens to be equal', () => {
    // In a real theme two tokens may share a colour (e.g. connecting and textWarning);
    // a probe theme gives every token a unique value.
    const keys = new Set(VARIANTS.flatMap((v) => Object.keys(THEMES[v])));
    const probe = Object.fromEntries([...keys].map((k) => [k, `token:${k}`]));
    for (const [state, token] of Object.entries(STATUS_TOKEN)) {
      assert.equal(styles.statusTextColor(probe, state), `token:${token}`, `${state} -> ${token}`);
    }
  });
});

// ── SPEC-13.7 ─────────────────────────────────────────────────────────────────

describe('SPEC-13.7 status indicator shape', () => {
  test('SPEC-13.7 eva02: a diamond — a square turned by 45°, in every state', () => {
    for (const state of STATES) {
      const s = styles.statusIndicatorStyle(THEMES.eva02, 'eva02', state);
      const size = borderBoxSize(s, 'indicator');
      assert.ok(size.w > 0, `${state}: indicator has no size`);
      assert.ok(near(size.w, size.h), `${state}: not a square (${size.w}×${size.h})`);
      const turn = rotationDeg(s, 'indicator');
      assert.ok(near(((turn % 90) + 90) % 90, 45), `${state}: rotated by ${turn}°, a diamond needs 45° (mod 90°)`);
      usedCornerRadii(s, size, 'indicator').forEach((r, i) => assert.ok(r.x < size.w / 2 - EPS && r.y < size.h / 2 - EPS,
        `${state}: ${CORNERS[i]} radius ${r.x}/${r.y}px rounds the square into a circle`));
    }
  });

  test('SPEC-13.7 system: a circle, in every state', () => {
    for (const state of STATES) {
      const s = styles.statusIndicatorStyle(THEMES.system, 'system', state);
      const size = borderBoxSize(s, 'indicator');
      assert.ok(size.w > 0, `${state}: indicator has no size`);
      assert.ok(near(size.w, size.h), `${state}: a circle needs a square box (${size.w}×${size.h})`);
      usedCornerRadii(s, size, 'indicator').forEach((r, i) => assert.ok(near(r.x, size.w / 2) && near(r.y, size.h / 2),
        `${state}: ${CORNERS[i]} radius ${r.x}/${r.y}px, a circle needs ${size.w / 2}px`));
    }
  });
});
