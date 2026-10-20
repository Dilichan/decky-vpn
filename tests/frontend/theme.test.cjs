'use strict';
/**
 * Frontend: the theme set, the persisted theme choice and the EVA-02 UI font —
 * spec: tests/SPEC.md §13 (SPEC-13.1, SPEC-13.2, SPEC-13.8).
 *
 * Runs against src/ui compiled by tests/run_all.sh into tests/.build/frontend
 * (CommonJS; React replaced by tests/support/frontend/react-stub.cjs).
 *
 * The plugin UI runs in Steam's CEF page, so the tests give Node a browser-like
 * global scope (window === self === globalThis) and a Web Storage object that
 * follows the HTML spec (getItem() returns null for a missing key, values are
 * strings, named-property access works).
 */
const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const BUILD_DIR = path.resolve(__dirname, '..', '.build', 'frontend');
const THEME_JS = path.join(BUILD_DIR, 'ui', 'theme.js');
const STYLES_JS = path.join(BUILD_DIR, 'ui', 'styles.js');

const THEME_NAMES = ['eva02', 'system']; // SPEC-13.1
const DEFAULT_THEME = 'eva02';           // SPEC-13.1
const STORAGE_KEY = 'decky-vpn-theme';   // SPEC-13.2

// ── Module loading ────────────────────────────────────────────────────────────

/** require() a compiled module from scratch (the theme choice is read on load). */
function freshLoad(file) {
  if (!fs.existsSync(file)) {
    throw new Error(`${file} is missing — tests/run_all.sh compiles src/ui into tests/.build/frontend first`);
  }
  for (const id of Object.keys(require.cache)) {
    if (id.startsWith(BUILD_DIR + path.sep)) delete require.cache[id];
  }
  return require(file);
}

// ── Browser-like globals ──────────────────────────────────────────────────────

for (const alias of ['window', 'self']) {
  if (!(alias in globalThis)) {
    Object.defineProperty(globalThis, alias, { value: globalThis, configurable: true, writable: true });
  }
}

const ORIGINAL_LOCAL_STORAGE = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');

function restoreLocalStorage() {
  if (ORIGINAL_LOCAL_STORAGE) Object.defineProperty(globalThis, 'localStorage', ORIGINAL_LOCAL_STORAGE);
  else delete globalThis.localStorage;
}

/** Run fn with globalThis.localStorage defined by `descriptor` (or absent when null). */
function withLocalStorage(descriptor, fn) {
  if (descriptor === null) delete globalThis.localStorage;
  else Object.defineProperty(globalThis, 'localStorage', { configurable: true, enumerable: true, ...descriptor });
  try {
    return fn();
  } finally {
    restoreLocalStorage();
  }
}

/** In-memory Storage (Web Storage API), including named-property access. */
function memoryStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  const api = {
    get length() { return map.size; },
    key(i) { const keys = [...map.keys()]; return i >= 0 && i < keys.length ? keys[i] : null; },
    getItem(k) { k = String(k); return map.has(k) ? map.get(k) : null; },
    setItem(k, v) { map.set(String(k), String(v)); },
    removeItem(k) { map.delete(String(k)); },
    clear() { map.clear(); },
  };
  const storage = new Proxy(api, {
    get(target, prop, receiver) {
      if (typeof prop === 'string' && !(prop in target)) return map.has(prop) ? map.get(prop) : undefined;
      return Reflect.get(target, prop, receiver);
    },
    set(target, prop, value, receiver) {
      if (typeof prop === 'string' && !(prop in target)) { map.set(prop, String(value)); return true; }
      return Reflect.set(target, prop, value, receiver);
    },
    has(target, prop) { return (typeof prop === 'string' && map.has(prop)) || Reflect.has(target, prop); },
    deleteProperty(target, prop) { if (typeof prop === 'string') map.delete(prop); return true; },
  });
  return { storage, map };
}

const securityError = () => new DOMException('The operation is insecure.', 'SecurityError');

/** A Storage whose every operation throws (storage blocked for the page). */
const throwingStorage = {
  get length() { throw securityError(); },
  key() { throw securityError(); },
  getItem() { throw securityError(); },
  setItem() { throw securityError(); },
  removeItem() { throw securityError(); },
  clear() { throw securityError(); },
};

/** Active theme variant after a fresh page load with the given localStorage. */
function variantAfterLoad(descriptor) {
  return withLocalStorage(descriptor, () => freshLoad(STYLES_JS).getThemeVariant());
}

// ── SPEC-13.1 ─────────────────────────────────────────────────────────────────

describe('SPEC-13.1 themes', () => {
  test('SPEC-13.1 there are exactly two themes: eva02 and system', () => {
    const { THEMES } = freshLoad(THEME_JS);
    assert.deepEqual(Object.keys(THEMES).sort(), [...THEME_NAMES].sort());
    for (const name of THEME_NAMES) {
      assert.equal(typeof THEMES[name], 'object', `THEMES.${name} is not a token set`);
      assert.ok(THEMES[name] !== null && Object.keys(THEMES[name]).length > 0, `THEMES.${name} is empty`);
    }
    assert.notDeepEqual(THEMES.eva02, THEMES.system, 'eva02 and system are the same token set');
  });

  test('SPEC-13.1 the default theme is eva02', () => {
    const { DEFAULT_THEME: exported, THEMES, getTheme } = freshLoad(THEME_JS);
    assert.equal(exported, DEFAULT_THEME);
    assert.deepEqual(getTheme(), THEMES.eva02, 'getTheme() without an argument must give the eva02 tokens');
  });

  test('SPEC-13.1 getTheme(name) returns that theme', () => {
    const { THEMES, getTheme } = freshLoad(THEME_JS);
    for (const name of THEME_NAMES) assert.deepEqual(getTheme(name), THEMES[name], name);
  });

  test('SPEC-13.1 with no stored choice the active theme is eva02', () => {
    const { storage } = memoryStorage();
    assert.equal(variantAfterLoad({ value: storage, writable: true }), DEFAULT_THEME);
  });
});

// ── SPEC-13.2 ─────────────────────────────────────────────────────────────────

describe('SPEC-13.2 persisted theme choice', () => {
  test('SPEC-13.2 a choice stored under "decky-vpn-theme" is used on load', () => {
    for (const name of THEME_NAMES) {
      const { storage } = memoryStorage({ [STORAGE_KEY]: name });
      assert.equal(variantAfterLoad({ value: storage, writable: true }), name, `stored ${JSON.stringify(name)}`);
    }
  });

  test('SPEC-13.2 missing value -> eva02', () => {
    const { storage } = memoryStorage({ 'some-other-key': 'system' });
    assert.equal(variantAfterLoad({ value: storage, writable: true }), DEFAULT_THEME);
  });

  test('SPEC-13.2 unknown stored value -> eva02', () => {
    for (const bogus of ['dark', 'light', 'eva03', 'EVA-02', '', 'null', 'undefined', '[object Object]']) {
      const { storage } = memoryStorage({ [STORAGE_KEY]: bogus });
      assert.equal(variantAfterLoad({ value: storage, writable: true }), DEFAULT_THEME, `stored ${JSON.stringify(bogus)}`);
    }
  });

  test('SPEC-13.2 localStorage.getItem throws -> eva02 (and the module still loads)', () => {
    assert.equal(variantAfterLoad({ value: throwingStorage, writable: true }), DEFAULT_THEME);
  });

  test('SPEC-13.2 reading window.localStorage itself throws (SecurityError) -> eva02', () => {
    assert.equal(variantAfterLoad({ get() { throw securityError(); } }), DEFAULT_THEME);
  });

  test('SPEC-13.2 no localStorage at all -> eva02', () => {
    assert.equal(variantAfterLoad(null), DEFAULT_THEME);
  });

  test('SPEC-13.2 selecting a theme stores it under "decky-vpn-theme"', () => {
    const { storage, map } = memoryStorage();
    withLocalStorage({ value: storage, writable: true }, () => {
      const runtime = freshLoad(STYLES_JS);
      runtime.setThemeVariant('system');
      assert.equal(runtime.getThemeVariant(), 'system');
      assert.equal(map.get(STORAGE_KEY), 'system');
      runtime.setThemeVariant('eva02');
      assert.equal(runtime.getThemeVariant(), 'eva02');
      assert.equal(map.get(STORAGE_KEY), 'eva02');
    });
  });

  test('SPEC-13.2 the selected theme survives a reload', () => {
    const { storage } = memoryStorage();
    const descriptor = { value: storage, writable: true };
    withLocalStorage(descriptor, () => freshLoad(STYLES_JS).setThemeVariant('system'));
    assert.equal(variantAfterLoad(descriptor), 'system');
    withLocalStorage(descriptor, () => freshLoad(STYLES_JS).setThemeVariant('eva02'));
    assert.equal(variantAfterLoad(descriptor), 'eva02');
  });
});

// ── SPEC-13.8 ─────────────────────────────────────────────────────────────────

// CSS Fonts 4 generic families: resolved by the system, not named fonts.
const GENERIC_FAMILIES = new Set([
  'serif', 'sans-serif', 'monospace', 'cursive', 'fantasy', 'system-ui', 'emoji', 'math', 'fangsong',
  'ui-serif', 'ui-sans-serif', 'ui-monospace', 'ui-rounded',
]);
// The Russian alphabet: А–я (U+0410–U+044F), Ё (U+0401), ё (U+0451), as a fontconfig charset.
const RUSSIAN_CHARSET = '401 410-44f 451';

/** Family names of a CSS font-family value, in order, quotes removed. */
function fontFamilies(value) {
  assert.equal(typeof value, 'string', `fontUI must be a CSS font-family string, got ${JSON.stringify(value)}`);
  const families = [];
  let current = '';
  let quote = null;
  for (const ch of value) {
    if (quote) { if (ch === quote) quote = null; else current += ch; continue; }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === ',') { families.push(current); current = ''; continue; }
    current += ch;
  }
  families.push(current);
  return families.map((f) => f.trim().replace(/\s+/g, ' ')).filter(Boolean);
}

/** fc-list families matching a pattern, or null when fontconfig is unavailable. */
function fcList(pattern) {
  const r = spawnSync('fc-list', ['--format=%{family}\n', pattern], {
    encoding: 'utf8', timeout: 30000, env: { ...process.env, LC_ALL: 'C' },
  });
  if (r.error || r.status !== 0) return null;
  return r.stdout.split('\n').filter(Boolean);
}

const fcEscape = (name) => name.replace(/[\\\-:,=]/g, '\\$&');

describe('SPEC-13.8 EVA-02 UI font', () => {
  test('SPEC-13.8 the first eva02 fontUI family is not Share Tech Mono (Latin only)', () => {
    const { THEMES } = freshLoad(THEME_JS);
    const [first] = fontFamilies(THEMES.eva02.fontUI);
    assert.ok(first, `eva02 fontUI names no font: ${JSON.stringify(THEMES.eva02.fontUI)}`);
    assert.notEqual(first.toLowerCase(), 'share tech mono', `eva02 fontUI starts with ${first}`);
  });

  test('SPEC-13.8 the first eva02 fontUI family covers the Russian alphabet (fontconfig)', (t) => {
    const { THEMES } = freshLoad(THEME_JS);
    const [first] = fontFamilies(THEMES.eva02.fontUI);
    assert.ok(first, 'eva02 fontUI names no font');
    if (GENERIC_FAMILIES.has(first.toLowerCase())) {
      t.skip(`"${first}" is a generic family; what it resolves to is up to the system`);
      return;
    }
    const installed = fcList(`:family=${fcEscape(first)}`);
    if (installed === null) { t.skip('fontconfig (fc-list) is not available here'); return; }
    if (installed.length === 0) { t.skip(`"${first}" is not installed here, coverage cannot be checked`); return; }
    const covering = fcList(`:family=${fcEscape(first)}:charset=${RUSSIAN_CHARSET}`);
    assert.ok(covering && covering.length > 0,
      `"${first}" is installed but none of its faces covers А–я, Ё, ё (U+0410–U+044F, U+0401, U+0451)`);
  });
});
