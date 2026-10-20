'use strict';
/**
 * Frontend: what the panel shows for a get_status response — the pure functions
 * of src/ui/view.ts; spec: tests/SPEC.md §13 (SPEC-13.9, SPEC-13.10, SPEC-13.11).
 *
 * Runs against src/ui compiled by tests/run_all.sh into tests/.build/frontend
 * (CommonJS).
 *
 * Inputs are get_status() responses as SPEC §9 defines them (keys connected,
 * active_config, active_ifaces, external_ifaces, has_wg, has_awg,
 * plugin_enabled, vpn_on, profile, state), with values that fit the state
 * (SPEC-9.1…9.5). Expected values come from the spec only. Where the spec says
 * "different" or "contains", that is what is checked. The Russian copy itself is
 * not pinned, because the spec does not fix it.
 */
const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const VIEW_JS = path.resolve(__dirname, '..', '.build', 'frontend', 'ui', 'view.js');
if (!fs.existsSync(VIEW_JS)) {
  throw new Error(`${VIEW_JS} is missing — tests/run_all.sh compiles src/ui into tests/.build/frontend first`);
}
const { profileLabel, describeStatus, profileHint } = require(VIEW_JS);

// ── Vocabulary from the spec ──────────────────────────────────────────────────

// SPEC-9.5: every value of get_status()["state"].
const STATES = ['connecting', 'connected', 'no_response', 'no_profiles', 'disabled', 'blocked', 'reconnecting', 'off'];
// SPEC-9.5 first rule: the plugin's tunnel is up.
const TUNNEL_UP = new Set(['connecting', 'connected', 'no_response']);
// SPEC-9.5: reconnecting = the switch is on but there is no tunnel (it is coming up).
const SWITCH_ON = new Set([...TUNNEL_UP, 'reconnecting']);
// SPEC-13.10: the panel action in progress.
const BUSY = ['on', 'off', 'switch'];
// SPEC-13.6: the indicator states the theme can colour.
const INDICATORS = new Set(['connected', 'disconnected', 'busy', 'error', 'warning', 'disabled']);

// ── get_status() responses (SPEC §9) ──────────────────────────────────────────

const PROFILE = 'Дека.conf';
const PROFILE_LABEL = 'Дека';            // SPEC-13.9: the name without ".conf"
const OTHER_PROFILE = 'Мама.conf';
const FOREIGN_IFACE = 'amn0';            // AmneziaVPN's own tunnel (SPEC-8.3, SPEC-9.1)
// Interfaces decky_vpn_core brings up for these profiles. A Cyrillic stem is not
// a valid interface name, so it is hashed (SPEC-5.1, SPEC-5.4). A valid ASCII
// .conf stem is kept as it is (SPEC-5.3).
const IFACE = {
  'Дека.conf': '____-8f8a79',
  'Мама.conf': '____-e612d2',
  'my_vpn.conf': 'my_vpn',
  'Work.CONF': 'Work',
};

/** get_status() as the backend answers it in `state`, with `profile` selected. */
function getStatus(state, { profile = PROFILE, external = [FOREIGN_IFACE] } = {}) {
  assert.ok(STATES.includes(state), `fixture: unknown state ${state}`);
  const up = TUNNEL_UP.has(state);
  return {
    connected: up,                                        // SPEC-9.1…9.3
    active_config: up ? profile : null,
    active_ifaces: up ? [IFACE[profile]] : [],
    external_ifaces: state === 'blocked' ? [...external] : [],
    has_wg: true,
    has_awg: true,
    plugin_enabled: state !== 'disabled',
    vpn_on: SWITCH_ON.has(state),                         // SPEC-9.4, SPEC-15.4 (blocked turns the switch off)
    profile: state === 'no_profiles' ? null : profile,    // SPEC-9.4
    state,
  };
}

/** The same response from an older backend, which had no `state` key (SPEC-13.10). */
function withoutState(status) {
  const { state: _dropped, ...rest } = status;
  return rest;
}

const show = (v) => JSON.stringify(v);

// ── SPEC-13.9 ─────────────────────────────────────────────────────────────────

describe('SPEC-13.9 profileLabel', () => {
  test('SPEC-13.9 the ".conf" ending is removed', () => {
    for (const [name, label] of [
      ['home.conf', 'home'],
      ['Дека.conf', 'Дека'],
      ['my_vpn.conf', 'my_vpn'],
      ['Мой VPN.conf', 'Мой VPN'],
      ['home.v2.conf', 'home.v2'],
    ]) {
      assert.equal(profileLabel(name), label, `profileLabel(${show(name)})`);
    }
  });

  test('SPEC-13.9 the ending is matched without regard to case', () => {
    for (const [name, label] of [
      ['home.CONF', 'home'],
      ['Home.Conf', 'Home'],
      ['ДЕКА.cOnF', 'ДЕКА'],
    ]) {
      assert.equal(profileLabel(name), label, `profileLabel(${show(name)})`);
    }
  });

  test('SPEC-13.9 other names are returned unchanged', () => {
    for (const name of [
      'home', 'Дека', 'home.yaml', 'home.json', 'home.conf.bak', 'home.confx',
      'homeconf', 'home_conf', 'home.con', 'conf', 'home.conf ',
    ]) {
      assert.equal(profileLabel(name), name, `profileLabel(${show(name)})`);
    }
  });

  test('SPEC-13.9 only the ending is removed, and only once', () => {
    for (const [name, label] of [
      ['a.conf.conf', 'a.conf'],
      ['conf.conf', 'conf'],
      ['home.conf.v2.conf', 'home.conf.v2'],
    ]) {
      assert.equal(profileLabel(name), label, `profileLabel(${show(name)})`);
    }
  });

  test('SPEC-13.9 an empty or null name gives ""', () => {
    for (const name of ['', null, undefined]) {
      assert.equal(profileLabel(name), '', `profileLabel(${String(name) || '""'})`);
    }
  });
});

// ── SPEC-13.10 ────────────────────────────────────────────────────────────────

describe('SPEC-13.10 describeStatus', () => {
  test('SPEC-13.10 the result is {indicator, title, detail, toggleOn, toggleEnabled}', () => {
    const inputs = [[null, null], ...STATES.flatMap((s) => [null, ...BUSY].map((b) => [getStatus(s), b]))];
    for (const [status, busy] of inputs) {
      const what = `describeStatus(${status ? status.state : 'null'}, ${show(busy)})`;
      const view = describeStatus(status, busy);
      assert.ok(INDICATORS.has(view.indicator), `${what}.indicator = ${show(view.indicator)}, not a SPEC-13.6 state`);
      assert.equal(typeof view.title, 'string', `${what}.title`);
      assert.equal(typeof view.detail, 'string', `${what}.detail`);
      assert.equal(typeof view.toggleOn, 'boolean', `${what}.toggleOn`);
      assert.equal(typeof view.toggleEnabled, 'boolean', `${what}.toggleEnabled`);
    }
  });

  test('SPEC-13.10 status not loaded yet (null) -> the switch is off and unavailable, whatever busy is', () => {
    for (const status of [null, undefined]) {
      for (const busy of [null, ...BUSY]) {
        const view = describeStatus(status, busy);
        assert.equal(view.toggleOn, false, `status ${status}, busy ${show(busy)}: toggleOn`);
        assert.equal(view.toggleEnabled, false, `status ${status}, busy ${show(busy)}: toggleEnabled`);
      }
    }
  });

  test('SPEC-13.10 indicator for every state (no action in progress)', () => {
    const expected = {
      connected: 'connected',
      connecting: 'busy',
      reconnecting: 'busy',
      no_response: 'error',
      blocked: 'warning',
      disabled: 'disabled',
      off: 'disconnected',
      no_profiles: 'disconnected',
    };
    for (const state of STATES) {
      assert.equal(describeStatus(getStatus(state), null).indicator, expected[state], `state ${state}`);
    }
  });

  test('SPEC-13.10 toggleOn is true for connecting, connected, no_response, reconnecting, false otherwise', () => {
    const on = new Set(['connecting', 'connected', 'no_response', 'reconnecting']);
    for (const state of STATES) {
      assert.equal(describeStatus(getStatus(state), null).toggleOn, on.has(state), `state ${state}`);
    }
  });

  test('SPEC-13.10 toggleEnabled is false for blocked and no_profiles, true otherwise (disabled included)', () => {
    const unavailable = new Set(['blocked', 'no_profiles']);
    for (const state of STATES) {
      assert.equal(describeStatus(getStatus(state), null).toggleEnabled, !unavailable.has(state), `state ${state}`);
    }
  });

  test('SPEC-13.10 an action in progress: indicator busy, switch unavailable, toggleOn false only for "off"', () => {
    for (const state of STATES) {
      for (const busy of BUSY) {
        const what = `state ${state}, busy ${busy}`;
        const view = describeStatus(getStatus(state), busy);
        assert.equal(view.indicator, 'busy', `${what}: indicator`);
        assert.equal(view.toggleEnabled, false, `${what}: toggleEnabled`);
        assert.equal(view.toggleOn, busy !== 'off', `${what}: toggleOn`);
      }
    }
  });

  test('SPEC-13.10 connected / connecting: detail contains the profile name without ".conf"', () => {
    for (const [profile, label] of [[PROFILE, PROFILE_LABEL], ['my_vpn.conf', 'my_vpn'], ['Work.CONF', 'Work']]) {
      for (const state of ['connected', 'connecting']) {
        const { detail } = describeStatus(getStatus(state, { profile }), null);
        const what = `state ${state}, profile ${profile}: detail ${show(detail)}`;
        assert.ok(detail.includes(label), `${what} does not contain ${show(label)}`);
        assert.ok(!detail.includes(profile), `${what} shows the file name, not the name without ".conf"`);
      }
    }
  });

  test('SPEC-13.10 blocked: detail contains the names of the other VPN interfaces', () => {
    for (const external of [['amn0'], ['amn0', 'tun0']]) {
      const { detail } = describeStatus(getStatus('blocked', { external }), null);
      for (const iface of external) {
        assert.ok(detail.includes(iface), `external ${show(external)}: detail ${show(detail)} does not name ${iface}`);
      }
    }
  });

  test('SPEC-13.10 every state has its own title', () => {
    const byTitle = new Map();
    for (const state of STATES) {
      const { title } = describeStatus(getStatus(state), null);
      byTitle.set(title, [...(byTitle.get(title) || []), state]);
    }
    const shared = [...byTitle].filter(([, states]) => states.length > 1);
    assert.deepEqual(shared, [], `states sharing a title: ${shared.map(([t, s]) => `${show(t)} <- ${s.join(', ')}`).join('; ')}`);
  });

  test('SPEC-13.10 a response without "state" (older backend) is read by "connected": connected or off', () => {
    const minimal = (up) => ({
      connected: up,
      active_config: up ? PROFILE : null,
      active_ifaces: up ? [IFACE[PROFILE]] : [],
      has_wg: true,
      has_awg: true,
    });
    const cases = [
      ['every §9 key but state, tunnel up', withoutState(getStatus('connected')), 'connected'],
      ['every §9 key but state, nothing up', withoutState(getStatus('off')), 'off'],
      ['older key set, tunnel up', minimal(true), 'connected'],
      ['older key set, nothing up', minimal(false), 'off'],
    ];
    for (const [what, old, readAs] of cases) {
      for (const busy of [null, ...BUSY]) {
        assert.deepEqual(describeStatus(old, busy), describeStatus({ ...old, state: readAs }, busy),
          `${what}, busy ${show(busy)}: must read as state ${readAs}`);
      }
      const view = describeStatus(old, null);
      assert.equal(view.indicator, readAs === 'connected' ? 'connected' : 'disconnected', `${what}: indicator`);
      assert.equal(view.toggleOn, readAs === 'connected', `${what}: toggleOn`);
      assert.equal(view.toggleEnabled, true, `${what}: toggleEnabled`);
    }
  });
});

// ── SPEC-13.11 ────────────────────────────────────────────────────────────────

describe('SPEC-13.11 profileHint', () => {
  // The panel lists the saved profiles. With no_profiles there is nothing to list.
  const LISTED_STATES = STATES.filter((s) => s !== 'no_profiles');
  const hintFor = (name, state, busy = null) => profileHint(name, getStatus(state), busy);

  test('SPEC-13.11 every profile gets a caption (a non-empty string)', () => {
    for (const state of LISTED_STATES) {
      for (const busy of [null, ...BUSY]) {
        for (const name of [PROFILE, OTHER_PROFILE]) {
          const hint = hintFor(name, state, busy);
          assert.equal(typeof hint, 'string', `${name}, state ${state}, busy ${show(busy)}`);
          assert.ok(hint.length > 0, `${name}, state ${state}, busy ${show(busy)}: empty caption`);
        }
      }
    }
  });

  test('SPEC-13.11 the selected profile reads differently when connected and when off', () => {
    const connected = hintFor(PROFILE, 'connected');
    const off = hintFor(PROFILE, 'off');
    assert.notEqual(connected, off, `both are ${show(connected)}`);
  });

  test('SPEC-13.11 a profile that is not selected never reads like the selected one', () => {
    for (const state of LISTED_STATES) {
      for (const busy of [null, ...BUSY]) {
        const selected = hintFor(PROFILE, state, busy);          // status.profile === PROFILE
        const other = hintFor(OTHER_PROFILE, state, busy);
        assert.notEqual(other, selected, `state ${state}, busy ${show(busy)}: both read ${show(selected)}`);
      }
    }
  });

  test('SPEC-13.11 the selected profile says what is happening: connected / connecting / reconnecting / no response / selected', () => {
    // One situation from each item of the list in SPEC-13.11. "selected" is the
    // caption when none of the others applies (off).
    const situations = { connected: 'connected', connecting: 'connecting', reconnecting: 'reconnecting', 'no response': 'no_response', selected: 'off' };
    const byHint = new Map();
    for (const [meaning, state] of Object.entries(situations)) {
      const hint = hintFor(PROFILE, state);
      byHint.set(hint, [...(byHint.get(hint) || []), meaning]);
    }
    const shared = [...byHint].filter(([, meanings]) => meanings.length > 1);
    assert.deepEqual(shared, [], `one caption for different situations: ${shared.map(([h, m]) => `${show(h)} <- ${m.join(', ')}`).join('; ')}`);
  });

  test('SPEC-13.11 other profiles: "tap switches the VPN" while the tunnel is up or coming up, "tap selects" otherwise', () => {
    const switching = ['connecting', 'connected', 'no_response', 'reconnecting'];  // tunnel up, or coming up (SPEC-9.5)
    const selecting = ['off', 'disabled', 'blocked'];                              // no tunnel, none coming up
    for (const up of switching) {
      for (const down of selecting) {
        const a = hintFor(OTHER_PROFILE, up);
        const b = hintFor(OTHER_PROFILE, down);
        assert.notEqual(a, b, `other profile reads ${show(a)} both in ${up} and in ${down}`);
      }
    }
  });
});
