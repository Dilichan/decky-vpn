// Stand-in for React in Node unit tests. Steam supplies the real React at
// runtime (window.SP_REACT), so it is not in node_modules. src/ui/styles.ts only
// imports hooks; its pure style builders never call them, so no-op hooks are
// enough to load the module and test those builders.
const React = {
  useState: (initial) => [typeof initial === "function" ? initial() : initial, () => {}],
  useEffect: () => {},
  useRef: (value) => ({ current: value }),
  useCallback: (fn) => fn,
  useMemo: (fn) => fn(),
  createElement: () => null,
  Fragment: "Fragment",
};
module.exports = React;
module.exports.default = React;
