// What the translating tier for generated code does for Node.js (arch §8.13, arch-plan M4-16).
//
// Run it under a release build of wasmos, on an idle machine, with the tier off and on:
//
//     for tier in off 100000; do
//       WASMOS_RV64_TIER=$tier target/release/wasmos run --rm --network none -m 4g \
//         -v "$PWD/tests/bench:/bench" ghcr.io/wasmos-pkgs/wasmos-node:v2-26.14.0 \
//         /usr/bin/node /bench/node_tier.mjs
//     done
//
// Each line is a phase: its time, and from `/proc/self/dyncall` (abi §12.7) the dynamic-code
// instructions it ran, how many of them as translated code, the regions translated for it
// and the time that took. A phase name as the first argument runs only that phase.
//
// Each phase runs in its own macrotask and the counts are read in the next, because
// /proc/self/dyncall counts a call into dynamic code only once it has returned.
import { readFileSync } from 'node:fs';

const counts = () => {
  try {
    return Object.fromEntries(readFileSync('/proc/self/dyncall', 'utf8').trim().split('\n').map((l) => l.split(' ')).map(([k, v]) => [k, Number(v)]));
  } catch { return {}; }
};
const later = () => new Promise((resolve) => setTimeout(resolve, 0));

function fib(n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
const phases = {
  'fib(27)': () => fib(27),
  'loop 1e7': () => { let s = 0; for (let i = 0; i < 1e7; i++) s = (s + i * 3) | 0; return s; },
  'sort 2e5': () => { const a = Array.from({ length: 2e5 }, (_, i) => (i * 7919) % 100003); a.sort((x, y) => x - y); return a[1000]; },
  'json x2000': () => { const o = { a: [1, 2, 3, { b: 'x'.repeat(50) }], c: { d: null, e: true, f: 1.5 } }; let n = 0; for (let i = 0; i < 2000; i++) n += JSON.parse(JSON.stringify(o)).a.length; return n; },
};
const only = process.argv[2];
await later();
let before = counts();
const boot = before;
console.log(`start-up: ${Math.round(performance.now())} ms since process start, ${JSON.stringify(boot)}`);
for (const [name, run] of Object.entries(phases)) {
  if (only && !name.startsWith(only)) continue;
  const t0 = performance.now();
  const value = run();
  const ms = performance.now() - t0;
  await later();
  const after = counts();
  const d = (k) => (after[k] ?? 0) - (before[k] ?? 0);
  console.log(`${name}: ${ms.toFixed(0)} ms, value ${value}, ${(d('instructions') / 1e6).toFixed(1)} M instructions (${(100 * d('translated') / Math.max(1, d('instructions'))).toFixed(0)}% translated), ${d('regions')} regions, ${d('region_calls')} region calls, ${(d('translate_us') / 1000).toFixed(0)} ms translating, ${d('entries')} entries, ${d('callouts')} callouts`);
  before = after;
}
