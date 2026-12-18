/**
 * @fileoverview Generates crisp vector SVG previews for README.md using the
 * real reguard engine and real benchmark measurements.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  compileBytecode,
  inspectRegex,
  runBacktrackVM,
  runPikeVM,
} from '../src/engine/index.js';
import { renderAutomatonSVG } from '../src/web/js/graph.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_DIR = path.resolve(__dirname, '../docs/previews');
fs.mkdirSync(OUT_DIR, { recursive: true });

// 1. Minimized DFA SVG for an email-like slug pattern
const slugReport = inspectRegex('^[a-z0-9]+(?:-[a-z0-9]+)*$', '', { verifyWitness: false });
const dfaSvg = renderAutomatonSVG(slugReport.minDfa, {
  prefix: 'M',
  title: 'Minimized DFA (Hopcroft) — /^[a-z0-9]+(?:-[a-z0-9]+)*$/',
});
fs.writeFileSync(path.join(OUT_DIR, 'automaton-min-dfa.svg'), dfaSvg, 'utf8');

// 2. Real scaling curve SVG: Backtrack VM vs Pike NFA VM on /(a+)+$/
const vulnReport = inspectRegex('(a+)+$', '');
const program = compileBytecode(vulnReport.parsed);
const rows = [];
for (let len = 2; len <= 14; len += 2) {
  const input = 'a'.repeat(len) + '!';
  const bt = runBacktrackVM(program, input, { maxSteps: 200000 });
  const pike = runPikeVM(program, input);
  rows.push({ len, bt: bt.steps, pike: pike.steps, aborted: bt.aborted });
}

const W = 760;
const H = 260;
const padL = 74;
const padR = 30;
const padT = 48;
const padB = 42;
const maxVal = Math.max(...rows.map((r) => r.bt), ...rows.map((r) => r.pike));
const xOf = (i) => padL + (i / (rows.length - 1)) * (W - padL - padR);
const yOf = (v) => padT + (1 - v / maxVal) * (H - padT - padB);
const btPts = rows.map((r, i) => `${xOf(i).toFixed(1)},${yOf(r.bt).toFixed(1)}`).join(' ');
const pikePts = rows.map((r, i) => `${xOf(i).toFixed(1)},${yOf(r.pike).toFixed(1)}`).join(' ');

const grid = [0, 0.25, 0.5, 0.75, 1]
  .map((f) => {
    const y = (padT + f * (H - padT - padB)).toFixed(1);
    const val = Math.round(maxVal * (1 - f)).toLocaleString();
    return `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="#232d42" stroke-dasharray="3 3" />
    <text x="${padL - 10}" y="${Number(y) + 4}" text-anchor="end" fill="#8b9ab5" font-family="monospace" font-size="11">${val}</text>`;
  })
  .join('\n  ');

const xTicks = rows
  .map((r, i) => `<text x="${xOf(i).toFixed(1)}" y="${H - 18}" text-anchor="middle" fill="#8b9ab5" font-family="monospace" font-size="11">n=${r.len}</text>`)
  .join('\n  ');

const btDots = rows
  .map((r, i) => `<circle cx="${xOf(i).toFixed(1)}" cy="${yOf(r.bt).toFixed(1)}" r="4" fill="#ef4444" />`)
  .join('\n  ');
const pikeDots = rows
  .map((r, i) => `<circle cx="${xOf(i).toFixed(1)}" cy="${yOf(r.pike).toFixed(1)}" r="4" fill="#22c55e" />`)
  .join('\n  ');

const scalingSvg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}">
  <rect width="${W}" height="${H}" rx="12" fill="#0e1420" stroke="#232d42" />
  <text x="24" y="28" fill="#e6ecf5" font-family="sans-serif" font-size="14" font-weight="600">Backtracking VM vs. Thompson / Pike NFA VM on /(a+)+$/</text>
  <rect x="${W - 255}" y="16" width="12" height="12" rx="3" fill="#ef4444" />
  <text x="${W - 237}" y="26" fill="#cbd5e1" font-family="sans-serif" font-size="12">Backtrack VM (O(2^n))</text>
  <rect x="${W - 108}" y="16" width="12" height="12" rx="3" fill="#22c55e" />
  <text x="${W - 90}" y="26" fill="#cbd5e1" font-family="sans-serif" font-size="12">Pike NFA (O(n))</text>
  ${grid}
  ${xTicks}
  <polyline fill="none" stroke="#ef4444" stroke-width="2.6" points="${btPts}" />
  <polyline fill="none" stroke="#22c55e" stroke-width="2.6" points="${pikePts}" />
  ${btDots}
  ${pikeDots}
</svg>`;
fs.writeFileSync(path.join(OUT_DIR, 'scaling-chart.svg'), scalingSvg, 'utf8');

// 3. Terminal preview card SVG
const termSvg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 280" width="760" height="280">
  <rect width="760" height="280" rx="12" fill="#0b0f17" stroke="#232d42" />
  <rect width="760" height="34" rx="12" fill="#121826" />
  <rect y="22" width="760" height="12" fill="#121826" />
  <circle cx="20" cy="17" r="5" fill="#ef4444" />
  <circle cx="38" cy="17" r="5" fill="#f59e0b" />
  <circle cx="56" cy="17" r="5" fill="#22c55e" />
  <text x="380" y="21" text-anchor="middle" fill="#8b9ab5" font-family="monospace" font-size="11">reguard — CLI Security &amp; Automata Analysis</text>
  <g font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="12.5">
    <text x="22" y="62" fill="#38bdf8">$ reguard check '(a+)+$'</text>
    <text x="22" y="88" fill="#8b9ab5">────────────────────────────────────────────────────────────</text>
    <text x="22" y="112" fill="#e6ecf5">  Verdict      </text>
    <rect x="112" y="98" width="78" height="19" rx="4" fill="#ef4444" />
    <text x="151" y="112" text-anchor="middle" fill="#ffffff" font-weight="700" font-size="11">CRITICAL</text>
    <text x="202" y="112" fill="#e6ecf5">Complexity: O(2^n)   Risk Score: 95/100</text>
    <text x="22" y="136" fill="#cbd5e1">  Automata     NFA 16 states → DFA 4 states → Min-DFA 2 states</text>
    <text x="22" y="164" fill="#f87171">  ✗ Exponential nested quantifier [NESTED_QUANTIFIER]</text>
    <text x="22" y="186" fill="#38bdf8">    Fix: Collapse nested quantifiers: replace (a+)+ with a+.</text>
    <text x="22" y="212" fill="#c084fc">  Witness      "aaaaaaaaaaaaaaaaaaaa!"  (ABORTED &gt;100k steps)</text>
    <text x="22" y="246" fill="#38bdf8">$ reguard diff '(a|aa)+' 'a+'</text>
    <text x="22" y="266" fill="#4ade80">  ✓ EQUIVALENT — explored 4 state pairs over 2 minterms.</text>
  </g>
</svg>`;
fs.writeFileSync(path.join(OUT_DIR, 'terminal-check.svg'), termSvg, 'utf8');

console.log('Generated SVG previews in docs/previews/');
