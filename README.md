# reguard

**Zero-dependency ReDoS static analyzer, Thompson NFA / Hopcroft DFA compiler, formal equivalence prover, multi-language source scanner, and interactive visual regex debugger.**

[![CI](https://github.com/birthdates/reguard/actions/workflows/ci.yml/badge.svg)](https://github.com/birthdates/reguard/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](./LICENSE)
[![Node >= 20](https://img.shields.io/badge/node-%3E%3D20-339933.svg)](https://nodejs.org)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-22c55e.svg)](./package.json)

Regular Expression Denial of Service (ReDoS) silently ships in production APIs, validators, and log parsers whenever an innocent-looking pattern triggers catastrophic backtracking. **reguard** gives developers both a fast CI-ready CLI and a local interactive workbench powered by the exact same pure ES module automata engine.

---

## Visual Previews

### CLI Static Analysis & Formal Equivalence

![reguard CLI Preview](./docs/previews/terminal-check.svg)

### Backtracking VM vs. Thompson / Pike NFA VM (`/(a+)+$/`)

![Backtracking vs Pike NFA Scaling Curve](./docs/previews/scaling-chart.svg)

### Hopcroft-Minimized DFA Graph (`/^[a-z0-9]+(?:-[a-z0-9]+)*$/`)

![Minimized DFA Graph](./docs/previews/automaton-min-dfa.svg)

---

## Key Capabilities

- **Static ReDoS Analyzer & Witness Synthesizer** (`src/engine/redos.js`)
  - Detects exponential nested quantifiers (`(a+)+$`), overlapping alternations (`(a|aa)+$`), nullable repetitions (`(a?)*$`), polynomial adjacent overlapping quantifiers (`^.*.*=$`), and NP-complete backreferences (`\1`).
  - Synthesizes minimal exploit/witness strings and verifies them directly against an instrumented backtracking VM.
  - Emits actionable remediation hints alongside exact character-span highlights.
- **Full Automata Compilation Pipeline** (`src/engine/`)
  - Recursive-descent parser with Unicode/ASCII interval sets and minterm alphabet partitioning (`parser.js`, `charclass.js`).
  - Pike/Thompson VM bytecode compiler & disassembler (`compiler.js`).
  - Thompson NFA construction (`nfa.js`), subset construction DFA (`dfa.js`), and Hopcroft's `O(n log n)` minimization (`minimize.js`).
  - Graphviz DOT and crisp layered SVG export (`nfaToDot`, `dfaToDot`, `src/web/js/graph.js`).
- **Dual Instrumented Virtual Machines**
  - **Backtracking VM** (`backtrack.js`): mirrors PCRE/JS semantics with step budgets, recursion depth tracking, per-character backtrack heatmaps, and step-by-step traces.
  - **Thompson / Pike NFA VM** (`pike.js`): guarantees `O(n · m)` linear-time execution with submatch capture slots and active-thread history.
- **Formal Regex Equivalence Prover** (`equivalence.js`)
  - Runs product-automaton BFS over the symmetric difference `L(A) Δ L(B)` across shared minterms to prove two patterns are mathematically equivalent—or return the **shortest counterexample string** where they disagree.
- **Multi-Language Source Scanner & SARIF 2.1.0** (`src/scanner/`)
  - Scans JavaScript/TypeScript regex literals & `new RegExp(...)`, Python `re.*(...)`, and Go `regexp.Compile/MustCompile(...)`.
  - Exports terminal tables, JSON, or **SARIF 2.1.0** for GitHub Code Scanning.
- **Interactive Web Workbench** (`src/web/`)
  - Launch locally via `reguard serve` (no build step, zero dependencies).
  - Includes 6 live views: **Analyzer**, **VM Debugger**, **Automaton Graph**, **AST & Bytecode**, **Equivalence Diff**, and **Source Scanner**.

---

## Architecture

```mermaid
flowchart LR
  Input["Regex Pattern / Source Files"] --> Parser["Recursive-Descent Parser (src/engine/parser.js)"]
  Scanner["Multi-Lang Scanner (src/scanner/index.js)"] --> Parser
  Parser --> AST["Annotated AST + Spans"]
  AST --> ReDoS["ReDoS Analyzer & Witness Synth"]
  AST --> Compiler["Bytecode Compiler"]
  AST --> NFA["Thompson NFA"]
  Compiler --> BT["Backtracking VM (instrumented)"]
  Compiler --> Pike["Pike NFA VM (O(n·m))"]
  NFA --> DFA["Subset DFA (minterms)"]
  DFA --> Min["Hopcroft Minimizer"]
  NFA --> Eq["Equivalence Prover (L(A) Δ L(B))"]
  ReDoS --> CLI["CLI / JSON / SARIF 2.1.0"]
  Min --> UI["Interactive Web Workbench (src/web/)"]
  BT --> UI
  Pike --> UI
```

---

## Quick Start

Requires **Node.js >= 20**. No `npm install` needed (zero runtime or dev dependencies).

```bash
git clone https://github.com/birthdates/reguard.git
cd reguard

# Launch the interactive web workbench at http://127.0.0.1:4173
npm start
```

### CLI Usage

```bash
# Analyze a regex for ReDoS and synthesize an exploit witness
node ./bin/reguard.js check '(a+)+$'

# Compare two regexes formally (proves equivalence or outputs shortest counterexample)
node ./bin/reguard.js diff '(a|aa)+' 'a+'
node ./bin/reguard.js diff '[a-z]+' '[a-y]+'

# Benchmark Backtracking VM vs Thompson/Pike NFA VM scaling
node ./bin/reguard.js bench '(a+)+$' --max-len 18

# Export Graphviz DOT or disassembled VM bytecode
node ./bin/reguard.js compile '^[a-z0-9]+(?:-[a-z0-9]+)*$' --stage min --format dot
node ./bin/reguard.js compile '(foo|bar)+baz' --stage bytecode

# Scan a codebase and emit SARIF 2.1.0 for GitHub Code Scanning
node ./bin/reguard.js scan ./src --format sarif > reguard.sarif.json
```

### Programmatic API

```js
import { inspectRegex, checkEquivalence, runPikeVM } from './src/engine/index.js';

const report = inspectRegex('(a|aa)+$');
console.log(report.redos.complexity); // "O(2^n)"
console.log(report.redos.witness.string);

const diff = checkEquivalence('(a|aa)+', 'a+');
console.log(diff.equivalent); // true
```

---

## Project Structure

```text
reguard/
├── bin/reguard.js               # Executable CLI entrypoint
├── src/
│   ├── engine/
│   │   ├── charclass.js         # Disjoint interval sets & minterm partitioning
│   │   ├── parser.js            # Recursive-descent regex parser with AST spans
│   │   ├── compiler.js          # Pike/Thompson VM bytecode compiler & disassembler
│   │   ├── nfa.js               # Thompson NFA builder & DOT exporter
│   │   ├── dfa.js               # Subset construction DFA builder
│   │   ├── minimize.js          # Hopcroft O(n log n) DFA minimizer
│   │   ├── equivalence.js       # Product-automaton BFS equivalence prover
│   │   ├── backtrack.js         # Instrumented backtracking VM + heatmap
│   │   ├── pike.js              # Linear-time Pike NFA VM + captures
│   │   ├── redos.js             # Static ReDoS analyzer & witness synthesizer
│   │   └── index.js             # Unified engine API
│   ├── scanner/
│   │   ├── index.js             # JS/TS/Python/Go regex extractor & directory scanner
│   │   └── sarif.js             # SARIF 2.1.0 formatter
│   ├── cli/
│   │   ├── format.js            # ANSI formatting, badges, and ASCII sparklines
│   │   └── server.js            # Zero-dependency local workbench HTTP server
│   └── web/                     # Interactive 6-view browser workbench
├── scripts/
│   ├── check-syntax.js          # Module syntax verifier
│   └── generate-previews.js     # Generates real SVG previews into docs/previews/
├── test/                        # Comprehensive node:test suite
├── docs/previews/               # Generated SVG visual previews
└── .github/workflows/ci.yml     # Cross-platform Node 20/22 CI workflow
```

---

## Verification

```bash
npm run lint        # Syntax check every JS module
npm test            # Run full unit & integration test suite
npm run previews    # Regenerate docs/previews/*.svg from live engine output
```

---

## License

Licensed under the [GNU General Public License v3.0](./LICENSE).
