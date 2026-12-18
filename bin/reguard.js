#!/usr/bin/env node
/**
 * @fileoverview Command-line interface for reguard:
 *   reguard check <pattern> [--flags f] [--json]
 *   reguard diff <patternA> <patternB> [--flags f] [--json]
 *   reguard bench <pattern> [--input s] [--max-len n] [--json]
 *   reguard compile <pattern> [--stage nfa|dfa|min|bytecode] [--format text|dot|json]
 *   reguard scan <path> [--format text|json|sarif] [--fail-on-vuln]
 *   reguard serve [--port 4173] [--host 127.0.0.1]
 */

import {
  checkEquivalence,
  compileBytecode,
  dfaToDot,
  disassembleBytecode,
  inspectRegex,
  nfaToDot,
  runBacktrackVM,
  runPikeVM,
} from '../src/engine/index.js';
import { scanPath } from '../src/scanner/index.js';
import { toSarif } from '../src/scanner/sarif.js';
import { c, formatCheckReport, formatScanReport, sparkline } from '../src/cli/format.js';
import { startServer } from '../src/cli/server.js';

function parseArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq !== -1) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith('--')) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else if (arg === '-h') {
      flags.help = true;
    } else if (arg === '-v') {
      flags.version = true;
    } else {
      positionals.push(arg);
    }
  }
  return { positionals, flags };
}

function printHelp() {
  console.log(`
${c.cyan(c.bold('reguard'))} v1.0.0 — ReDoS analyzer, automata compiler & visual debugger

${c.bold('Usage:')}
  reguard <command> [options]

${c.bold('Commands:')}
  check <pattern>             Analyze a regex for ReDoS complexity & synthesize witness
  diff <patternA> <patternB>  Formally prove equivalence or find shortest counterexample
  bench <pattern>             Compare Backtracking VM vs Thompson/Pike NFA VM steps
  compile <pattern>           Compile to AST, bytecode, NFA, DFA, or minimized DFA (DOT/JSON)
  scan <path>                 Scan JS/TS/Python/Go files for vulnerable regexes (text/json/sarif)
  serve                       Launch the interactive web workbench (default port 4173)

${c.bold('Options:')}
  --flags <str>               Regex flags (e.g. i, m, s)
  --format <fmt>              Output format (text, json, sarif, dot)
  --stage <stage>             Compile stage: nfa | dfa | min | bytecode (default: min)
  --input <str>               Custom input string for bench
  --max-len <n>               Max pump length for bench scaling curve (default: 22)
  --port <n>                  Port for serve (default: 4173)
  --host <addr>               Host for serve (default: 127.0.0.1)
  --fail-on-vuln              Exit with code 1 if vulnerabilities are found
  -h, --help                  Show this help text
  -v, --version               Show version
`);
}

async function main() {
  const { positionals, flags } = parseArgs(process.argv.slice(2));
  const cmd = positionals[0];

  if (flags.version) {
    console.log('1.0.0');
    return;
  }
  if (!cmd || flags.help) {
    printHelp();
    return;
  }

  const reFlags = typeof flags.flags === 'string' ? flags.flags : '';
  const asJson = Boolean(flags.json) || flags.format === 'json';

  if (cmd === 'check') {
    const pattern = positionals[1];
    if (!pattern) throw new Error('Missing <pattern> argument');
    const report = inspectRegex(pattern, reFlags);
    if (asJson) {
      console.log(
        JSON.stringify(
          {
            pattern: report.pattern,
            flags: report.flags,
            redos: report.redos,
            stats: {
              nfaStates: report.nfa.states.length,
              dfaStates: report.dfa.states.length,
              minDfaStates: report.minDfa.states.length,
              bytecodeInstructions: report.bytecode.instructions.length,
            },
          },
          null,
          2,
        ),
      );
    } else {
      console.log(formatCheckReport(report));
    }
    if (flags['fail-on-vuln'] && report.redos.vulnerable) process.exitCode = 1;
    return;
  }

  if (cmd === 'diff') {
    const a = positionals[1];
    const b = positionals[2];
    if (!a || !b) throw new Error('Usage: reguard diff <patternA> <patternB>');
    const res = checkEquivalence(a, b, { flagsA: reFlags, flagsB: reFlags });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log('');
      console.log(`${c.cyan(c.bold('reguard'))} ${c.gray('diff')}  /${a}/  vs  /${b}/`);
      console.log(c.gray('─'.repeat(60)));
      if (!res.decidable) {
        console.log(`  ${c.yellow('?')} Undecidable: ${res.reason}`);
      } else if (res.equivalent) {
        console.log(`  ${c.green('✓')} ${c.bold('EQUIVALENT')} — explored ${res.visitedPairs} state pairs over ${res.sharedMinterms} minterms.`);
      } else {
        console.log(`  ${c.red('✗')} ${c.bold('NOT EQUIVALENT')}`);
        console.log(`    Shortest counterexample: ${c.bold(JSON.stringify(res.counterexample))}`);
        console.log(`    Accepted by: Pattern ${res.acceptedBy} only`);
        console.log(`    Explored ${res.visitedPairs} state pairs over ${res.sharedMinterms} minterms.`);
      }
      console.log('');
    }
    return;
  }

  if (cmd === 'bench') {
    const pattern = positionals[1];
    if (!pattern) throw new Error('Missing <pattern> argument');
    const report = inspectRegex(pattern, reFlags);
    const program = compileBytecode(report.parsed);
    const maxLen = Math.min(40, Math.max(4, Number(flags['max-len'] || 20)));
    const pump = report.redos.witness?.pump || 'a';
    const suffix = report.redos.witness?.suffix || '!';
    const rows = [];

    for (let len = 2; len <= maxLen; len += 2) {
      const input = typeof flags.input === 'string' ? flags.input.slice(0, len) : pump.repeat(len) + suffix;
      const bt = runBacktrackVM(program, input, { maxSteps: 200000 });
      const pike = runPikeVM(program, input);
      rows.push({
        len,
        backtrackSteps: bt.steps,
        backtrackAborted: bt.aborted,
        pikeSteps: pike.steps,
      });
    }

    if (asJson) {
      console.log(JSON.stringify({ pattern, rows }, null, 2));
    } else {
      console.log('');
      console.log(`${c.cyan(c.bold('reguard'))} ${c.gray('bench')}  /${pattern}/${reFlags}`);
      console.log(c.gray('─'.repeat(60)));
      console.log(`  ${c.gray('Len')}   ${c.red('Backtrack VM')}      ${c.green('Pike NFA VM')}    ${c.gray('Ratio')}`);
      for (const r of rows) {
        const btStr = r.backtrackAborted ? `>${r.backtrackSteps.toLocaleString()}` : r.backtrackSteps.toLocaleString();
        const ratio = `${(r.backtrackSteps / Math.max(1, r.pikeSteps)).toFixed(1)}x`;
        console.log(
          `  ${String(r.len).padStart(3)}   ${btStr.padEnd(16)}  ${String(r.pikeSteps).padEnd(13)}  ${ratio}`,
        );
      }
      console.log('');
      console.log(`  Backtrack curve: ${c.red(sparkline(rows.map((r) => r.backtrackSteps)))}`);
      console.log(`  Pike NFA curve:  ${c.green(sparkline(rows.map((r) => r.pikeSteps)))}`);
      console.log('');
    }
    return;
  }

  if (cmd === 'compile') {
    const pattern = positionals[1];
    if (!pattern) throw new Error('Missing <pattern> argument');
    const stage = typeof flags.stage === 'string' ? flags.stage : 'min';
    const format = typeof flags.format === 'string' ? flags.format : 'text';
    const report = inspectRegex(pattern, reFlags, { verifyWitness: false });

    if (format === 'dot') {
      if (stage === 'nfa') console.log(nfaToDot(report.nfa, pattern));
      else if (stage === 'dfa') console.log(dfaToDot(report.dfa, pattern));
      else console.log(dfaToDot(report.minDfa, pattern));
      return;
    }

    if (format === 'json') {
      if (stage === 'nfa') console.log(JSON.stringify(report.nfa, null, 2));
      else if (stage === 'dfa') console.log(JSON.stringify(report.dfa, null, 2));
      else if (stage === 'bytecode') console.log(JSON.stringify(report.bytecode, null, 2));
      else console.log(JSON.stringify(report.minDfa, null, 2));
      return;
    }

    console.log('');
    console.log(`${c.cyan(c.bold('reguard'))} ${c.gray('compile')}  /${pattern}/${reFlags}  ${c.gray(`(stage: ${stage})`)}`);
    console.log(c.gray('─'.repeat(60)));
    if (stage === 'bytecode') {
      console.log(disassembleBytecode(report.bytecode));
    } else if (stage === 'nfa') {
      console.log(nfaToDot(report.nfa, pattern));
    } else if (stage === 'dfa') {
      console.log(dfaToDot(report.dfa, pattern));
    } else {
      console.log(dfaToDot(report.minDfa, pattern));
    }
    console.log('');
    return;
  }

  if (cmd === 'scan') {
    const target = positionals[1] || '.';
    const result = scanPath(target);
    const format = typeof flags.format === 'string' ? flags.format : asJson ? 'json' : 'text';

    if (format === 'sarif') {
      console.log(JSON.stringify(toSarif(result), null, 2));
    } else if (format === 'json') {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(formatScanReport(result));
    }

    if (flags['fail-on-vuln'] && result.vulnerableCount > 0) {
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === 'serve') {
    const port = Number(flags.port || 4173);
    const host = typeof flags.host === 'string' ? flags.host : '127.0.0.1';
    const { url } = await startServer({ port, host });
    console.log('');
    console.log(`${c.cyan(c.bold('reguard'))} interactive workbench running at ${c.bold(url)}`);
    console.log(c.gray('Press Ctrl+C to stop.'));
    console.log('');
    return;
  }

  throw new Error(`Unknown command: "${cmd}". Run "reguard --help" for usage.`);
}

main().catch((err) => {
  console.error(`${c.red('Error:')} ${err.message}`);
  process.exitCode = 1;
});
