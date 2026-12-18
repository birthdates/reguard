/**
 * @fileoverview ANSI-aware terminal formatting, complexity badges, and
 * ASCII sparkline charts for the reguard CLI.
 */

const useColor =
  process.stdout.isTTY &&
  !process.env.NO_COLOR &&
  process.env.TERM !== 'dumb';

const wrap = (code) => (s) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : String(s));

export const c = {
  bold: wrap('1'),
  dim: wrap('2'),
  red: wrap('31'),
  green: wrap('32'),
  yellow: wrap('33'),
  blue: wrap('34'),
  magenta: wrap('35'),
  cyan: wrap('36'),
  gray: wrap('90'),
  bgRed: wrap('41;97'),
  bgYellow: wrap('43;30'),
  bgGreen: wrap('42;30'),
};

export function severityBadge(severity) {
  switch (severity) {
    case 'critical':
      return c.bgRed(' CRITICAL ');
    case 'high':
      return c.red(c.bold('HIGH'));
    case 'medium':
      return c.yellow(c.bold('MEDIUM'));
    case 'low':
      return c.cyan('LOW');
    default:
      return c.green(c.bold('SAFE'));
  }
}

export function sparkline(values) {
  const blocks = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
  if (!values.length) return '';
  const max = Math.max(...values, 1);
  return values
    .map((v) => {
      const idx = Math.min(blocks.length - 1, Math.floor((v / max) * (blocks.length - 1)));
      return blocks[idx];
    })
    .join('');
}

export function highlightSpan(pattern, start, end) {
  const pad = ' '.repeat(Math.max(0, start));
  const caret = '^'.repeat(Math.max(1, end - start));
  return `  ${c.bold(pattern)}\n  ${pad}${c.red(c.bold(caret))}`;
}

export function formatCheckReport(report) {
  const { redos, nfa, dfa, minDfa } = report;
  const lines = [];
  lines.push('');
  lines.push(
    `${c.cyan(c.bold('reguard'))} ${c.gray('check')}  /${redos.pattern}/${redos.flags}`,
  );
  lines.push(c.gray('─'.repeat(60)));
  lines.push(
    `  Verdict     ${severityBadge(redos.severity)}   Complexity: ${c.bold(redos.complexity)}   Risk Score: ${c.bold(`${redos.score}/100`)}`,
  );
  lines.push(
    `  Automata    NFA ${nfa.states.length} states → DFA ${dfa.states.length} states → Min-DFA ${minDfa.states.length} states`,
  );

  if (redos.findings.length === 0) {
    lines.push('');
    lines.push(`  ${c.green('✓')} No ReDoS vulnerabilities detected.`);
  } else {
    lines.push('');
    for (const f of redos.findings) {
      lines.push(`  ${c.red('✗')} ${c.bold(f.title)} ${c.gray(`[${f.id}]`)} (${f.complexity})`);
      lines.push(highlightSpan(redos.pattern, f.start, f.end));
      lines.push(`    ${f.message}`);
      if (f.suggestion) {
        lines.push(`    ${c.cyan('Fix:')} ${f.suggestion}`);
      }
      lines.push('');
    }
  }

  if (redos.witness) {
    const w = redos.witness;
    const status = w.backtrackAborted
      ? c.red(`ABORTED (>100k steps)`)
      : `${w.backtrackSteps} backtracking steps`;
    lines.push(`  ${c.magenta('Witness')}     ${JSON.stringify(w.string)}  ${c.gray(`(${status})`)}`);
  }

  lines.push('');
  return lines.join('\n');
}

export function formatScanReport(scanResult) {
  const lines = [];
  lines.push('');
  lines.push(
    `${c.cyan(c.bold('reguard'))} ${c.gray('scan')}  ${scanResult.target}`,
  );
  lines.push(c.gray('─'.repeat(60)));
  lines.push(
    `  Scanned ${c.bold(scanResult.filesScanned)} files, ${c.bold(scanResult.patternsScanned)} regex patterns, ${
      scanResult.vulnerableCount > 0
        ? c.red(c.bold(`${scanResult.vulnerableCount} vulnerable`))
        : c.green(c.bold('0 vulnerable'))
    }`,
  );

  const vulnItems = scanResult.items.filter((it) => it.analysis.vulnerable);
  if (vulnItems.length > 0) {
    lines.push('');
    for (const item of vulnItems) {
      lines.push(
        `  ${severityBadge(item.analysis.severity)} ${c.bold(item.file)}:${item.line}:${item.column}  /${item.pattern}/${item.flags}  ${c.gray(item.analysis.complexity)}`,
      );
      for (const f of item.analysis.findings) {
        lines.push(`      ${c.gray('└─')} ${f.title}: ${f.suggestion}`);
      }
    }
  } else {
    lines.push('');
    lines.push(`  ${c.green('✓')} All discovered patterns appear safe.`);
  }
  lines.push('');
  return lines.join('\n');
}
