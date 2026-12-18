import {
  checkEquivalence,
  dfaToDot,
  escapeDisplayString,
  inspectRegex,
  nfaToDot,
  runBacktrackVM,
  runPikeVM,
} from '/engine/index.js';
import { scanSource } from '/scanner/index.js';
import { toSarif } from '/scanner/sarif.js';
import { renderAutomatonSVG } from './graph.js';

const PRESETS = [
  { label: 'Nested (a+)+$', pattern: '(a+)+$', input: 'aaaaaaaaaaaa!', diff: 'a+$' },
  { label: 'Overlap (a|aa)+', pattern: '(a|aa)+$', input: 'aaaaaaaaaaaa!', diff: 'a+$' },
  { label: 'Email ReDoS', pattern: '^([a-zA-Z0-9._-]+)+@[a-z]+\\.[a-z]+$', input: 'aaaaaaaaaaaa!', diff: '^[a-zA-Z0-9._-]+@[a-z]+\\.[a-z]+$' },
  { label: 'Poly .*.*=', pattern: '^.*.*=$', input: 'aaaaaaaaaaaaaaaaaaaa', diff: '^.*=$' },
  { label: 'Safe Slug', pattern: '^[a-z0-9]+(?:-[a-z0-9]+)*$', input: 'hello-world-2026', diff: '^[a-z0-9-]+$' },
];

const $ = (id) => document.getElementById(id);

let currentReport = null;
let currentStage = 'min';
let currentBtTrace = [];
let currentStep = 0;
let playTimer = null;
let lastScanItems = [];

function escHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function setPill(el, severity) {
  el.className = `pill pill-${severity === 'critical' || severity === 'high' ? severity : severity === 'medium' ? 'medium' : 'safe'}`;
  el.textContent = severity.toUpperCase();
}

function renderPatternHighlight(pattern, findings) {
  if (!findings.length) {
    return escHtml(pattern);
  }
  const marks = new Array(pattern.length).fill(false);
  for (const f of findings) {
    for (let i = Math.max(0, f.start); i < Math.min(pattern.length, f.end); i++) {
      marks[i] = true;
    }
  }
  let html = '';
  let i = 0;
  while (i < pattern.length) {
    if (marks[i]) {
      let j = i;
      while (j < pattern.length && marks[j]) j++;
      html += `<span class="hl-vuln">${escHtml(pattern.slice(i, j))}</span>`;
      i = j;
    } else {
      html += escHtml(pattern[i]);
      i++;
    }
  }
  return html;
}

function renderScalingChart(program, pump, suffix) {
  const rows = [];
  for (let len = 2; len <= 16; len += 2) {
    const inp = pump.repeat(len) + suffix;
    const bt = runBacktrackVM(program, inp, { maxSteps: 80000 });
    const pike = runPikeVM(program, inp);
    rows.push({ len, bt: bt.steps, pike: pike.steps, aborted: bt.aborted });
  }
  const W = 680;
  const H = 200;
  const padL = 56;
  const padR = 20;
  const padT = 18;
  const padB = 30;
  const maxVal = Math.max(...rows.map((r) => r.bt), ...rows.map((r) => r.pike), 10);

  const xOf = (i) => padL + (i / (rows.length - 1)) * (W - padL - padR);
  const yOf = (v) => padT + (1 - v / maxVal) * (H - padT - padB);

  const btPts = rows.map((r, i) => `${xOf(i).toFixed(1)},${yOf(r.bt).toFixed(1)}`).join(' ');
  const pikePts = rows.map((r, i) => `${xOf(i).toFixed(1)},${yOf(r.pike).toFixed(1)}`).join(' ');

  const gridLines = [0, 0.25, 0.5, 0.75, 1]
    .map((f) => {
      const y = (padT + f * (H - padT - padB)).toFixed(1);
      const val = Math.round(maxVal * (1 - f)).toLocaleString();
      return `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="#232d42" stroke-dasharray="3 3" />
        <text x="${padL - 8}" y="${Number(y) + 4}" text-anchor="end" fill="#8b9ab5" font-family="monospace" font-size="10">${val}</text>`;
    })
    .join('');

  const xLabels = rows
    .map((r, i) => `<text x="${xOf(i).toFixed(1)}" y="${H - 10}" text-anchor="middle" fill="#8b9ab5" font-family="monospace" font-size="10">${r.len}</text>`)
    .join('');

  return `<svg viewBox="0 0 ${W} ${H}" xmlns="http://www.w3.org/2000/svg">
    ${gridLines}
    ${xLabels}
    <polyline fill="none" stroke="#ef4444" stroke-width="2.4" points="${btPts}" />
    <polyline fill="none" stroke="#22c55e" stroke-width="2.4" points="${pikePts}" />
    <g font-family="sans-serif" font-size="11">
      <rect x="${W - 210}" y="8" width="10" height="10" rx="2" fill="#ef4444" />
      <text x="${W - 195}" y="17" fill="#e6ecf5">Backtrack VM</text>
      <rect x="${W - 110}" y="8" width="10" height="10" rx="2" fill="#22c55e" />
      <text x="${W - 95}" y="17" fill="#e6ecf5">Pike NFA VM</text>
    </g>
  </svg>`;
}

function updateDebuggerView(bt, pike, input) {
  currentBtTrace = bt.trace;
  currentStep = 0;
  const scrubber = $('dbg-scrubber');
  scrubber.max = Math.max(0, currentBtTrace.length - 1);
  scrubber.value = '0';
  $('dbg-step-label').textContent = `${currentBtTrace.length ? 1 : 0} / ${currentBtTrace.length}`;

  const maxHeat = Math.max(...bt.heatmap, 1);
  const chars = [...input, 'EOF'];
  $('heatmap-view').innerHTML = chars
    .map((ch, idx) => {
      const h = bt.heatmap[idx] || 0;
      const intensity = h / maxHeat;
      const bg = h === 0 ? '#0e1420' : `rgba(239, 68, 68, ${(0.18 + intensity * 0.72).toFixed(2)})`;
      return `<div class="heat-cell" style="background:${bg}" title="Index ${idx}: ${h} backtracks">
        <div>${escHtml(ch === ' ' ? '␣' : ch)}</div>
        <div class="muted" style="font-size:9px">${h}</div>
      </div>`;
    })
    .join('');

  $('bt-summary').textContent = bt.aborted
    ? `ABORTED: ${bt.abortReason} | backtracks=${bt.backtracks.toLocaleString()} | maxDepth=${bt.maxDepth}`
    : `matched=${bt.matched} | steps=${bt.steps.toLocaleString()} | backtracks=${bt.backtracks.toLocaleString()} | maxDepth=${bt.maxDepth}`;

  $('pike-view').textContent = pike.trace
    .slice(0, 14)
    .map((t) => `sp=${String(t.sp).padStart(2, ' ')} ('${t.char}')  activeThreads=${t.activeCount}  pcs=[${t.pcs.join(',')}]`)
    .join('\n') || '(no trace)';

  $('pike-summary').textContent = `matched=${pike.matched} | steps=${pike.steps.toLocaleString()} | maxActiveThreads=${pike.maxActiveThreads} | guaranteed O(n·m)`;
}

function renderAutomatonView() {
  if (!currentReport) return;
  const stageMap = {
    nfa: { data: currentReport.nfa, prefix: 'q', title: `Thompson NFA — ${currentReport.nfa.states.length} states` },
    dfa: { data: currentReport.dfa, prefix: 'D', title: `Subset DFA — ${currentReport.dfa.states.length} states` },
    min: { data: currentReport.minDfa, prefix: 'M', title: `Minimized DFA (Hopcroft) — ${currentReport.minDfa.states.length} states` },
  };
  const target = stageMap[currentStage] || stageMap.min;
  $('graph-canvas').innerHTML = renderAutomatonSVG(target.data, {
    prefix: target.prefix,
    title: target.title,
  });

  const rows = [];
  for (const st of target.data.states.slice(0, 32)) {
    const trText = st.transitions
      .map((t) => `${escHtml(t.label || 'ε')} → ${target.prefix}${t.to}`)
      .join(', ');
    rows.push(
      `<tr><td>${target.prefix}${st.id}${st.id === target.data.start ? ' (start)' : ''}</td><td>${st.isAccept ? 'accept' : '—'}</td><td>${trText || '—'}</td></tr>`,
    );
  }
  $('transition-table-wrap').innerHTML = `<table>
    <thead><tr><th>State</th><th>Role</th><th>Transitions</th></tr></thead>
    <tbody>${rows.join('')}</tbody>
  </table>`;
}

function runAnalysis() {
  const pattern = $('pattern-input').value;
  const flags = $('flags-input').value;
  const input = $('test-input').value;
  const errEl = $('syntax-error');

  try {
    currentReport = inspectRegex(pattern, flags);
    errEl.classList.add('hidden');
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove('hidden');
    return;
  }

  const { redos, nfa, dfa, minDfa, bytecode, disassembly, parsed } = currentReport;
  setPill($('status-pill'), redos.severity);
  setPill($('analyzer-badge'), redos.severity);

  $('stat-complexity').textContent = redos.complexity;
  $('stat-score').textContent = `${redos.score} / 100`;
  $('stat-nfa').textContent = `${nfa.states.length} states`;
  $('stat-dfa').textContent = `${dfa.states.length} states`;
  $('stat-min').textContent = `${minDfa.states.length} states`;
  $('stat-ops').textContent = `${bytecode.instructions.length} ops`;

  $('pattern-highlight').innerHTML = renderPatternHighlight(pattern, redos.findings);

  if (redos.findings.length === 0) {
    $('findings-list').innerHTML = '<div class="muted small">✓ No ReDoS vulnerabilities detected in this pattern.</div>';
  } else {
    $('findings-list').innerHTML = redos.findings
      .map(
        (f) => `<div class="finding-item ${f.severity === 'medium' ? 'medium' : ''}">
          <div class="finding-title">${escHtml(f.title)} <span class="muted mono">[${escHtml(f.complexity)}]</span></div>
          <div class="finding-msg">${escHtml(f.message)}</div>
        </div>`,
      )
      .join('');
  }

  if (redos.witness) {
    const w = redos.witness;
    const status = w.backtrackAborted ? 'ABORTED (>100,000 steps)' : `${w.backtrackSteps.toLocaleString()} steps`;
    $('witness-box').innerHTML = `
      <div class="field-label">Synthesized Attack Witness</div>
      <div class="witness-str">${escHtml(escapeDisplayString(w.string))}</div>
      <div class="muted small mono" style="margin-bottom:8px">Backtrack VM: ${escHtml(status)}</div>
      <div class="controls-inline">
        <button id="copy-witness-btn" class="btn btn-sm" type="button">Copy Witness</button>
        <button id="load-witness-btn" class="btn btn-sm btn-primary" type="button">Load in Debugger</button>
      </div>`;
    $('copy-witness-btn').onclick = () => navigator.clipboard?.writeText(w.string);
    $('load-witness-btn').onclick = () => {
      $('test-input').value = w.string.slice(0, 24);
      runAnalysis();
      switchTab('debugger');
    };
  } else {
    $('witness-box').innerHTML = '<div class="muted small">No exploit witness synthesized for this pattern.</div>';
  }

  $('suggestions-box').innerHTML = redos.suggestions.length
    ? `<div class="field-label">Recommended Mitigations</div><ul>${redos.suggestions.map((s) => `<li>${escHtml(s)}</li>`).join('')}</ul>`
    : '<div class="muted small">Pattern matches in linear time on standard backtracking engines.</div>';

  const bt = runBacktrackVM(bytecode, input, { maxSteps: 80000, recordTrace: true, maxTrace: 400 });
  const pike = runPikeVM(bytecode, input, { recordTrace: true, maxTrace: 200 });
  updateDebuggerView(bt, pike, input);

  const pump = redos.witness?.pump || 'a';
  const suffix = redos.witness?.suffix || '!';
  $('scaling-chart').innerHTML = renderScalingChart(bytecode, pump, suffix);

  renderAutomatonView();
  $('ast-view').textContent = JSON.stringify(parsed.ast, null, 2);
  $('bytecode-view').textContent = disassembly;
}

function runDiff() {
  const a = $('pattern-input').value;
  const b = $('diff-input').value;
  const el = $('diff-result');
  try {
    const res = checkEquivalence(a, b);
    if (!res.decidable) {
      el.innerHTML = `<strong style="color:#fbbf24">Undecidable:</strong> ${escHtml(res.reason)}`;
    } else if (res.equivalent) {
      el.innerHTML = `<strong style="color:#4ade80">✓ EQUIVALENT</strong> — Verified across ${res.visitedPairs} state pairs and ${res.sharedMinterms} minterms.`;
    } else {
      el.innerHTML = `<strong style="color:#f87171">✗ NOT EQUIVALENT</strong><br/>Shortest counterexample: <code>${escHtml(JSON.stringify(res.counterexample))}</code> (accepted only by Pattern ${res.acceptedBy}).`;
    }
  } catch (err) {
    el.innerHTML = `<strong style="color:#f87171">Error:</strong> ${escHtml(err.message)}`;
  }
}

function runScanner() {
  const src = $('scan-source').value;
  const items = scanSource(src, 'snippet.js');
  lastScanItems = items;
  if (items.length === 0) {
    $('scan-results').innerHTML = '<div class="muted small">No regular expressions detected.</div>';
    return;
  }
  const rows = items.map(
    (it) => `<tr>
      <td>L${it.line}:${it.column}</td>
      <td>/${escHtml(it.pattern)}/${escHtml(it.flags)}</td>
      <td><span class="pill pill-${it.analysis.severity === 'critical' || it.analysis.severity === 'high' ? it.analysis.severity : it.analysis.severity === 'medium' ? 'medium' : 'safe'}">${escHtml(it.analysis.severity)}</span></td>
      <td>${escHtml(it.analysis.complexity)}</td>
      <td>${escHtml(it.analysis.suggestions[0] || 'Safe')}</td>
    </tr>`,
  );
  $('scan-results').innerHTML = `<table>
    <thead><tr><th>Location</th><th>Pattern</th><th>Severity</th><th>Complexity</th><th>Guidance</th></tr></thead>
    <tbody>${rows.join('')}</tbody>
  </table>`;
}

function switchTab(name) {
  document.querySelectorAll('.tab').forEach((t) => {
    const active = t.dataset.tab === name;
    t.classList.toggle('active', active);
    t.setAttribute('aria-selected', String(active));
  });
  document.querySelectorAll('.panel').forEach((p) => {
    p.classList.toggle('active', p.id === `panel-${name}`);
  });
}

function init() {
  // Preset chips
  const bar = $('preset-bar');
  PRESETS.forEach((p) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'preset-chip';
    btn.textContent = p.label;
    btn.onclick = () => {
      $('pattern-input').value = p.pattern;
      $('test-input').value = p.input;
      $('diff-input').value = p.diff;
      runAnalysis();
    };
    bar.appendChild(btn);
  });

  // Tabs
  document.querySelectorAll('.tab').forEach((tab) => {
    tab.addEventListener('click', () => switchTab(tab.dataset.tab));
  });

  // Stage buttons
  document.querySelectorAll('.stage-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.stage-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      currentStage = btn.dataset.stage;
      renderAutomatonView();
    });
  });

  $('analyze-btn').addEventListener('click', runAnalysis);
  $('pattern-input').addEventListener('keydown', (e) => e.key === 'Enter' && runAnalysis());
  $('test-input').addEventListener('keydown', (e) => e.key === 'Enter' && runAnalysis());
  $('diff-btn').addEventListener('click', runDiff);
  $('scan-btn').addEventListener('click', runScanner);

  $('sarif-btn').addEventListener('click', () => {
    const sarif = toSarif({
      target: 'snippet.js',
      filesScanned: 1,
      patternsScanned: lastScanItems.length,
      vulnerableCount: lastScanItems.filter((i) => i.analysis.vulnerable).length,
      items: lastScanItems,
    });
    const blob = new Blob([JSON.stringify(sarif, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'reguard-report.sarif.json';
    a.click();
  });

  $('export-svg-btn').addEventListener('click', () => {
    const svg = $('graph-canvas').innerHTML;
    const blob = new Blob([svg], { type: 'image/svg+xml' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `reguard-${currentStage}.svg`;
    a.click();
  });

  $('export-dot-btn').addEventListener('click', () => {
    if (!currentReport) return;
    const dot =
      currentStage === 'nfa'
        ? nfaToDot(currentReport.nfa, currentReport.pattern)
        : currentStage === 'dfa'
          ? dfaToDot(currentReport.dfa, currentReport.pattern)
          : dfaToDot(currentReport.minDfa, currentReport.pattern);
    navigator.clipboard?.writeText(dot);
  });

  // Debugger scrubber
  const updateStepText = (idx) => {
    currentStep = Math.max(0, Math.min(currentBtTrace.length - 1, idx));
    $('dbg-scrubber').value = String(currentStep);
    const ev = currentBtTrace[currentStep];
    $('dbg-step-label').textContent = ev
      ? `${currentStep + 1}/${currentBtTrace.length} · pc=${ev.pc} ${ev.op} sp=${ev.sp}`
      : '0 / 0';
  };
  $('dbg-scrubber').addEventListener('input', (e) => updateStepText(Number(e.target.value)));
  $('dbg-step-back').addEventListener('click', () => updateStepText(currentStep - 1));
  $('dbg-step-fwd').addEventListener('click', () => updateStepText(currentStep + 1));
  $('dbg-play').addEventListener('click', () => {
    if (playTimer) {
      clearInterval(playTimer);
      playTimer = null;
      $('dbg-play').textContent = 'Play';
      return;
    }
    $('dbg-play').textContent = 'Pause';
    playTimer = setInterval(() => {
      if (currentStep >= currentBtTrace.length - 1) {
        clearInterval(playTimer);
        playTimer = null;
        $('dbg-play').textContent = 'Play';
        return;
      }
      updateStepText(currentStep + 1);
    }, 60);
  });

  runAnalysis();
  runDiff();
  runScanner();
}

init();
