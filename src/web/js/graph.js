/**
 * @fileoverview Zero-dependency layered SVG automaton graph renderer.
 * Works identically in the browser workbench and in Node preview generators.
 */

function escapeXml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/**
 * Render an NFA or DFA object as a crisp SVG string.
 * @param {object} automaton
 * @param {{prefix?: string, maxStates?: number, title?: string}} [options]
 * @returns {string}
 */
export function renderAutomatonSVG(automaton, options = {}) {
  const prefix = options.prefix || 'q';
  const maxStates = options.maxStates ?? 48;
  const states = automaton.states.slice(0, maxStates);
  if (states.length === 0) {
    return '<svg xmlns="http://www.w3.org/2000/svg" width="320" height="80"><text x="20" y="45" fill="#8b9ab5" font-family="monospace">Empty automaton</text></svg>';
  }

  // BFS layering from start state
  const layers = new Map();
  const depthOf = new Map();
  const queue = [automaton.start];
  depthOf.set(automaton.start, 0);

  while (queue.length > 0) {
    const id = queue.shift();
    const d = depthOf.get(id);
    if (!layers.has(d)) layers.set(d, []);
    layers.get(d).push(id);
    const st = states.find((s) => s.id === id);
    if (!st) continue;
    for (const tr of st.transitions) {
      if (tr.to < maxStates && !depthOf.has(tr.to)) {
        depthOf.set(tr.to, d + 1);
        queue.push(tr.to);
      }
    }
  }

  // Assign coordinates
  const colGap = 112;
  const rowGap = 76;
  const padX = 70;
  const padY = 58;
  const radius = 20;

  const coords = new Map();
  let maxDepth = 0;
  let maxRows = 1;
  for (const [d, ids] of layers.entries()) {
    maxDepth = Math.max(maxDepth, d);
    maxRows = Math.max(maxRows, ids.length);
  }
  const height = Math.max(210, maxRows * rowGap + padY * 2);
  const width = Math.max(420, (maxDepth + 1) * colGap + padX * 2);

  for (const [d, ids] of layers.entries()) {
    const blockH = (ids.length - 1) * rowGap;
    const startY = (height - blockH) / 2;
    ids.forEach((id, idx) => {
      coords.set(id, { x: padX + d * colGap, y: startY + idx * rowGap });
    });
  }

  // Group parallel edges between same (from, to) pair
  const edgeMap = new Map();
  for (const st of states) {
    if (!coords.has(st.id)) continue;
    for (const tr of st.transitions) {
      if (!coords.has(tr.to)) continue;
      const key = `${st.id}->${tr.to}`;
      if (!edgeMap.has(key)) {
        edgeMap.set(key, { from: st.id, to: tr.to, labels: [], epsilon: tr.type === 'epsilon' });
      }
      const entry = edgeMap.get(key);
      if (entry.labels.length < 3) entry.labels.push(tr.label || 'ε');
      if (tr.type !== 'epsilon') entry.epsilon = false;
    }
  }

  const edgesSvg = [];
  for (const e of edgeMap.values()) {
    const p1 = coords.get(e.from);
    const p2 = coords.get(e.to);
    const label = escapeXml(e.labels.join(','));
    const stroke = e.epsilon ? '#64748b' : '#38bdf8';
    const dash = e.epsilon ? ' stroke-dasharray="4 3"' : '';

    if (e.from === e.to) {
      const cx = p1.x;
      const cy = p1.y;
      edgesSvg.push(
        `<path d="M ${cx - 8} ${cy - radius + 2} C ${cx - 26} ${cy - radius - 38}, ${cx + 26} ${cy - radius - 38}, ${cx + 8} ${cy - radius + 2}" fill="none" stroke="${stroke}" stroke-width="1.6"${dash} marker-end="url(#arrow)" />`,
      );
      edgesSvg.push(
        `<text x="${cx}" y="${cy - radius - 30}" text-anchor="middle" fill="#e6ecf5" font-family="monospace" font-size="11">${label}</text>`,
      );
    } else {
      const dx = p2.x - p1.x;
      const dy = p2.y - p1.y;
      const dist = Math.hypot(dx, dy) || 1;
      const isBack = dx < 0;
      const ux = dx / dist;
      const uy = dy / dist;
      const sx = p1.x + ux * radius;
      const sy = p1.y + uy * radius;
      const ex = p2.x - ux * (radius + 4);
      const ey = p2.y - uy * (radius + 4);
      const curveOffset = isBack ? 36 : edgeMap.has(`${e.to}->${e.from}`) ? 18 : 0;
      const mx = (sx + ex) / 2 - uy * curveOffset;
      const my = (sy + ey) / 2 + ux * curveOffset;
      const pathD = curveOffset
        ? `M ${sx.toFixed(1)} ${sy.toFixed(1)} Q ${mx.toFixed(1)} ${my.toFixed(1)} ${ex.toFixed(1)} ${ey.toFixed(1)}`
        : `M ${sx.toFixed(1)} ${sy.toFixed(1)} L ${ex.toFixed(1)} ${ey.toFixed(1)}`;
      edgesSvg.push(
        `<path d="${pathD}" fill="none" stroke="${stroke}" stroke-width="1.6"${dash} marker-end="url(#arrow)" />`,
      );
      const lx = mx;
      const ly = my - 6;
      edgesSvg.push(
        `<rect x="${(lx - label.length * 3.6 - 4).toFixed(1)}" y="${(ly - 10).toFixed(1)}" width="${(label.length * 7.2 + 8).toFixed(1)}" height="14" rx="4" fill="#0b0f17" fill-opacity="0.9" />`,
      );
      edgesSvg.push(
        `<text x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" text-anchor="middle" fill="#cbd5e1" font-family="monospace" font-size="11">${label}</text>`,
      );
    }
  }

  const startPos = coords.get(automaton.start);
  const nodesSvg = [];
  if (startPos) {
    nodesSvg.push(
      `<line x1="${startPos.x - radius - 28}" y1="${startPos.y}" x2="${startPos.x - radius - 4}" y2="${startPos.y}" stroke="#22c55e" stroke-width="2" marker-end="url(#arrow-start)" />`,
    );
  }

  for (const st of states) {
    const p = coords.get(st.id);
    if (!p) continue;
    const isStart = st.id === automaton.start;
    const stroke = st.isAccept ? '#22c55e' : isStart ? '#38bdf8' : '#475569';
    const fill = st.isAccept ? '#0c2419' : '#121826';
    nodesSvg.push(`<g class="node">`);
    nodesSvg.push(
      `<circle cx="${p.x}" cy="${p.y}" r="${radius}" fill="${fill}" stroke="${stroke}" stroke-width="2" />`,
    );
    if (st.isAccept) {
      nodesSvg.push(
        `<circle cx="${p.x}" cy="${p.y}" r="${radius - 4.5}" fill="none" stroke="${stroke}" stroke-width="1.4" />`,
      );
    }
    nodesSvg.push(
      `<text x="${p.x}" y="${p.y + 4}" text-anchor="middle" fill="#f1f5f9" font-family="monospace" font-size="11" font-weight="600">${prefix}${st.id}</text>`,
    );
    nodesSvg.push(`</g>`);
  }

  const titleEl = options.title
    ? `<text x="16" y="22" fill="#94a3b8" font-family="monospace" font-size="11">${escapeXml(options.title)}</text>`
    : '';

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" style="background:#0e1420;border-radius:8px;">
  <defs>
    <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8" />
    </marker>
    <marker id="arrow-start" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#22c55e" />
    </marker>
  </defs>
  ${titleEl}
  ${edgesSvg.join('\n  ')}
  ${nodesSvg.join('\n  ')}
</svg>`;
}
