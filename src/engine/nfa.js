/**
 * @fileoverview Thompson NFA construction with disjoint code-point interval
 * transitions, ε-closures, and Graphviz DOT export.
 */

import { formatRanges } from './charclass.js';

/**
 * Construct a Thompson NFA from a parsed regex object.
 * @param {ReturnType<import('./parser.js').parseRegex>} parsed
 * @returns {{
 *   states: Array<{id: number, isAccept: boolean, transitions: Array<{type: 'epsilon'|'range'|'anchor', to: number, ranges?: Array<[number, number]>, label?: string, kind?: string}>}>,
 *   start: number,
 *   accept: number,
 *   rangeSets: Array<Array<[number, number]>>,
 *   hasAnchors: boolean,
 *   isRegular: boolean
 * }}
 */
export function buildNFA(parsed) {
  const states = [];
  const rangeSets = [];
  let hasAnchors = false;

  function createState(isAccept = false) {
    const id = states.length;
    states.push({ id, isAccept, transitions: [] });
    return id;
  }

  function addEpsilon(from, to) {
    states[from].transitions.push({ type: 'epsilon', to, label: 'ε' });
  }

  function addRange(from, to, ranges, label) {
    rangeSets.push(ranges);
    states[from].transitions.push({
      type: 'range',
      to,
      ranges,
      label: label || formatRanges(ranges),
    });
  }

  function addAnchor(from, to, kind, label) {
    hasAnchors = true;
    states[from].transitions.push({
      type: 'anchor',
      to,
      kind,
      label: label || kind,
    });
  }

  function buildNode(node) {
    switch (node.type) {
      case 'Empty': {
        const s = createState();
        return { start: s, end: s };
      }

      case 'Literal': {
        const s = createState();
        const e = createState();
        addRange(s, e, node.ranges, node.raw || formatRanges(node.ranges));
        return { start: s, end: e };
      }

      case 'CharClass':
      case 'Dot': {
        const s = createState();
        const e = createState();
        addRange(s, e, node.ranges, node.raw || formatRanges(node.ranges));
        return { start: s, end: e };
      }

      case 'Anchor': {
        const s = createState();
        const e = createState();
        addAnchor(s, e, node.kind, node.raw);
        return { start: s, end: e };
      }

      case 'Lookaround':
      case 'Backreference': {
        // Approximate as epsilon in pure NFA graph while marking non-regular
        const s = createState();
        const e = createState();
        addEpsilon(s, e);
        return { start: s, end: e };
      }

      case 'Group':
        return buildNode(node.body);

      case 'Sequence': {
        if (node.items.length === 0) {
          const s = createState();
          return { start: s, end: s };
        }
        let frag = buildNode(node.items[0]);
        for (let i = 1; i < node.items.length; i++) {
          const next = buildNode(node.items[i]);
          addEpsilon(frag.end, next.start);
          frag = { start: frag.start, end: next.end };
        }
        return frag;
      }

      case 'Alternation': {
        const s = createState();
        const e = createState();
        for (const branch of node.branches) {
          const frag = buildNode(branch);
          addEpsilon(s, frag.start);
          addEpsilon(frag.end, e);
        }
        return { start: s, end: e };
      }

      case 'Quantifier': {
        const { atom, min, max } = node;
        const s = createState();
        let current = s;

        // Mandatory copies (cap expansion to avoid DoS during visualization of huge {n})
        const safeMin = Math.min(min, 50);
        for (let i = 0; i < safeMin; i++) {
          const frag = buildNode(atom);
          addEpsilon(current, frag.start);
          current = frag.end;
        }

        if (max === Infinity) {
          const loopFrag = buildNode(atom);
          const e = createState();
          addEpsilon(current, loopFrag.start);
          addEpsilon(current, e);
          addEpsilon(loopFrag.end, loopFrag.start);
          addEpsilon(loopFrag.end, e);
          return { start: s, end: e };
        }

        const safeOpt = Math.min(max - min, 50);
        if (safeOpt === 0) {
          return { start: s, end: current };
        }

        const e = createState();
        for (let i = 0; i < safeOpt; i++) {
          const frag = buildNode(atom);
          addEpsilon(current, frag.start);
          addEpsilon(current, e);
          current = frag.end;
        }
        addEpsilon(current, e);
        return { start: s, end: e };
      }

      default:
        throw new Error(`Unsupported AST node in NFA builder: ${node.type}`);
    }
  }

  const root = buildNode(parsed.ast);
  states[root.end].isAccept = true;

  return {
    states,
    start: root.start,
    accept: root.end,
    rangeSets,
    hasAnchors,
    isRegular: parsed.features.isRegular,
  };
}

/**
 * Compute the ε-closure of a set of NFA state IDs.
 * @param {ReturnType<typeof buildNFA>} nfa
 * @param {Iterable<number>} stateIds
 * @param {{ignoreAnchors?: boolean}} [options]
 * @returns {Set<number>}
 */
export function epsilonClosure(nfa, stateIds, options = {}) {
  const closure = new Set();
  const stack = [];
  for (const id of stateIds) {
    if (!closure.has(id)) {
      closure.add(id);
      stack.push(id);
    }
  }
  while (stack.length > 0) {
    const id = stack.pop();
    const state = nfa.states[id];
    if (!state) continue;
    for (const tr of state.transitions) {
      if (tr.type === 'epsilon' || (options.ignoreAnchors && tr.type === 'anchor')) {
        if (!closure.has(tr.to)) {
          closure.add(tr.to);
          stack.push(tr.to);
        }
      }
    }
  }
  return closure;
}

/**
 * Export an NFA as Graphviz DOT source.
 * @param {ReturnType<typeof buildNFA>} nfa
 * @param {string} [title='NFA']
 * @returns {string}
 */
export function nfaToDot(nfa, title = 'NFA') {
  const lines = [
    `digraph "${title.replace(/"/g, '\\"')}" {`,
    '  rankdir=LR;',
    '  node [shape=circle, fontname="monospace", fontsize=11];',
    '  edge [fontname="monospace", fontsize=10];',
    '  __start [shape=point, width=0.12];',
    `  __start -> q${nfa.start};`,
  ];
  for (const st of nfa.states) {
    if (st.isAccept) {
      lines.push(`  q${st.id} [shape=doublecircle, peripheries=2];`);
    }
    for (const tr of st.transitions) {
      const label = (tr.label || 'ε').replace(/\\/g, '\\\\').replace(/"/g, '\\"');
      const style = tr.type === 'epsilon' ? ', style=dashed' : '';
      lines.push(`  q${st.id} -> q${tr.to} [label="${label}"${style}];`);
    }
  }
  lines.push('}');
  return lines.join('\n');
}
