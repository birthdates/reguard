/**
 * @fileoverview Subset construction (powerset) DFA builder using minterm
 * alphabet partitioning so large character classes stay compact.
 */

import { buildMinterms, formatRanges, pickWitnessChar, rangesContain } from './charclass.js';
import { epsilonClosure } from './nfa.js';

/**
 * Convert a Thompson NFA into a deterministic finite automaton (DFA).
 * Uses disjoint minterms over [0, maxCode] as its transition alphabet.
 *
 * @param {ReturnType<import('./nfa.js').buildNFA>} nfa
 * @param {{maxStates?: number, maxCode?: number}} [options]
 * @returns {{
 *   states: Array<{
 *     id: number,
 *     nfaStates: number[],
 *     isAccept: boolean,
 *     transitions: Array<{symbolId: number, to: number, label: string, ranges: Array<[number, number]>, witness: string}>
 *   }>,
 *   start: number,
 *   minterms: Array<Array<[number, number]>>,
 *   truncated: boolean,
 *   deadState: number | null
 * }}
 */
export function buildDFA(nfa, options = {}) {
  const maxStates = options.maxStates ?? 256;
  const maxCode = options.maxCode ?? 0xff;
  const minterms = buildMinterms(nfa.rangeSets, maxCode);

  const keyOf = (set) => Array.from(set).sort((a, b) => a - b).join(',');
  const startSet = epsilonClosure(nfa, [nfa.start], { ignoreAnchors: true });
  const startKey = keyOf(startSet);

  const stateMap = new Map();
  const states = [];
  const queue = [];

  function registerState(nfaSet) {
    const sorted = Array.from(nfaSet).sort((a, b) => a - b);
    const key = sorted.join(',');
    if (stateMap.has(key)) return stateMap.get(key);
    const id = states.length;
    const isAccept = sorted.some((sid) => nfa.states[sid]?.isAccept);
    const state = {
      id,
      nfaStates: sorted,
      isAccept,
      transitions: [],
    };
    states.push(state);
    stateMap.set(key, id);
    queue.push(id);
    return id;
  }

  const startId = registerState(startSet);
  let truncated = false;

  while (queue.length > 0) {
    const currId = queue.shift();
    const curr = states[currId];

    for (let sym = 0; sym < minterms.length; sym++) {
      const mRanges = minterms[sym];
      const probe = mRanges[0][0];
      const move = new Set();

      for (const sid of curr.nfaStates) {
        const st = nfa.states[sid];
        if (!st) continue;
        for (const tr of st.transitions) {
          if (tr.type === 'range' && rangesContain(tr.ranges, probe)) {
            move.add(tr.to);
          }
        }
      }

      if (move.size === 0) continue;
      const closure = epsilonClosure(nfa, move, { ignoreAnchors: true });
      const key = keyOf(closure);

      let targetId;
      if (stateMap.has(key)) {
        targetId = stateMap.get(key);
      } else {
        if (states.length >= maxStates) {
          truncated = true;
          continue;
        }
        targetId = registerState(closure);
      }

      curr.transitions.push({
        symbolId: sym,
        to: targetId,
        label: formatRanges(mRanges),
        ranges: mRanges,
        witness: pickWitnessChar(mRanges),
      });
    }
  }

  void startKey;
  return {
    states,
    start: startId,
    minterms,
    truncated,
    deadState: null,
  };
}

/**
 * Export a DFA as Graphviz DOT source.
 * @param {ReturnType<typeof buildDFA>} dfa
 * @param {string} [title='DFA']
 * @returns {string}
 */
export function dfaToDot(dfa, title = 'DFA') {
  const lines = [
    `digraph "${title.replace(/"/g, '\\"')}" {`,
    '  rankdir=LR;',
    '  node [shape=circle, fontname="monospace", fontsize=11];',
    '  edge [fontname="monospace", fontsize=10];',
    '  __start [shape=point, width=0.12];',
    `  __start -> D${dfa.start};`,
  ];
  for (const st of dfa.states) {
    if (st.isAccept) {
      lines.push(`  D${st.id} [shape=doublecircle, peripheries=2];`);
    }
    // Group parallel edges to the same target for cleaner graphs
    const byTarget = new Map();
    for (const tr of st.transitions) {
      if (!byTarget.has(tr.to)) byTarget.set(tr.to, []);
      byTarget.get(tr.to).push(tr.label);
    }
    for (const [to, labels] of byTarget.entries()) {
      const label = labels.join(', ').replace(/\\/g, '\\\\').replace(/"/g, '\\"');
      lines.push(`  D${st.id} -> D${to} [label="${label}"];`);
    }
  }
  lines.push('}');
  return lines.join('\n');
}
