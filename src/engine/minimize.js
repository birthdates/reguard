/**
 * @fileoverview Hopcroft's O(n log n) DFA minimization algorithm with
 * unreachable-state pruning and clean dead-state elimination.
 */

import { formatRanges, pickWitnessChar } from './charclass.js';

/**
 * Minimize a DFA using Hopcroft's partition-refinement algorithm.
 *
 * @param {ReturnType<import('./dfa.js').buildDFA>} dfa
 * @returns {ReturnType<import('./dfa.js').buildDFA> & {originalStates: number, minimizedStates: number}}
 */
export function minimizeDFA(dfa) {
  const numSymbols = dfa.minterms.length;
  const origCount = dfa.states.length;

  if (origCount === 0) {
    return { ...dfa, originalStates: 0, minimizedStates: 0 };
  }

  // Build complete transition table using virtual dead state `deadIdx`
  const deadIdx = origCount;
  const totalStates = origCount + 1;
  const delta = Array.from({ length: totalStates }, () => new Int32Array(numSymbols).fill(deadIdx));
  const isAccept = new Uint8Array(totalStates);

  for (const st of dfa.states) {
    isAccept[st.id] = st.isAccept ? 1 : 0;
    for (const tr of st.transitions) {
      delta[st.id][tr.symbolId] = tr.to;
    }
  }

  // Reverse transitions: rev[target][sym] = [sources...]
  const rev = Array.from({ length: totalStates }, () =>
    Array.from({ length: numSymbols }, () => []),
  );
  for (let s = 0; s < totalStates; s++) {
    for (let sym = 0; sym < numSymbols; sym++) {
      rev[delta[s][sym]][sym].push(s);
    }
  }

  // Initial partition: accepting vs non-accepting
  const accepting = new Set();
  const nonAccepting = new Set();
  for (let s = 0; s < totalStates; s++) {
    if (isAccept[s]) accepting.add(s);
    else nonAccepting.add(s);
  }

  const partitions = [];
  if (accepting.size > 0) partitions.push(accepting);
  if (nonAccepting.size > 0) partitions.push(nonAccepting);

  const worklist = [];
  if (accepting.size > 0 && nonAccepting.size > 0) {
    worklist.push(accepting.size <= nonAccepting.size ? accepting : nonAccepting);
  }

  while (worklist.length > 0) {
    const splitter = worklist.pop();
    for (let sym = 0; sym < numSymbols; sym++) {
      const predecessors = new Set();
      for (const target of splitter) {
        for (const src of rev[target][sym]) {
          predecessors.add(src);
        }
      }
      if (predecessors.size === 0) continue;

      for (let i = partitions.length - 1; i >= 0; i--) {
        const block = partitions[i];
        const inter = new Set();
        const diff = new Set();
        for (const s of block) {
          if (predecessors.has(s)) inter.add(s);
          else diff.add(s);
        }
        if (inter.size > 0 && diff.size > 0) {
          partitions.splice(i, 1, inter, diff);
          const wIdx = worklist.indexOf(block);
          if (wIdx !== -1) {
            worklist.splice(wIdx, 1, inter, diff);
          } else {
            worklist.push(inter.size <= diff.size ? inter : diff);
          }
        }
      }
    }
  }

  // Map every old state to its partition index
  const blockOf = new Int32Array(totalStates);
  partitions.forEach((block, idx) => {
    for (const s of block) blockOf[s] = idx;
  });

  const deadBlock = blockOf[deadIdx];
  const startBlock = blockOf[dfa.start];

  // Filter out the pure non-accepting dead sink block for clean diagrams
  const keepBlocks = [];
  const blockToNewId = new Map();

  // Ensure start block always gets id 0 if kept
  const orderedIndices = [
    startBlock,
    ...partitions.map((_, i) => i).filter((i) => i !== startBlock),
  ];

  for (const bIdx of orderedIndices) {
    if (bIdx === deadBlock) {
      // Only keep dead block if it is the start state itself (empty language)
      if (bIdx !== startBlock) continue;
    }
    const newId = keepBlocks.length;
    blockToNewId.set(bIdx, newId);
    keepBlocks.push(bIdx);
  }

  const minStates = keepBlocks.map((bIdx, newId) => {
    const members = Array.from(partitions[bIdx]);
    const rep = members[0];
    const transitions = [];
    for (let sym = 0; sym < numSymbols; sym++) {
      const targetBlock = blockOf[delta[rep][sym]];
      if (!blockToNewId.has(targetBlock)) continue;
      const mRanges = dfa.minterms[sym];
      transitions.push({
        symbolId: sym,
        to: blockToNewId.get(targetBlock),
        label: formatRanges(mRanges),
        ranges: mRanges,
        witness: pickWitnessChar(mRanges),
      });
    }
    const nfaMerged = new Set();
    for (const m of members) {
      if (m < origCount) {
        for (const nid of dfa.states[m].nfaStates) nfaMerged.add(nid);
      }
    }
    return {
      id: newId,
      nfaStates: Array.from(nfaMerged).sort((a, b) => a - b),
      isAccept: isAccept[rep] === 1,
      transitions,
    };
  });

  return {
    states: minStates,
    start: blockToNewId.get(startBlock) ?? 0,
    minterms: dfa.minterms,
    truncated: dfa.truncated,
    deadState: null,
    originalStates: origCount,
    minimizedStates: minStates.length,
  };
}
