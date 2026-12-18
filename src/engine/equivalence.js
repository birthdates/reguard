/**
 * @fileoverview Formal regular-language equivalence checker using a shared
 * minterm alphabet and product-automaton BFS over the symmetric difference
 * L(A) Δ L(B). Proves exact equivalence or returns the shortest counterexample.
 */

import { buildMinterms, pickWitnessChar, rangesContain } from './charclass.js';
import { buildNFA, epsilonClosure } from './nfa.js';
import { parseRegex } from './parser.js';

/**
 * Compare two regular expressions for formal language equivalence.
 *
 * @param {string} patternA
 * @param {string} patternB
 * @param {{flagsA?: string, flagsB?: string, maxVisited?: number, maxCode?: number}} [options]
 * @returns {{
 *   equivalent: boolean,
 *   decidable: boolean,
 *   reason: string | null,
 *   counterexample: string | null,
 *   acceptedBy: 'A' | 'B' | null,
 *   visitedPairs: number,
 *   sharedMinterms: number
 * }}
 */
export function checkEquivalence(patternA, patternB, options = {}) {
  const maxVisited = options.maxVisited ?? 4000;
  const maxCode = options.maxCode ?? 0xff;

  const parsedA = parseRegex(patternA, options.flagsA || '');
  const parsedB = parseRegex(patternB, options.flagsB || '');

  if (!parsedA.features.isRegular || !parsedB.features.isRegular) {
    return {
      equivalent: false,
      decidable: false,
      reason: 'One or both patterns use non-regular features (backreferences or lookarounds)',
      counterexample: null,
      acceptedBy: null,
      visitedPairs: 0,
      sharedMinterms: 0,
    };
  }

  const nfaA = buildNFA(parsedA);
  const nfaB = buildNFA(parsedB);

  const minterms = buildMinterms([...nfaA.rangeSets, ...nfaB.rangeSets], maxCode);

  const keyOf = (set) => Array.from(set).sort((a, b) => a - b).join(',');
  const isAcceptSet = (nfa, set) => {
    for (const sid of set) {
      if (nfa.states[sid]?.isAccept) return true;
    }
    return false;
  };
  const stepNFA = (nfa, set, probe) => {
    const move = new Set();
    for (const sid of set) {
      const st = nfa.states[sid];
      if (!st) continue;
      for (const tr of st.transitions) {
        if (tr.type === 'range' && rangesContain(tr.ranges, probe)) {
          move.add(tr.to);
        }
      }
    }
    return move.size === 0 ? new Set() : epsilonClosure(nfa, move, { ignoreAnchors: true });
  };

  const startA = epsilonClosure(nfaA, [nfaA.start], { ignoreAnchors: true });
  const startB = epsilonClosure(nfaB, [nfaB.start], { ignoreAnchors: true });

  const visited = new Set();
  const queue = [{ setA: startA, setB: startB, word: '' }];
  visited.add(`${keyOf(startA)}|${keyOf(startB)}`);

  let head = 0;
  while (head < queue.length) {
    const { setA, setB, word } = queue[head++];
    const accA = isAcceptSet(nfaA, setA);
    const accB = isAcceptSet(nfaB, setB);

    if (accA !== accB) {
      return {
        equivalent: false,
        decidable: true,
        reason: null,
        counterexample: word,
        acceptedBy: accA ? 'A' : 'B',
        visitedPairs: visited.size,
        sharedMinterms: minterms.length,
      };
    }

    if (visited.size >= maxVisited) {
      return {
        equivalent: false,
        decidable: false,
        reason: `State-pair exploration budget exceeded (${maxVisited.toLocaleString()} pairs)`,
        counterexample: null,
        acceptedBy: null,
        visitedPairs: visited.size,
        sharedMinterms: minterms.length,
      };
    }

    for (const mRanges of minterms) {
      const probe = mRanges[0][0];
      const nextA = stepNFA(nfaA, setA, probe);
      const nextB = stepNFA(nfaB, setB, probe);
      if (nextA.size === 0 && nextB.size === 0) continue;

      const pairKey = `${keyOf(nextA)}|${keyOf(nextB)}`;
      if (!visited.has(pairKey)) {
        visited.add(pairKey);
        queue.push({ setA: nextA, setB: nextB, word: word + pickWitnessChar(mRanges) });
      }
    }
  }

  return {
    equivalent: true,
    decidable: true,
    reason: null,
    counterexample: null,
    acceptedBy: null,
    visitedPairs: visited.size,
    sharedMinterms: minterms.length,
  };
}
