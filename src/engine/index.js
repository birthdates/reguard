/**
 * @fileoverview Unified public API for the reguard regex engine.
 */

export { parseRegex, RegexSyntaxError } from './parser.js';
export { compileBytecode, disassembleBytecode, OP } from './compiler.js';
export { buildNFA, epsilonClosure, nfaToDot } from './nfa.js';
export { buildDFA, dfaToDot } from './dfa.js';
export { minimizeDFA } from './minimize.js';
export { checkEquivalence } from './equivalence.js';
export { runBacktrackVM } from './backtrack.js';
export { runPikeVM } from './pike.js';
export { analyzeReDoS } from './redos.js';
export {
  formatRanges,
  escapeDisplayString,
  pickWitnessChar,
  buildMinterms,
} from './charclass.js';

import { parseRegex } from './parser.js';
import { compileBytecode, disassembleBytecode } from './compiler.js';
import { buildNFA } from './nfa.js';
import { buildDFA } from './dfa.js';
import { minimizeDFA } from './minimize.js';
import { analyzeReDoS } from './redos.js';

/**
 * Run the full compilation & static-analysis pipeline on a single regex.
 * @param {string} pattern
 * @param {string} [flags='']
 * @param {{maxDfaStates?: number, verifyWitness?: boolean}} [options]
 */
export function inspectRegex(pattern, flags = '', options = {}) {
  const parsed = parseRegex(pattern, flags);
  const bytecode = compileBytecode(parsed);
  const nfa = buildNFA(parsed);
  const dfa = buildDFA(nfa, { maxStates: options.maxDfaStates ?? 128 });
  const minDfa = minimizeDFA(dfa);
  const redos = analyzeReDoS(pattern, flags, {
    verifyWitness: options.verifyWitness ?? true,
  });

  return {
    pattern,
    flags,
    parsed,
    bytecode,
    disassembly: disassembleBytecode(bytecode),
    nfa,
    dfa,
    minDfa,
    redos,
  };
}
