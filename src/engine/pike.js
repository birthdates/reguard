/**
 * @fileoverview Thompson / Pike NFA linear-time regex virtual machine.
 * Executes regular expressions in guaranteed O(n * m) time with zero
 * exponential backtracking while preserving submatch capture slots.
 */

import { rangesContain } from './charclass.js';
import { OP } from './compiler.js';
import { checkAssertion } from './backtrack.js';

/**
 * Run a compiled bytecode program using the linear-time Pike VM.
 *
 * @param {ReturnType<import('./compiler.js').compileBytecode>} program
 * @param {string} input
 * @param {{recordTrace?: boolean, maxTrace?: number, fullMatch?: boolean}} [options]
 * @returns {{
 *   matched: boolean,
 *   steps: number,
 *   maxActiveThreads: number,
 *   matchStart: number | null,
 *   matchEnd: number | null,
 *   captures: Array<string | null>,
 *   threadHistory: number[],
 *   trace: Array<{step: number, sp: number, activeCount: number, pcs: number[], char: string}>
 * }}
 */
export function runPikeVM(program, input, options = {}) {
  const recordTrace = options.recordTrace ?? false;
  const maxTrace = options.maxTrace ?? 600;
  const fullMatch = options.fullMatch ?? false;

  const insts = program.instructions;
  let clist = [];
  let nlist = [];
  let visitedGen = new Int32Array(insts.length);
  let gen = 0;

  let steps = 0;
  let maxActiveThreads = 0;
  let bestSlots = null;
  const threadHistory = [];
  const trace = [];

  function addThread(list, pc, sp, slots) {
    if (visitedGen[pc] === gen) return;
    visitedGen[pc] = gen;
    steps++;

    const inst = insts[pc];
    switch (inst.op) {
      case OP.JMP:
        addThread(list, inst.target, sp, slots);
        return;
      case OP.SPLIT:
        addThread(list, inst.x, sp, slots);
        addThread(list, inst.y, sp, slots);
        return;
      case OP.SAVE: {
        const nextSlots = slots.slice();
        nextSlots[inst.slot] = sp;
        addThread(list, pc + 1, sp, nextSlots);
        return;
      }
      case OP.ASSERT:
        if (checkAssertion(inst.kind, input, sp)) {
          addThread(list, pc + 1, sp, slots);
        }
        return;
      default:
        list.push({ pc, slots });
    }
  }

  for (let sp = 0; sp <= input.length; sp++) {
    gen++;
    // For unanchored search, spawn a new start thread at each position until a match is found
    if ((!fullMatch && bestSlots === null) || sp === 0) {
      addThread(clist, 0, sp, new Array(program.slotCount).fill(-1));
    }

    if (clist.length > maxActiveThreads) maxActiveThreads = clist.length;
    threadHistory.push(clist.length);

    if (recordTrace && trace.length < maxTrace) {
      trace.push({
        step: steps,
        sp,
        activeCount: clist.length,
        pcs: clist.map((t) => t.pc),
        char: sp < input.length ? input[sp] : 'EOF',
      });
    }

    gen++;
    nlist = [];
    const code = sp < input.length ? input.codePointAt(sp) : null;

    for (const thread of clist) {
      steps++;
      const inst = insts[thread.pc];
      if (inst.op === OP.CHAR || inst.op === OP.CLASS) {
        if (code !== null && rangesContain(inst.ranges, code)) {
          addThread(nlist, thread.pc + 1, sp + 1, thread.slots);
        }
      } else if (inst.op === OP.MATCH) {
        if (!fullMatch || sp === input.length) {
          bestSlots = thread.slots;
          if (fullMatch) {
            break;
          }
          // Leftmost-first: discard lower-priority threads at this position
          break;
        }
      } else if (inst.op === OP.BACKREF) {
        // Pike VM approximates backrefs as epsilon so it never hangs
        addThread(nlist, thread.pc + 1, sp, thread.slots);
      }
    }

    clist = nlist;
    if (bestSlots !== null && clist.length === 0) break;
    if (fullMatch && clist.length === 0) break;
  }

  const captures = [];
  if (bestSlots) {
    for (let g = 0; g <= program.groupCount; g++) {
      const s = bestSlots[g * 2];
      const e = bestSlots[g * 2 + 1];
      captures.push(s >= 0 && e >= s ? input.slice(s, e) : null);
    }
  }

  return {
    matched: bestSlots !== null,
    steps,
    maxActiveThreads,
    matchStart: bestSlots ? bestSlots[0] : null,
    matchEnd: bestSlots ? bestSlots[1] : null,
    captures,
    threadHistory,
    trace,
  };
}
