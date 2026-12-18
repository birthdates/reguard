/**
 * @fileoverview Instrumented backtracking regex VM mirroring PCRE/JavaScript
 * execution semantics. Tracks exact step counts, backtracks, recursion depth,
 * per-index backtrack heatmaps, and optional step-by-step execution traces.
 */

import { rangesContain } from './charclass.js';
import { OP } from './compiler.js';

function isWordChar(code) {
  if (code === null || code === undefined) return false;
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x5f
  );
}

export function checkAssertion(kind, input, sp) {
  const prev = sp > 0 ? input.codePointAt(sp - 1) : null;
  const curr = sp < input.length ? input.codePointAt(sp) : null;
  switch (kind) {
    case 'START':
      return sp === 0;
    case 'END':
      return sp === input.length;
    case 'LINE_START':
      return sp === 0 || prev === 0x0a || prev === 0x0d;
    case 'LINE_END':
      return sp === input.length || curr === 0x0a || curr === 0x0d;
    case 'WORD_BOUNDARY':
      return isWordChar(prev) !== isWordChar(curr);
    case 'NON_WORD_BOUNDARY':
      return isWordChar(prev) === isWordChar(curr);
    default:
      // Approximate unsupported lookarounds as passing for VM demo trace
      return true;
  }
}

/**
 * Execute a compiled bytecode program using an explicit-stack backtracking VM.
 *
 * @param {ReturnType<import('./compiler.js').compileBytecode>} program
 * @param {string} input
 * @param {{
 *   maxSteps?: number,
 *   recordTrace?: boolean,
 *   maxTrace?: number,
 *   fullMatch?: boolean
 * }} [options]
 * @returns {{
 *   matched: boolean,
 *   aborted: boolean,
 *   abortReason: string | null,
 *   steps: number,
 *   backtracks: number,
 *   maxDepth: number,
 *   matchStart: number | null,
 *   matchEnd: number | null,
 *   captures: Array<string | null>,
 *   heatmap: number[],
 *   trace: Array<{step: number, pc: number, op: string, sp: number, depth: number, action: string}>
 * }}
 */
export function runBacktrackVM(program, input, options = {}) {
  const maxSteps = options.maxSteps ?? 50000;
  const recordTrace = options.recordTrace ?? false;
  const maxTrace = options.maxTrace ?? 600;
  const fullMatch = options.fullMatch ?? false;

  const insts = program.instructions;
  const heatmap = new Array(input.length + 1).fill(0);
  const trace = [];

  let steps = 0;
  let backtracks = 0;
  let maxDepth = 0;
  let aborted = false;
  let abortReason = null;

  const startPositions = fullMatch ? [0] : Array.from({ length: input.length + 1 }, (_, i) => i);

  for (const startPos of startPositions) {
    const initialSlots = new Array(program.slotCount).fill(-1);
    /** @type {Array<{pc: number, sp: number, slots: number[], depth: number}>} */
    const stack = [{ pc: 0, sp: startPos, slots: initialSlots, depth: 0 }];

    while (stack.length > 0) {
      if (steps >= maxSteps) {
        aborted = true;
        abortReason = `Step budget exceeded (${maxSteps.toLocaleString()} steps)`;
        return {
          matched: false,
          aborted,
          abortReason,
          steps,
          backtracks,
          maxDepth,
          matchStart: null,
          matchEnd: null,
          captures: [],
          heatmap,
          trace,
        };
      }

      const frame = stack.pop();
      const { pc, sp, slots, depth } = frame;
      const inst = insts[pc];
      steps++;
      if (depth > maxDepth) maxDepth = depth;

      if (recordTrace && trace.length < maxTrace) {
        trace.push({
          step: steps,
          pc,
          op: inst.op,
          sp,
          depth,
          action: 'exec',
        });
      }

      switch (inst.op) {
        case OP.CHAR:
        case OP.CLASS: {
          if (sp < input.length && rangesContain(inst.ranges, input.codePointAt(sp))) {
            stack.push({ pc: pc + 1, sp: sp + 1, slots, depth });
          } else {
            backtracks++;
            heatmap[Math.min(sp, input.length)]++;
            if (recordTrace && trace.length < maxTrace) {
              trace.push({ step: steps, pc, op: inst.op, sp, depth, action: 'backtrack' });
            }
          }
          break;
        }

        case OP.SPLIT: {
          // LIFO stack: push secondary (y) first so primary (x) runs first
          stack.push({ pc: inst.y, sp, slots: slots.slice(), depth: depth + 1 });
          stack.push({ pc: inst.x, sp, slots, depth: depth + 1 });
          break;
        }

        case OP.JMP: {
          stack.push({ pc: inst.target, sp, slots, depth });
          break;
        }

        case OP.SAVE: {
          const nextSlots = slots.slice();
          nextSlots[inst.slot] = sp;
          stack.push({ pc: pc + 1, sp, slots: nextSlots, depth });
          break;
        }

        case OP.ASSERT: {
          if (checkAssertion(inst.kind, input, sp)) {
            stack.push({ pc: pc + 1, sp, slots, depth });
          } else {
            backtracks++;
            heatmap[Math.min(sp, input.length)]++;
            if (recordTrace && trace.length < maxTrace) {
              trace.push({ step: steps, pc, op: inst.op, sp, depth, action: 'backtrack' });
            }
          }
          break;
        }

        case OP.BACKREF: {
          const s = slots[inst.index * 2];
          const e = slots[inst.index * 2 + 1];
          if (s >= 0 && e >= s) {
            const sub = input.slice(s, e);
            if (input.startsWith(sub, sp)) {
              stack.push({ pc: pc + 1, sp: sp + sub.length, slots, depth });
            } else {
              backtracks++;
              heatmap[Math.min(sp, input.length)]++;
            }
          } else {
            // Unmatched capture group behaves as empty in JS
            stack.push({ pc: pc + 1, sp, slots, depth });
          }
          break;
        }

        case OP.MATCH: {
          if (!fullMatch || sp === input.length) {
            const captures = [];
            for (let g = 0; g <= program.groupCount; g++) {
              const s = slots[g * 2];
              const e = slots[g * 2 + 1];
              captures.push(s >= 0 && e >= s ? input.slice(s, e) : null);
            }
            return {
              matched: true,
              aborted: false,
              abortReason: null,
              steps,
              backtracks,
              maxDepth,
              matchStart: slots[0] >= 0 ? slots[0] : startPos,
              matchEnd: slots[1] >= 0 ? slots[1] : sp,
              captures,
              heatmap,
              trace,
            };
          }
          backtracks++;
          heatmap[Math.min(sp, input.length)]++;
          break;
        }

        default:
          break;
      }
    }
  }

  return {
    matched: false,
    aborted: false,
    abortReason: null,
    steps,
    backtracks,
    maxDepth,
    matchStart: null,
    matchEnd: null,
    captures: [],
    heatmap,
    trace,
  };
}
