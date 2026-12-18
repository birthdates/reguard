/**
 * @fileoverview Compiles a parsed regex AST into Pike/Thompson VM bytecode
 * with a clean instruction format and human-readable disassembler.
 */

import { formatRanges } from './charclass.js';

export const OP = Object.freeze({
  CHAR: 'CHAR',
  CLASS: 'CLASS',
  SPLIT: 'SPLIT',
  JMP: 'JMP',
  SAVE: 'SAVE',
  ASSERT: 'ASSERT',
  MATCH: 'MATCH',
  BACKREF: 'BACKREF',
});

/**
 * Compile a parsed regex object into a flat bytecode array.
 * @param {ReturnType<import('./parser.js').parseRegex>} parsed
 * @returns {{
 *   instructions: Array<object>,
 *   groupCount: number,
 *   pattern: string,
 *   flags: string,
 *   slotCount: number
 * }}
 */
export function compileBytecode(parsed) {
  const instructions = [];
  const emit = (inst) => {
    const idx = instructions.length;
    instructions.push(inst);
    return idx;
  };

  function compileNode(node) {
    switch (node.type) {
      case 'Empty':
        return;

      case 'Literal':
        emit({
          op: OP.CHAR,
          char: node.char,
          codePoint: node.codePoint,
          ranges: node.ranges,
          start: node.start,
          end: node.end,
        });
        return;

      case 'CharClass':
      case 'Dot':
        emit({
          op: OP.CLASS,
          ranges: node.ranges,
          label: node.raw || formatRanges(node.ranges),
          start: node.start,
          end: node.end,
        });
        return;

      case 'Anchor':
        emit({
          op: OP.ASSERT,
          kind: node.kind,
          label: node.raw,
          start: node.start,
          end: node.end,
        });
        return;

      case 'Backreference':
        emit({
          op: OP.BACKREF,
          index: node.index,
          label: node.raw,
          start: node.start,
          end: node.end,
        });
        return;

      case 'Lookaround':
        // Record as an assertion marker (zero-width) for visualization
        emit({
          op: OP.ASSERT,
          kind: node.kind,
          label: `(?${node.kind.startsWith('POS') ? '=' : '!'}...)`,
          start: node.start,
          end: node.end,
        });
        return;

      case 'Sequence':
        for (const item of node.items) compileNode(item);
        return;

      case 'Group': {
        if (node.capturing && node.index !== null) {
          emit({ op: OP.SAVE, slot: node.index * 2, start: node.start, end: node.start + 1 });
          compileNode(node.body);
          emit({ op: OP.SAVE, slot: node.index * 2 + 1, start: node.end - 1, end: node.end });
        } else {
          compileNode(node.body);
        }
        return;
      }

      case 'Alternation': {
        const jmpPatches = [];
        for (let i = 0; i < node.branches.length; i++) {
          const isLast = i === node.branches.length - 1;
          if (!isLast) {
            const splitPc = emit({
              op: OP.SPLIT,
              x: -1,
              y: -1,
              start: node.branches[i].start,
              end: node.branches[i].end,
            });
            instructions[splitPc].x = instructions.length;
            compileNode(node.branches[i]);
            const jmpPc = emit({ op: OP.JMP, target: -1, start: node.end, end: node.end });
            jmpPatches.push(jmpPc);
            instructions[splitPc].y = instructions.length;
          } else {
            compileNode(node.branches[i]);
          }
        }
        const after = instructions.length;
        for (const pc of jmpPatches) instructions[pc].target = after;
        return;
      }

      case 'Quantifier': {
        const { atom, min, max, greedy } = node;
        // Emit `min` mandatory copies
        for (let i = 0; i < min; i++) {
          compileNode(atom);
        }
        if (max === Infinity) {
          if (min > 0 && atom.type !== 'Empty') {
            // Unrolled + loop: keep bytecode compact by looping on the last copy when min === 1
          }
          const loopStart = instructions.length;
          const splitPc = emit({
            op: OP.SPLIT,
            x: -1,
            y: -1,
            greedy,
            start: node.start,
            end: node.end,
          });
          const bodyStart = instructions.length;
          compileNode(atom);
          emit({ op: OP.JMP, target: loopStart, start: node.end, end: node.end });
          const after = instructions.length;
          if (greedy) {
            instructions[splitPc].x = bodyStart;
            instructions[splitPc].y = after;
          } else {
            instructions[splitPc].x = after;
            instructions[splitPc].y = bodyStart;
          }
        } else {
          const optionalCount = max - min;
          for (let i = 0; i < optionalCount; i++) {
            const splitPc = emit({
              op: OP.SPLIT,
              x: -1,
              y: -1,
              greedy,
              start: node.start,
              end: node.end,
            });
            const bodyStart = instructions.length;
            compileNode(atom);
            const after = instructions.length;
            if (greedy) {
              instructions[splitPc].x = bodyStart;
              instructions[splitPc].y = after;
            } else {
              instructions[splitPc].x = after;
              instructions[splitPc].y = bodyStart;
            }
          }
        }
        return;
      }

      default:
        throw new Error(`Unsupported AST node type: ${node.type}`);
    }
  }

  emit({ op: OP.SAVE, slot: 0, start: 0, end: 0 });
  compileNode(parsed.ast);
  emit({ op: OP.SAVE, slot: 1, start: parsed.pattern.length, end: parsed.pattern.length });
  emit({ op: OP.MATCH, start: parsed.pattern.length, end: parsed.pattern.length });

  return {
    instructions,
    groupCount: parsed.groupCount,
    pattern: parsed.pattern,
    flags: parsed.flags,
    slotCount: (parsed.groupCount + 1) * 2,
  };
}

/**
 * Format compiled bytecode as a readable disassembly listing.
 * @param {ReturnType<typeof compileBytecode>} program
 * @returns {string}
 */
export function disassembleBytecode(program) {
  return program.instructions
    .map((inst, pc) => {
      const addr = String(pc).padStart(3, '0');
      switch (inst.op) {
        case OP.CHAR:
          return `${addr}  CHAR    '${inst.char}' (${formatRanges(inst.ranges)})`;
        case OP.CLASS:
          return `${addr}  CLASS   ${inst.label || formatRanges(inst.ranges)}`;
        case OP.SPLIT:
          return `${addr}  SPLIT   ${inst.x}, ${inst.y}${inst.greedy === false ? '  ; lazy' : ''}`;
        case OP.JMP:
          return `${addr}  JMP     ${inst.target}`;
        case OP.SAVE:
          return `${addr}  SAVE    slot[${inst.slot}]`;
        case OP.ASSERT:
          return `${addr}  ASSERT  ${inst.kind}`;
        case OP.BACKREF:
          return `${addr}  BACKREF \\${inst.index}`;
        case OP.MATCH:
          return `${addr}  MATCH`;
        default:
          return `${addr}  ${inst.op}`;
      }
    })
    .join('\n');
}
