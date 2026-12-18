/**
 * @fileoverview Static ReDoS (Regular Expression Denial of Service) analyzer,
 * vulnerability span locator, exploit/witness string synthesizer, and safe
 * rewrite recommender.
 */

import {
  intersectRanges,
  normalizeRanges,
  pickWitnessChar,
  rangesContain,
  rangesOverlap,
  unionRanges,
} from './charclass.js';
import { parseRegex } from './parser.js';
import { compileBytecode } from './compiler.js';
import { runBacktrackVM } from './backtrack.js';

/**
 * Compute an approximate set of code-point ranges that can start a match
 * of an AST node, plus whether the node can match the empty string (nullable).
 * @param {object} node
 * @returns {{first: Array<[number, number]>, nullable: boolean, anyChar: Array<[number, number]>}}
 */
function nodeProfile(node) {
  switch (node.type) {
    case 'Empty':
    case 'Anchor':
    case 'Lookaround':
      return { first: [], nullable: true, anyChar: [] };

    case 'Literal':
    case 'CharClass':
    case 'Dot':
      return { first: node.ranges, nullable: false, anyChar: node.ranges };

    case 'Backreference':
      return { first: [[0x20, 0x7e]], nullable: true, anyChar: [[0x20, 0x7e]] };

    case 'Group':
      return nodeProfile(node.body);

    case 'Sequence': {
      let first = [];
      let anyChar = [];
      let nullable = true;
      for (const item of node.items) {
        const p = nodeProfile(item);
        if (nullable) first = unionRanges(first, p.first);
        anyChar = unionRanges(anyChar, p.anyChar);
        if (!p.nullable) nullable = false;
      }
      return { first, nullable, anyChar };
    }

    case 'Alternation': {
      let first = [];
      let anyChar = [];
      let nullable = false;
      for (const br of node.branches) {
        const p = nodeProfile(br);
        first = unionRanges(first, p.first);
        anyChar = unionRanges(anyChar, p.anyChar);
        if (p.nullable) nullable = true;
      }
      return { first, nullable, anyChar };
    }

    case 'Quantifier': {
      const p = nodeProfile(node.atom);
      return {
        first: p.first,
        nullable: node.min === 0 || p.nullable,
        anyChar: p.anyChar,
      };
    }

    default:
      return { first: [], nullable: true, anyChar: [] };
  }
}

/**
 * Unwrap redundant grouping nodes around an AST node.
 * @param {object} node
 * @returns {object}
 */
function unwrapGroup(node) {
  let curr = node;
  while (curr && curr.type === 'Group') curr = curr.body;
  return curr;
}

/**
 * Pick a suffix character that is unlikely to match the given ranges so that
 * a backtracking engine is forced to unwind through all ambiguous splits.
 * @param {Array<[number, number]>} ranges
 * @returns {string}
 */
function pickMismatchSuffix(ranges) {
  const candidates = ['!', '\u0007', '#', '%', '~', 'Z', '0', 'x'];
  for (const ch of candidates) {
    if (!rangesContain(ranges, ch.codePointAt(0))) return ch;
  }
  return '!';
}

/**
 * Check whether an AST subtree contains an unbounded or large quantifier.
 * @param {object} node
 * @returns {object | null}
 */
function findInnerQuantifier(node) {
  if (!node) return null;
  if (node.type === 'Quantifier') {
    if (node.max === Infinity || node.max - node.min >= 2) return node;
    return findInnerQuantifier(node.atom);
  }
  if (node.type === 'Group') return findInnerQuantifier(node.body);
  if (node.type === 'Sequence') {
    for (const item of node.items) {
      const found = findInnerQuantifier(item);
      if (found) return found;
    }
  }
  if (node.type === 'Alternation') {
    for (const br of node.branches) {
      const found = findInnerQuantifier(br);
      if (found) return found;
    }
  }
  return null;
}

/**
 * Detect whether a node ends with an unbounded quantifier (e.g., `.*`, `a+`).
 * @param {object} node
 * @returns {object | null}
 */
function getTrailingUnboundedQuantifier(node) {
  const u = unwrapGroup(node);
  if (!u) return null;
  if (u.type === 'Quantifier' && u.max === Infinity) return u;
  if (u.type === 'Sequence' && u.items.length > 0) {
    return getTrailingUnboundedQuantifier(u.items[u.items.length - 1]);
  }
  return null;
}

/**
 * Detect whether a node starts with an unbounded quantifier.
 * @param {object} node
 * @returns {object | null}
 */
function getLeadingUnboundedQuantifier(node) {
  const u = unwrapGroup(node);
  if (!u) return null;
  if (u.type === 'Quantifier' && u.max === Infinity) return u;
  if (u.type === 'Sequence' && u.items.length > 0) {
    return getLeadingUnboundedQuantifier(u.items[0]);
  }
  return null;
}

/**
 * Extract a short literal prefix required before the given AST span if any.
 * @param {object} node
 * @returns {string}
 */
function synthesizePrefix(node) {
  if (!node) return '';
  switch (node.type) {
    case 'Literal':
      return node.char;
    case 'CharClass':
    case 'Dot':
      return pickWitnessChar(node.ranges);
    case 'Group':
      return synthesizePrefix(node.body);
    case 'Alternation':
      return node.branches.length > 0 ? synthesizePrefix(node.branches[0]) : '';
    case 'Sequence':
      return node.items.map(synthesizePrefix).join('');
    case 'Quantifier':
      return node.min > 0 ? synthesizePrefix(node.atom).repeat(Math.min(node.min, 3)) : '';
    default:
      return '';
  }
}

/**
 * Analyze a regular expression pattern for ReDoS vulnerabilities.
 *
 * @param {string} pattern
 * @param {string} [flags='']
 * @param {{verifyWitness?: boolean, verifyLength?: number}} [options]
 * @returns {{
 *   pattern: string,
 *   flags: string,
 *   complexity: 'O(n)' | 'O(n^2)' | 'O(n^3)' | 'O(2^n)' | 'NP-complete',
 *   severity: 'safe' | 'low' | 'medium' | 'high' | 'critical',
 *   score: number,
 *   vulnerable: boolean,
 *   findings: Array<{
 *     id: string,
 *     title: string,
 *     severity: string,
 *     complexity: string,
 *     message: string,
 *     start: number,
 *     end: number,
 *     snippet: string,
 *     suggestion: string,
 *     pump: string
 *   }>,
 *   witness: {
 *     string: string,
 *     prefix: string,
 *     pump: string,
 *     repeatCount: number,
 *     suffix: string,
 *     verified: boolean,
 *     backtrackSteps: number | null,
 *     backtrackAborted: boolean
 *   } | null,
 *   suggestions: string[],
 *   warnings: Array<{code: string, message: string, start: number, end: number}>
 * }}
 */
export function analyzeReDoS(pattern, flags = '', options = {}) {
  const parsed = parseRegex(pattern, flags);
  const findings = [];
  const suggestions = new Set();

  let bestPump = null;
  let polyOverlapCount = 0;

  function addFinding(f) {
    findings.push({
      ...f,
      snippet: pattern.slice(f.start, f.end),
    });
    if (f.suggestion) suggestions.add(f.suggestion);
    if (f.pump && (!bestPump || f.complexity === 'O(2^n)')) {
      bestPump = f;
    }
  }

  function walk(node, prefixNodes = []) {
    if (!node) return;

    if (node.type === 'Backreference') {
      addFinding({
        id: 'BACKREFERENCE_NP',
        title: 'Non-regular backreference',
        severity: 'medium',
        complexity: 'NP-complete',
        message: `Backreference ${node.raw} prevents linear-time NFA/DFA compilation and can cause exponential matching in backtracking engines.`,
        start: node.start,
        end: node.end,
        suggestion: 'Avoid backreferences in untrusted-input regexes; validate repeated tokens in application code.',
        pump: '',
      });
    }

    if (node.type === 'Quantifier') {
      const inner = unwrapGroup(node.atom);
      const isOuterUnbounded = node.max === Infinity;
      const isOuterLarge = node.max !== Infinity && node.max >= 10;

      if (isOuterUnbounded || isOuterLarge) {
        // 1. Nested quantifier: e.g. (a+)+, (a*)*, ([a-z]+){1,20}
        // Skip safe delimiter-separated repetitions like (?:-[a-z0-9]+)* where a
        // mandatory prefix/suffix separator is disjoint from the inner loop chars.
        const innerQ = findInnerQuantifier(inner);
        let isSeparatedSafe = false;
        if (inner && inner.type === 'Sequence' && inner.items.length >= 2 && innerQ) {
          const innerQProf = nodeProfile(innerQ.atom);
          const hasDisjointSep = inner.items.some((item) => {
            if (item === innerQ) return false;
            const ip = nodeProfile(item);
            return !ip.nullable && ip.anyChar.length > 0 && !rangesOverlap(ip.anyChar, innerQProf.anyChar);
          });
          if (hasDisjointSep) {
            isSeparatedSafe = true;
          }
        }

        if (innerQ && !(innerQ.max === 1 && innerQ.min === 0) && !isSeparatedSafe) {
          const p = nodeProfile(innerQ.atom);
          const pumpChar = pickWitnessChar(p.first.length ? p.first : p.anyChar) || 'a';
          const rawInner = pattern.slice(inner.start, inner.end);
          addFinding({
            id: 'NESTED_QUANTIFIER',
            title: 'Exponential nested quantifier',
            severity: isOuterUnbounded ? 'critical' : 'high',
            complexity: 'O(2^n)',
            message: `Quantifier "${node.raw}" wraps inner quantified expression "${rawInner}". Ambiguous splits multiply exponentially on near-match inputs.`,
            start: node.start,
            end: node.end,
            suggestion:
              inner.type === 'Quantifier'
                ? `Collapse nested quantifiers: replace ${pattern.slice(node.start, node.end)} with a single quantifier.`
                : 'Remove the redundant inner quantifier or make the group possessive / atomic so it cannot re-split characters.',
            pump: pumpChar,
            prefix: synthesizePrefix({ type: 'Sequence', items: prefixNodes }),
            mismatchRanges: p.anyChar,
          });
        }

        // 2. Overlapping alternation inside quantified group: e.g. (a|aa)+, (\w|\d)+
        if (inner && inner.type === 'Alternation' && inner.branches.length >= 2) {
          let overlapFound = false;
          for (let i = 0; i < inner.branches.length && !overlapFound; i++) {
            const pi = nodeProfile(inner.branches[i]);
            for (let j = i + 1; j < inner.branches.length; j++) {
              const pj = nodeProfile(inner.branches[j]);
              const shared = intersectRanges(pi.first, pj.first);
              if (shared.length > 0 || (pi.nullable && pj.nullable)) {
                const pumpChar = pickWitnessChar(shared) || 'a';
                addFinding({
                  id: 'OVERLAPPING_ALTERNATION',
                  title: 'Exponential overlapping alternation',
                  severity: isOuterUnbounded ? 'critical' : 'high',
                  complexity: 'O(2^n)',
                  message: `Alternation branches "${pattern.slice(inner.branches[i].start, inner.branches[i].end)}" and "${pattern.slice(inner.branches[j].start, inner.branches[j].end)}" inside "${node.raw}" share starting characters, creating exponential path multiplicity.`,
                  start: node.start,
                  end: node.end,
                  suggestion:
                    'Make alternation branches mutually exclusive (disjoint first sets) or factor out the shared prefix.',
                  pump: pumpChar,
                  prefix: synthesizePrefix({ type: 'Sequence', items: prefixNodes }),
                  mismatchRanges: unionRanges(pi.anyChar, pj.anyChar),
                });
                overlapFound = true;
                break;
              }
            }
          }
        }

        // 3. Nullable body inside unbounded quantifier: e.g. (a?)*, (|a)+
        if (isOuterUnbounded && inner) {
          const p = nodeProfile(inner);
          if (p.nullable && inner.type !== 'Anchor') {
            addFinding({
              id: 'NULLABLE_REPETITION',
              title: 'Nullable expression inside unbounded loop',
              severity: 'high',
              complexity: 'O(2^n)',
              message: `Body "${pattern.slice(inner.start, inner.end)}" can match the empty string inside "${node.raw}", causing redundant zero-width backtracking.`,
              start: node.start,
              end: node.end,
              suggestion: 'Ensure the repeated group always consumes at least one character.',
              pump: pickWitnessChar(p.anyChar) || 'a',
              prefix: synthesizePrefix({ type: 'Sequence', items: prefixNodes }),
              mismatchRanges: p.anyChar,
            });
          }
        }
      }

      walk(node.atom, prefixNodes);
      return;
    }

    if (node.type === 'Sequence') {
      // 4. Polynomial adjacent overlapping quantifiers (IDA): e.g. .*.*=, a*a*$, \s+\w*\s+
      for (let i = 0; i < node.items.length - 1; i++) {
        const left = getTrailingUnboundedQuantifier(node.items[i]);
        if (!left) continue;
        const leftProf = nodeProfile(left.atom);
        for (let j = i + 1; j < node.items.length; j++) {
          const right = getLeadingUnboundedQuantifier(node.items[j]);
          if (right) {
            const rightProf = nodeProfile(right.atom);
            const shared = intersectRanges(leftProf.anyChar, rightProf.first);
            if (shared.length > 0) {
              polyOverlapCount++;
              const pumpChar = pickWitnessChar(shared) || 'a';
              addFinding({
                id: 'POLYNOMIAL_OVERLAP',
                title: 'Polynomial overlapping quantifiers',
                severity: polyOverlapCount >= 2 ? 'high' : 'medium',
                complexity: polyOverlapCount >= 2 ? 'O(n^3)' : 'O(n^2)',
                message: `Adjacent unbounded quantifiers "${pattern.slice(left.start, left.end)}" and "${pattern.slice(right.start, right.end)}" overlap on shared characters, enabling quadratic or higher backtracking.`,
                start: left.start,
                end: right.end,
                suggestion:
                  'Disjoint the character classes (e.g., use negated classes like [^=]* instead of .*) or merge identical adjacent loops.',
                pump: pumpChar,
                prefix: synthesizePrefix({ type: 'Sequence', items: prefixNodes.concat(node.items.slice(0, i)) }),
                mismatchRanges: shared,
              });
            }
            break;
          }
          // Stop scanning past mandatory non-nullable items that don't overlap
          const midProf = nodeProfile(node.items[j]);
          if (!midProf.nullable && !rangesOverlap(leftProf.anyChar, midProf.anyChar)) {
            break;
          }
        }
      }

      for (let i = 0; i < node.items.length; i++) {
        walk(node.items[i], prefixNodes.concat(node.items.slice(0, i)));
      }
      return;
    }

    if (node.type === 'Group') {
      walk(node.body, prefixNodes);
      return;
    }

    if (node.type === 'Alternation') {
      for (const br of node.branches) {
        walk(br, prefixNodes);
      }
    }
  }

  walk(parsed.ast, []);

  // Determine overall complexity, severity, and score
  let complexity = 'O(n)';
  let severity = 'safe';
  let score = 0;

  const hasExp = findings.some((f) => f.complexity === 'O(2^n)');
  const hasCubic = findings.some((f) => f.complexity === 'O(n^3)');
  const hasQuad = findings.some((f) => f.complexity === 'O(n^2)');
  const hasBackref = findings.some((f) => f.complexity === 'NP-complete');

  if (hasExp) {
    complexity = 'O(2^n)';
    severity = findings.some((f) => f.severity === 'critical') ? 'critical' : 'high';
    score = findings.some((f) => f.severity === 'critical') ? 95 : 82;
  } else if (hasCubic) {
    complexity = 'O(n^3)';
    severity = 'high';
    score = 72;
  } else if (hasQuad) {
    complexity = 'O(n^2)';
    severity = 'medium';
    score = 54;
  } else if (hasBackref) {
    complexity = 'NP-complete';
    severity = 'medium';
    score = 60;
  }

  if (score > 0 && findings.length > 1) {
    score = Math.min(100, score + (findings.length - 1) * 4);
  }

  // Synthesize minimal attack / witness string
  let witness = null;
  if (bestPump && bestPump.pump) {
    const repeatCount = options.verifyLength ?? (hasExp ? 20 : 40);
    const prefix = bestPump.prefix || '';
    const pump = bestPump.pump;
    const suffix = pickMismatchSuffix(normalizeRanges(bestPump.mismatchRanges || [[0x61, 0x61]]));
    const attackString = prefix + pump.repeat(repeatCount) + suffix;

    let verified = false;
    let backtrackSteps = null;
    let backtrackAborted = false;

    if (options.verifyWitness !== false) {
      try {
        const program = compileBytecode(parsed);
        const res = runBacktrackVM(program, attackString, {
          maxSteps: 100000,
          fullMatch: false,
        });
        backtrackSteps = res.steps;
        backtrackAborted = res.aborted;
        verified = res.aborted || res.steps > attackString.length * 10;
      } catch {
        verified = false;
      }
    }

    witness = {
      string: attackString,
      prefix,
      pump,
      repeatCount,
      suffix,
      verified,
      backtrackSteps,
      backtrackAborted,
    };
  }

  return {
    pattern,
    flags,
    complexity,
    severity,
    score,
    vulnerable: findings.length > 0,
    findings,
    witness,
    suggestions: Array.from(suggestions),
    warnings: parsed.warnings,
  };
}
