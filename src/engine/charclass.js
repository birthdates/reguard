/**
 * @fileoverview Disjoint sorted Unicode/ASCII code-point interval sets and
 * minterm alphabet partitioning for automata construction and ReDoS analysis.
 */

export const MAX_CODE_POINT = 0x10ffff;
export const PRINTABLE_MIN = 0x20;
export const PRINTABLE_MAX = 0x7e;

/**
 * Normalize a list of inclusive [lo, hi] ranges into sorted, disjoint,
 * merged intervals.
 * @param {Array<[number, number]>} ranges
 * @returns {Array<[number, number]>}
 */
export function normalizeRanges(ranges) {
  if (!ranges || ranges.length === 0) return [];
  const valid = [];
  for (const [lo, hi] of ranges) {
    const a = Math.max(0, Math.min(lo, hi));
    const b = Math.min(MAX_CODE_POINT, Math.max(lo, hi));
    if (a <= b) valid.push([a, b]);
  }
  if (valid.length === 0) return [];
  valid.sort((x, y) => x[0] - y[0] || x[1] - y[1]);
  const out = [valid[0].slice()];
  for (let i = 1; i < valid.length; i++) {
    const prev = out[out.length - 1];
    const curr = valid[i];
    if (curr[0] <= prev[1] + 1) {
      if (curr[1] > prev[1]) prev[1] = curr[1];
    } else {
      out.push(curr.slice());
    }
  }
  return out;
}

/**
 * Negate a normalized interval set over [0, maxCode].
 * @param {Array<[number, number]>} ranges
 * @param {number} [maxCode=MAX_CODE_POINT]
 * @returns {Array<[number, number]>}
 */
export function negateRanges(ranges, maxCode = MAX_CODE_POINT) {
  const norm = normalizeRanges(ranges);
  if (norm.length === 0) return [[0, maxCode]];
  const out = [];
  let cursor = 0;
  for (const [lo, hi] of norm) {
    if (lo > maxCode) break;
    if (cursor < lo) out.push([cursor, Math.min(lo - 1, maxCode)]);
    cursor = hi + 1;
  }
  if (cursor <= maxCode) out.push([cursor, maxCode]);
  return out;
}

/**
 * Union of two interval sets.
 * @param {Array<[number, number]>} a
 * @param {Array<[number, number]>} b
 * @returns {Array<[number, number]>}
 */
export function unionRanges(a, b) {
  return normalizeRanges([...a, ...b]);
}

/**
 * Intersection of two interval sets.
 * @param {Array<[number, number]>} a
 * @param {Array<[number, number]>} b
 * @returns {Array<[number, number]>}
 */
export function intersectRanges(a, b) {
  const na = normalizeRanges(a);
  const nb = normalizeRanges(b);
  const out = [];
  let i = 0;
  let j = 0;
  while (i < na.length && j < nb.length) {
    const lo = Math.max(na[i][0], nb[j][0]);
    const hi = Math.min(na[i][1], nb[j][1]);
    if (lo <= hi) out.push([lo, hi]);
    if (na[i][1] < nb[j][1]) i++;
    else j++;
  }
  return out;
}

/**
 * Check whether two interval sets share at least one code point.
 * @param {Array<[number, number]>} a
 * @param {Array<[number, number]>} b
 * @returns {boolean}
 */
export function rangesOverlap(a, b) {
  return intersectRanges(a, b).length > 0;
}

/**
 * Check if a code point belongs to an interval set.
 * @param {Array<[number, number]>} ranges
 * @param {number} cp
 * @returns {boolean}
 */
export function rangesContain(ranges, cp) {
  let lo = 0;
  let hi = ranges.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const [a, b] = ranges[mid];
    if (cp < a) hi = mid - 1;
    else if (cp > b) lo = mid + 1;
    else return true;
  }
  return false;
}

/**
 * Pick a human-readable representative character from an interval set.
 * Prefers lowercase letters, digits, common symbols, then any printable ASCII.
 * @param {Array<[number, number]>} ranges
 * @returns {string}
 */
export function pickWitnessChar(ranges) {
  const norm = normalizeRanges(ranges);
  if (norm.length === 0) return '';
  const preferences = [
    [0x61, 0x7a], // a-z
    [0x30, 0x39], // 0-9
    [0x41, 0x5a], // A-Z
    [0x20, 0x20], // space
    [0x5f, 0x5f], // _
    [0x2d, 0x2d], // -
    [0x2e, 0x2e], // .
    [0x21, 0x7e], // printable ASCII
  ];
  for (const [plo, phi] of preferences) {
    const hit = intersectRanges(norm, [[plo, phi]]);
    if (hit.length > 0) return String.fromCodePoint(hit[0][0]);
  }
  const first = norm[0][0];
  return first <= 0x10ffff ? String.fromCodePoint(first) : 'a';
}

/**
 * Expand an interval set to include ASCII case-folding variants.
 * @param {Array<[number, number]>} ranges
 * @returns {Array<[number, number]>}
 */
export function caseFoldRanges(ranges) {
  const extra = [];
  for (const [lo, hi] of ranges) {
    // Upper A-Z -> lower a-z
    const uLo = Math.max(lo, 0x41);
    const uHi = Math.min(hi, 0x5a);
    if (uLo <= uHi) extra.push([uLo + 32, uHi + 32]);
    // Lower a-z -> upper A-Z
    const lLo = Math.max(lo, 0x61);
    const lHi = Math.min(hi, 0x7a);
    if (lLo <= lHi) extra.push([lLo - 32, lHi - 32]);
  }
  return normalizeRanges([...ranges, ...extra]);
}

/**
 * Standard shorthand character classes.
 */
export const SHORTHANDS = {
  d: normalizeRanges([[0x30, 0x39]]),
  w: normalizeRanges([
    [0x30, 0x39],
    [0x41, 0x5a],
    [0x5f, 0x5f],
    [0x61, 0x7a],
  ]),
  s: normalizeRanges([
    [0x09, 0x0d],
    [0x20, 0x20],
    [0x00a0, 0x00a0],
  ]),
};

/**
 * Compute disjoint minterm partitions covering [0, maxCode] from a list of
 * character interval sets. Every symbol inside a single minterm behaves
 * identically across all transitions of the automaton.
 *
 * @param {Array<Array<[number, number]>>} rangeSets
 * @param {number} [maxCode=0xff]
 * @returns {Array<Array<[number, number]>>}
 */
export function buildMinterms(rangeSets, maxCode = 0xff) {
  const boundaries = new Set([0, maxCode + 1]);
  for (const rs of rangeSets) {
    for (const [lo, hi] of normalizeRanges(rs)) {
      if (lo > maxCode) continue;
      boundaries.add(lo);
      boundaries.add(Math.min(hi, maxCode) + 1);
    }
  }
  const sorted = Array.from(boundaries).sort((a, b) => a - b);
  const elementary = [];
  for (let i = 0; i < sorted.length - 1; i++) {
    const lo = sorted[i];
    const hi = sorted[i + 1] - 1;
    if (lo <= hi) elementary.push([lo, hi]);
  }

  // Group elementary segments with identical membership bitmask signatures
  const groups = new Map();
  for (const seg of elementary) {
    const mid = seg[0];
    let sig = '';
    for (let k = 0; k < rangeSets.length; k++) {
      sig += rangesContain(rangeSets[k], mid) ? '1' : '0';
    }
    if (!groups.has(sig)) groups.set(sig, []);
    groups.get(sig).push(seg);
  }

  return Array.from(groups.values()).map((segs) => normalizeRanges(segs));
}

/**
 * Format a single code point safely for labels and logs.
 * @param {number} cp
 * @returns {string}
 */
export function formatCodePoint(cp) {
  if (cp === 0x09) return '\\t';
  if (cp === 0x0a) return '\\n';
  if (cp === 0x0d) return '\\r';
  if (cp === 0x0c) return '\\f';
  if (cp === 0x0b) return '\\v';
  if (cp === 0x20) return 'SP';
  if (cp >= 0x21 && cp <= 0x7e) return String.fromCodePoint(cp);
  if (cp <= 0xff) return `\\x${cp.toString(16).padStart(2, '0')}`;
  return `\\u${cp.toString(16).padStart(4, '0')}`;
}

/**
 * Format an interval set compactly for graph edges and tables.
 * @param {Array<[number, number]>} ranges
 * @param {number} [maxLen=24]
 * @returns {string}
 */
export function formatRanges(ranges, maxLen = 24) {
  const norm = normalizeRanges(ranges);
  if (norm.length === 0) return '∅';
  if (norm.length === 1 && norm[0][0] === norm[0][1]) {
    return formatCodePoint(norm[0][0]);
  }
  const eq = (a, b) =>
    a.length === b.length && a.every((r, i) => r[0] === b[i][0] && r[1] === b[i][1]);

  if (eq(norm, SHORTHANDS.d)) return '\\d';
  if (eq(norm, SHORTHANDS.w)) return '\\w';
  if (eq(norm, SHORTHANDS.s)) return '\\s';

  // Detect "any except newline"
  const dotAscii = negateRanges([[0x0a, 0x0a]], 0xff);
  const dotFull = negateRanges([[0x0a, 0x0a]], MAX_CODE_POINT);
  if (eq(norm, dotAscii) || eq(norm, dotFull)) return '.';

  const parts = norm.map(([lo, hi]) => {
    if (lo === hi) return formatCodePoint(lo);
    if (hi === lo + 1) return `${formatCodePoint(lo)}${formatCodePoint(hi)}`;
    return `${formatCodePoint(lo)}-${formatCodePoint(hi)}`;
  });
  const label = `[${parts.join('')}]`;
  if (label.length <= maxLen) return label;
  return `${label.slice(0, maxLen - 1)}…`;
}

/**
 * Escape a string for safe display in terminals/HTML/logs.
 * @param {string} str
 * @returns {string}
 */
export function escapeDisplayString(str) {
  let out = '';
  for (const ch of str) {
    const cp = ch.codePointAt(0);
    if (cp === 0x0a) out += '\\n';
    else if (cp === 0x0d) out += '\\r';
    else if (cp === 0x09) out += '\\t';
    else if (cp >= 0x20 && cp <= 0x7e) out += ch;
    else if (cp <= 0xff) out += `\\x${cp.toString(16).padStart(2, '0')}`;
    else out += `\\u${cp.toString(16).padStart(4, '0')}`;
  }
  return out;
}
