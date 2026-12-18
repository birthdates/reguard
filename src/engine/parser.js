/**
 * @fileoverview Recursive-descent regular expression parser producing a richly
 * annotated AST with source spans, capture indices, and non-regular feature flags.
 */

import {
  MAX_CODE_POINT,
  SHORTHANDS,
  caseFoldRanges,
  negateRanges,
  normalizeRanges,
} from './charclass.js';

export class RegexSyntaxError extends Error {
  /**
   * @param {string} message
   * @param {number} position
   * @param {string} pattern
   */
  constructor(message, position, pattern) {
    super(`${message} (at index ${position})`);
    this.name = 'RegexSyntaxError';
    this.position = position;
    this.pattern = pattern;
  }
}

/**
 * Parse a regular expression pattern string into an AST.
 *
 * Supported constructs:
 * - Literals & escapes (\n, \r, \t, \f, \v, \0, \xHH, \uHHHH, \u{H...})
 * - Shorthand classes (\d, \D, \w, \W, \s, \S)
 * - Character classes ([abc], [a-z], [^0-9], nested escapes)
 * - Wildcard dot (.) respecting `s` (dotAll) flag
 * - Anchors (^, $, \b, \B)
 * - Quantifiers (*, +, ?, {m}, {m,}, {m,n}) greedy and lazy (*?, +?, etc.)
 * - Alternation (|) and grouping ((...), (?:...), (?<name>...))
 * - Lookahead/lookbehind & backreferences parsed and surfaced as warnings
 *
 * @param {string} pattern
 * @param {string} [flags='']
 * @returns {{
 *   pattern: string,
 *   flags: string,
 *   ast: object,
 *   groupCount: number,
 *   warnings: Array<{code: string, message: string, start: number, end: number}>,
 *   features: {hasBackreference: boolean, hasLookaround: boolean, hasAnchors: boolean, isRegular: boolean}
 * }}
 */
export function parseRegex(pattern, flags = '') {
  if (typeof pattern !== 'string') {
    throw new RegexSyntaxError('Pattern must be a string', 0, String(pattern));
  }

  const ignoreCase = flags.includes('i');
  const dotAll = flags.includes('s');
  const multiline = flags.includes('m');

  let pos = 0;
  let groupCount = 0;
  const warnings = [];
  const features = {
    hasBackreference: false,
    hasLookaround: false,
    hasAnchors: false,
    isRegular: true,
  };

  const peek = () => (pos < pattern.length ? pattern[pos] : null);
  const advance = () => pattern[pos++];

  function parseAlternation() {
    const start = pos;
    const branches = [parseSequence()];
    while (peek() === '|') {
      advance();
      branches.push(parseSequence());
    }
    if (branches.length === 1) return branches[0];
    return {
      type: 'Alternation',
      branches,
      start,
      end: pos,
    };
  }

  function parseSequence() {
    const start = pos;
    const items = [];
    while (pos < pattern.length) {
      const ch = peek();
      if (ch === ')' || ch === '|') break;
      const item = parseQuantified();
      items.push(item);
    }
    if (items.length === 0) {
      return { type: 'Empty', start, end: pos };
    }
    if (items.length === 1) return items[0];
    return {
      type: 'Sequence',
      items,
      start,
      end: pos,
    };
  }

  function parseQuantified() {
    const atom = parseAtom();
    const qStart = pos;
    const ch = peek();
    let min = null;
    let max = null;
    let raw = '';

    if (ch === '*') {
      advance();
      min = 0;
      max = Infinity;
      raw = '*';
    } else if (ch === '+') {
      advance();
      min = 1;
      max = Infinity;
      raw = '+';
    } else if (ch === '?') {
      advance();
      min = 0;
      max = 1;
      raw = '?';
    } else if (ch === '{') {
      const parsed = tryParseBraceQuantifier();
      if (parsed) {
        min = parsed.min;
        max = parsed.max;
        raw = parsed.raw;
      }
    }

    if (min === null) return atom;

    let greedy = true;
    if (peek() === '?') {
      advance();
      greedy = false;
      raw += '?';
    }

    if (atom.type === 'Anchor' || atom.type === 'Empty') {
      warnings.push({
        code: 'QUANTIFIED_ASSERTION',
        message: `Quantifier "${raw}" applied to zero-width atom is redundant or suspicious`,
        start: atom.start,
        end: pos,
      });
    }

    return {
      type: 'Quantifier',
      atom,
      min,
      max,
      greedy,
      raw,
      start: atom.start,
      end: pos,
      quantifierStart: qStart,
    };
  }

  function tryParseBraceQuantifier() {
    const save = pos;
    advance(); // '{'
    const minStr = readDigits();
    if (minStr.length === 0) {
      pos = save;
      return null;
    }
    const min = Number(minStr);
    let max = min;
    if (peek() === ',') {
      advance();
      const maxStr = readDigits();
      max = maxStr.length === 0 ? Infinity : Number(maxStr);
    }
    if (peek() !== '}') {
      pos = save;
      return null;
    }
    advance(); // '}'
    if (max < min) {
      throw new RegexSyntaxError(
        `Quantifier out of order: {${min},${max}}`,
        save,
        pattern,
      );
    }
    if (min > 1000 || (max !== Infinity && max > 1000)) {
      warnings.push({
        code: 'LARGE_QUANTIFIER',
        message: `Large finite quantifier {${min},${max === Infinity ? '' : max}} can inflate automaton state counts`,
        start: save,
        end: pos,
      });
    }
    return { min, max, raw: pattern.slice(save, pos) };
  }

  function readDigits() {
    const start = pos;
    while (pos < pattern.length && pattern[pos] >= '0' && pattern[pos] <= '9') {
      pos++;
    }
    return pattern.slice(start, pos);
  }

  function parseAtom() {
    const start = pos;
    const ch = peek();
    if (ch === null) {
      throw new RegexSyntaxError('Unexpected end of pattern', pos, pattern);
    }
    if (ch === '*' || ch === '+' || ch === '?') {
      throw new RegexSyntaxError(`Nothing to repeat before "${ch}"`, pos, pattern);
    }
    if (ch === '^') {
      advance();
      features.hasAnchors = true;
      return { type: 'Anchor', kind: multiline ? 'LINE_START' : 'START', raw: '^', start, end: pos };
    }
    if (ch === '$') {
      advance();
      features.hasAnchors = true;
      return { type: 'Anchor', kind: multiline ? 'LINE_END' : 'END', raw: '$', start, end: pos };
    }
    if (ch === '.') {
      advance();
      const ranges = dotAll
        ? [[0, MAX_CODE_POINT]]
        : negateRanges([[0x0a, 0x0a], [0x0d, 0x0d]], MAX_CODE_POINT);
      return { type: 'Dot', ranges, raw: '.', start, end: pos };
    }
    if (ch === '(') {
      return parseGroup();
    }
    if (ch === ')') {
      throw new RegexSyntaxError('Unmatched closing parenthesis ")"', pos, pattern);
    }
    if (ch === '[') {
      return parseCharClass();
    }
    if (ch === '\\') {
      return parseEscape();
    }
    advance();
    const cp = ch.codePointAt(0);
    const ranges = ignoreCase ? caseFoldRanges([[cp, cp]]) : [[cp, cp]];
    return { type: 'Literal', char: ch, codePoint: cp, ranges, start, end: pos };
  }

  function parseGroup() {
    const start = pos;
    advance(); // '('
    let capturing = true;
    let groupIndex = null;
    let name = null;
    let lookaround = null;

    if (peek() === '?') {
      advance();
      const tag = peek();
      if (tag === ':') {
        advance();
        capturing = false;
      } else if (tag === '=') {
        advance();
        capturing = false;
        lookaround = 'POS_LOOKAHEAD';
        features.hasLookaround = true;
        features.isRegular = false;
      } else if (tag === '!') {
        advance();
        capturing = false;
        lookaround = 'NEG_LOOKAHEAD';
        features.hasLookaround = true;
        features.isRegular = false;
      } else if (tag === '<') {
        advance();
        const next = peek();
        if (next === '=' || next === '!') {
          advance();
          capturing = false;
          lookaround = next === '=' ? 'POS_LOOKBEHIND' : 'NEG_LOOKBEHIND';
          features.hasLookaround = true;
          features.isRegular = false;
        } else {
          const nameStart = pos;
          while (pos < pattern.length && pattern[pos] !== '>') pos++;
          if (peek() !== '>') {
            throw new RegexSyntaxError('Unterminated named capture group', nameStart, pattern);
          }
          name = pattern.slice(nameStart, pos);
          advance(); // '>'
          capturing = true;
        }
      } else {
        throw new RegexSyntaxError(`Unsupported group modifier "(?${tag ?? ''}"`, start, pattern);
      }
    }

    if (capturing) {
      groupIndex = ++groupCount;
    }

    const body = parseAlternation();
    if (peek() !== ')') {
      throw new RegexSyntaxError('Unterminated group "("', start, pattern);
    }
    advance(); // ')'

    if (lookaround) {
      warnings.push({
        code: 'LOOKAROUND',
        message: `Lookaround (${lookaround}) is approximated during DFA/equivalence checks`,
        start,
        end: pos,
      });
      return {
        type: 'Lookaround',
        kind: lookaround,
        body,
        start,
        end: pos,
      };
    }

    return {
      type: 'Group',
      capturing,
      index: groupIndex,
      name,
      body,
      start,
      end: pos,
    };
  }

  function parseCharClass() {
    const start = pos;
    advance(); // '['
    let negated = false;
    if (peek() === '^') {
      advance();
      negated = true;
    }
    const rawRanges = [];
    let closed = false;

    while (pos < pattern.length) {
      if (peek() === ']' && (rawRanges.length > 0 || pos > start + (negated ? 2 : 1))) {
        advance();
        closed = true;
        break;
      }
      const first = parseClassItem();
      if (
        first.single &&
        peek() === '-' &&
        pos + 1 < pattern.length &&
        pattern[pos + 1] !== ']'
      ) {
        advance(); // '-'
        const second = parseClassItem();
        if (!second.single) {
          rawRanges.push([first.codePoint, first.codePoint]);
          rawRanges.push([0x2d, 0x2d]);
          rawRanges.push(...second.ranges);
        } else {
          if (second.codePoint < first.codePoint) {
            throw new RegexSyntaxError(
              `Range out of order in character class: ${String.fromCodePoint(first.codePoint)}-${String.fromCodePoint(second.codePoint)}`,
              start,
              pattern,
            );
          }
          rawRanges.push([first.codePoint, second.codePoint]);
        }
      } else {
        rawRanges.push(...first.ranges);
      }
    }

    if (!closed) {
      throw new RegexSyntaxError('Unterminated character class "["', start, pattern);
    }

    let ranges = normalizeRanges(rawRanges);
    if (ignoreCase) ranges = caseFoldRanges(ranges);
    if (negated) ranges = negateRanges(ranges, MAX_CODE_POINT);

    return {
      type: 'CharClass',
      negated,
      ranges,
      raw: pattern.slice(start, pos),
      start,
      end: pos,
    };
  }

  function parseClassItem() {
    const ch = peek();
    if (ch === '\\') {
      const esc = parseEscape(true);
      if (esc.type === 'Literal') {
        return { single: true, codePoint: esc.codePoint, ranges: esc.ranges };
      }
      return { single: false, ranges: esc.ranges };
    }
    advance();
    const cp = ch.codePointAt(0);
    return { single: true, codePoint: cp, ranges: [[cp, cp]] };
  }

  function parseEscape(inClass = false) {
    const start = pos;
    advance(); // '\\'
    const ch = peek();
    if (ch === null) {
      throw new RegexSyntaxError('Trailing backslash in pattern', start, pattern);
    }
    advance();

    // Word boundary anchors outside character class
    if (!inClass && (ch === 'b' || ch === 'B')) {
      features.hasAnchors = true;
      return {
        type: 'Anchor',
        kind: ch === 'b' ? 'WORD_BOUNDARY' : 'NON_WORD_BOUNDARY',
        raw: `\\${ch}`,
        start,
        end: pos,
      };
    }

    // Backreferences outside character class
    if (!inClass && ch >= '1' && ch <= '9') {
      features.hasBackreference = true;
      features.isRegular = false;
      const idx = Number(ch);
      warnings.push({
        code: 'BACKREFERENCE',
        message: `Backreference \\${idx} makes the language non-regular (worst-case NP-complete matching)`,
        start,
        end: pos,
      });
      return {
        type: 'Backreference',
        index: idx,
        raw: `\\${ch}`,
        start,
        end: pos,
      };
    }

    // Shorthand classes
    if (ch === 'd' || ch === 'D' || ch === 'w' || ch === 'W' || ch === 's' || ch === 'S') {
      const base = SHORTHANDS[ch.toLowerCase()];
      const isNeg = ch === ch.toUpperCase();
      const ranges = isNeg ? negateRanges(base, MAX_CODE_POINT) : base.map((r) => r.slice());
      return {
        type: 'CharClass',
        negated: isNeg,
        shorthand: ch,
        ranges,
        raw: `\\${ch}`,
        start,
        end: pos,
      };
    }

    // Control & hex/unicode escapes
    const simpleMap = {
      n: 0x0a,
      r: 0x0d,
      t: 0x09,
      f: 0x0c,
      v: 0x0b,
      '0': 0x00,
    };
    if (Object.prototype.hasOwnProperty.call(simpleMap, ch)) {
      const cp = simpleMap[ch];
      return {
        type: 'Literal',
        char: String.fromCodePoint(cp),
        codePoint: cp,
        ranges: [[cp, cp]],
        raw: `\\${ch}`,
        start,
        end: pos,
      };
    }

    if (ch === 'x') {
      const hex = pattern.slice(pos, pos + 2);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        pos += 2;
        const cp = parseInt(hex, 16);
        const ranges = ignoreCase ? caseFoldRanges([[cp, cp]]) : [[cp, cp]];
        return {
          type: 'Literal',
          char: String.fromCodePoint(cp),
          codePoint: cp,
          ranges,
          raw: `\\x${hex}`,
          start,
          end: pos,
        };
      }
    }

    if (ch === 'u') {
      if (peek() === '{') {
        const endBrace = pattern.indexOf('}', pos + 1);
        if (endBrace !== -1) {
          const hex = pattern.slice(pos + 1, endBrace);
          if (/^[0-9a-fA-F]+$/.test(hex)) {
            const cp = parseInt(hex, 16);
            if (cp <= MAX_CODE_POINT) {
              pos = endBrace + 1;
              const ranges = ignoreCase ? caseFoldRanges([[cp, cp]]) : [[cp, cp]];
              return {
                type: 'Literal',
                char: String.fromCodePoint(cp),
                codePoint: cp,
                ranges,
                raw: `\\u{${hex}}`,
                start,
                end: pos,
              };
            }
          }
        }
      } else {
        const hex = pattern.slice(pos, pos + 4);
        if (/^[0-9a-fA-F]{4}$/.test(hex)) {
          pos += 4;
          const cp = parseInt(hex, 16);
          const ranges = ignoreCase ? caseFoldRanges([[cp, cp]]) : [[cp, cp]];
          return {
            type: 'Literal',
            char: String.fromCodePoint(cp),
            codePoint: cp,
            ranges,
            raw: `\\u${hex}`,
            start,
            end: pos,
          };
        }
      }
    }

    // Escaped literal character
    const cp = ch.codePointAt(0);
    const ranges = ignoreCase ? caseFoldRanges([[cp, cp]]) : [[cp, cp]];
    return {
      type: 'Literal',
      char: ch,
      codePoint: cp,
      ranges,
      raw: `\\${ch}`,
      start,
      end: pos,
    };
  }

  const ast = parseAlternation();
  if (pos < pattern.length) {
    throw new RegexSyntaxError(`Unexpected token "${pattern[pos]}"`, pos, pattern);
  }

  return {
    pattern,
    flags,
    ast,
    groupCount,
    warnings,
    features,
  };
}
