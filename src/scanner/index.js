/**
 * @fileoverview Multi-language regex extractor and batch ReDoS scanner.
 * Supports JavaScript/TypeScript (`new RegExp(...)` and regex literals),
 * Python (`re.compile/match/search/findall/sub`), and Go (`regexp.Compile`).
 */

import fs from 'node:fs';
import path from 'node:path';
import { analyzeReDoS } from '../engine/redos.js';

const DEFAULT_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.mts',
  '.cts',
  '.jsx',
  '.tsx',
  '.py',
  '.go',
]);

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.next', '__pycache__']);

function lineAndCol(source, index) {
  let line = 1;
  let col = 1;
  for (let i = 0; i < index && i < source.length; i++) {
    if (source[i] === '\n') {
      line++;
      col = 1;
    } else {
      col++;
    }
  }
  return { line, column: col };
}

function unescapeStringLiteral(raw) {
  return raw
    .replace(/\\\\/g, '\\')
    .replace(/\\'/g, "'")
    .replace(/\\"/g, '"');
}

/**
 * Extract regular expressions from source code text.
 * @param {string} source
 * @param {string} [filename='snippet.js']
 * @returns {Array<{pattern: string, flags: string, line: number, column: number, kind: string, file: string}>}
 */
export function extractRegexes(source, filename = 'snippet.js') {
  const ext = path.extname(filename).toLowerCase();
  const results = [];
  const seen = new Set();

  const record = (pattern, flags, index, kind) => {
    if (!pattern || pattern.length < 2) return;
    const { line, column } = lineAndCol(source, index);
    const key = `${line}:${column}:${pattern}`;
    if (seen.has(key)) return;
    seen.add(key);
    results.push({ pattern, flags: flags || '', line, column, kind, file: filename });
  };

  // Python re.* calls
  if (ext === '.py' || ext === '') {
    const pyRe = /\bre\.(?:compile|match|search|fullmatch|findall|finditer|sub|split)\(\s*(r?)(['"])((?:\\.|(?!\2)[^\\\n])+)\2/g;
    let m;
    while ((m = pyRe.exec(source)) !== null) {
      const isRaw = m[1] === 'r';
      const pat = isRaw ? m[3] : unescapeStringLiteral(m[3]);
      record(pat, '', m.index, 'python-re');
    }
  }

  // Go regexp.Compile / MustCompile
  if (ext === '.go') {
    const goRe = /\bregexp\.(?:Compile|MustCompile)(?:POSIX)?\(\s*([`"])((?:\\.|(?!\1)[^\\\n])+)\1/g;
    let m;
    while ((m = goRe.exec(source)) !== null) {
      const pat = m[1] === '`' ? m[2] : unescapeStringLiteral(m[2]);
      record(pat, '', m.index, 'go-regexp');
    }
  }

  // JS/TS new RegExp("...", "flags")
  if (ext !== '.py' && ext !== '.go') {
    const ctorRe = /\bnew\s+RegExp\(\s*(['"])((?:\\.|(?!\1)[^\\\n])+)\1(?:\s*,\s*(['"])([dgimsuvy]*)\3)?/g;
    let m;
    while ((m = ctorRe.exec(source)) !== null) {
      record(unescapeStringLiteral(m[2]), m[4] || '', m.index, 'new-RegExp');
    }

    // JS/TS regex literals /.../flags — skip comments and strings using a lightweight lexer
    let i = 0;
    let lastSigChar = ';';
    let lastWord = '';
    const n = source.length;
    const regexPrefixWords = new Set(['return', 'case', 'in', 'of', 'typeof', 'void', 'delete', 'throw', 'else', 'await', 'yield']);

    while (i < n) {
      const ch = source[i];
      const next = source[i + 1];

      // Line comment
      if (ch === '/' && next === '/') {
        i += 2;
        while (i < n && source[i] !== '\n') i++;
        continue;
      }
      // Block comment
      if (ch === '/' && next === '*') {
        i += 2;
        while (i < n && !(source[i] === '*' && source[i + 1] === '/')) i++;
        i += 2;
        continue;
      }
      // String literals
      if (ch === "'" || ch === '"' || ch === '`') {
        const quote = ch;
        i++;
        while (i < n) {
          if (source[i] === '\\') {
            i += 2;
            continue;
          }
          if (source[i] === quote) {
            i++;
            break;
          }
          i++;
        }
        lastSigChar = '"';
        lastWord = '';
        continue;
      }

      // Potential regex literal
      if (ch === '/') {
        const canStartRegex =
          '=(!&|?:;,([{^~+-*%<>'.includes(lastSigChar) || regexPrefixWords.has(lastWord);
        if (canStartRegex) {
          const start = i;
          i++;
          let inClass = false;
          let closed = false;
          while (i < n) {
            const c = source[i];
            if (c === '\n') break;
            if (c === '\\') {
              i += 2;
              continue;
            }
            if (c === '[') inClass = true;
            else if (c === ']') inClass = false;
            else if (c === '/' && !inClass) {
              closed = true;
              break;
            }
            i++;
          }
          if (closed) {
            const pattern = source.slice(start + 1, i);
            i++; // closing '/'
            let flags = '';
            while (i < n && /[dgimsuvy]/.test(source[i])) {
              flags += source[i++];
            }
            // Only record patterns that contain at least one regex metacharacter or escape
            if (/[*+?^$|()[\]{}\\]/.test(pattern)) {
              record(pattern, flags, start, 'regex-literal');
            }
            lastSigChar = '/';
            lastWord = '';
            continue;
          } else {
            i = start + 1;
          }
        }
      }

      if (/[a-zA-Z_$]/.test(ch)) {
        const ws = i;
        while (i < n && /[a-zA-Z0-9_$]/.test(source[i])) i++;
        lastWord = source.slice(ws, i);
        lastSigChar = 'a';
        continue;
      }
      if (!/\s/.test(ch)) {
        lastSigChar = ch;
        lastWord = '';
      }
      i++;
    }
  }

  results.sort((a, b) => a.line - b.line || a.column - b.column);
  return results;
}

/**
 * Scan source text directly and return analyzed ReDoS findings.
 * @param {string} source
 * @param {string} [filename='snippet.js']
 */
export function scanSource(source, filename = 'snippet.js') {
  const extracted = extractRegexes(source, filename);
  const results = [];
  for (const item of extracted) {
    try {
      const analysis = analyzeReDoS(item.pattern, item.flags, { verifyWitness: true });
      results.push({
        ...item,
        analysis,
      });
    } catch {
      // Skip malformed / dynamic snippets gracefully
    }
  }
  results.sort((a, b) => a.line - b.line || a.column - b.column);
  return results;
}

/**
 * Recursively collect files to scan from a file or directory path.
 * @param {string} targetPath
 * @returns {string[]}
 */
export function collectFiles(targetPath) {
  const stat = fs.statSync(targetPath);
  if (stat.isFile()) return [targetPath];

  const files = [];
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (DEFAULT_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
        files.push(full);
      }
    }
  }
  walk(targetPath);
  return files.sort();
}

/**
 * Scan a file or directory recursively for ReDoS vulnerabilities.
 * @param {string} targetPath
 * @returns {{
 *   target: string,
 *   filesScanned: number,
 *   patternsScanned: number,
 *   vulnerableCount: number,
 *   items: Array<object>
 * }}
 */
export function scanPath(targetPath) {
  const files = collectFiles(targetPath);
  const items = [];
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf8');
    const rel = path.relative(process.cwd(), file) || file;
    const found = scanSource(content, rel);
    items.push(...found);
  }
  const vulnerableCount = items.filter((it) => it.analysis.vulnerable).length;
  return {
    target: targetPath,
    filesScanned: files.length,
    patternsScanned: items.length,
    vulnerableCount,
    items,
  };
}
