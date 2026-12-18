import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeReDoS, compileBytecode, parseRegex, runBacktrackVM, runPikeVM } from '../src/engine/index.js';

describe('ReDoS static analyzer', () => {
  it('detects exponential nested quantifiers and synthesizes a verified witness', () => {
    const res = analyzeReDoS('(a+)+$');
    assert.equal(res.vulnerable, true);
    assert.equal(res.complexity, 'O(2^n)');
    assert.equal(res.severity, 'critical');
    assert.ok(res.score >= 90);
    assert.ok(res.witness);
    assert.equal(res.witness.verified, true);
    assert.equal(res.witness.backtrackAborted, true);
    assert.ok(res.suggestions.length > 0);
  });

  it('detects overlapping alternation inside quantified groups', () => {
    const res = analyzeReDoS('(a|aa)+$');
    assert.equal(res.vulnerable, true);
    assert.equal(res.complexity, 'O(2^n)');
    assert.ok(res.findings.some((f) => f.id === 'OVERLAPPING_ALTERNATION'));
  });

  it('detects polynomial overlapping adjacent quantifiers', () => {
    const res = analyzeReDoS('^.*.*=$');
    assert.equal(res.vulnerable, true);
    assert.equal(res.complexity, 'O(n^2)');
    assert.equal(res.severity, 'medium');
    assert.ok(res.findings.some((f) => f.id === 'POLYNOMIAL_OVERLAP'));
  });

  it('detects nullable repetition inside unbounded quantifier', () => {
    const res = analyzeReDoS('^(a?)*$');
    assert.equal(res.vulnerable, true);
    assert.equal(res.complexity, 'O(2^n)');
  });

  it('flags backreferences as NP-complete risk', () => {
    const res = analyzeReDoS('(\\w+)=\\1');
    assert.equal(res.vulnerable, true);
    assert.equal(res.complexity, 'NP-complete');
  });

  it('classifies well-engineered linear regexes as safe', () => {
    const safePatterns = [
      '^[a-z0-9]+(?:-[a-z0-9]+)*$',
      '^\\d{4}-\\d{2}-\\d{2}$',
      '^[a-zA-Z0-9._-]+@[a-zA-Z0-9-]+(?:\\.[a-zA-Z0-9-]+)*$',
      '^(?:foo|bar|qux)+$',
    ];
    for (const pat of safePatterns) {
      const res = analyzeReDoS(pat);
      assert.equal(res.vulnerable, false, `Expected safe for /${pat}/`);
      assert.equal(res.complexity, 'O(n)');
      assert.equal(res.severity, 'safe');
    }
  });

  it('demonstrates exponential blowup in backtrack VM while Pike VM stays linear', () => {
    const prog = compileBytecode(parseRegex('(a+)+$'));
    const input = 'a'.repeat(16) + '!';
    const bt = runBacktrackVM(prog, input, { maxSteps: 100000 });
    const pike = runPikeVM(prog, input);
    assert.equal(bt.aborted, true);
    assert.equal(pike.matched, false);
    assert.ok(pike.steps < 1000, `Expected linear Pike steps, got ${pike.steps}`);
  });
});
