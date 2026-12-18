import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildDFA,
  buildMinterms,
  buildNFA,
  checkEquivalence,
  compileBytecode,
  dfaToDot,
  disassembleBytecode,
  epsilonClosure,
  minimizeDFA,
  nfaToDot,
  parseRegex,
  RegexSyntaxError,
  runBacktrackVM,
  runPikeVM,
} from '../src/engine/index.js';
import {
  caseFoldRanges,
  intersectRanges,
  negateRanges,
  normalizeRanges,
  rangesContain,
} from '../src/engine/charclass.js';

describe('charclass interval operations', () => {
  it('merges overlapping and adjacent ranges', () => {
    assert.deepEqual(normalizeRanges([[5, 8], [1, 4], [10, 12], [11, 15]]), [
      [1, 8],
      [10, 15],
    ]);
  });

  it('computes negation, intersection, and membership', () => {
    const digits = [[0x30, 0x39]];
    const notDigits = negateRanges(digits, 0xff);
    assert.equal(rangesContain(digits, 0x35), true);
    assert.equal(rangesContain(digits, 0x41), false);
    assert.equal(rangesContain(notDigits, 0x41), true);
    assert.equal(rangesContain(notDigits, 0x35), false);
    assert.deepEqual(intersectRanges([[1, 10]], [[5, 15]]), [[5, 10]]);
  });

  it('expands ASCII case folding', () => {
    const folded = caseFoldRanges([[0x61, 0x63]]); // a-c
    assert.equal(rangesContain(folded, 0x41), true); // A
    assert.equal(rangesContain(folded, 0x62), true); // b
    assert.equal(rangesContain(folded, 0x44), false); // D
  });

  it('builds disjoint minterm partitions', () => {
    const minterms = buildMinterms([[[0x61, 0x63]], [[0x62, 0x64]]], 0x7f);
    assert.ok(minterms.length >= 3);
    assert.ok(minterms.length <= 5);
  });
});

describe('parser', () => {
  it('parses sequences, alternations, character classes, and quantifiers', () => {
    const parsed = parseRegex('^(?:foo|bar)+[a-z0-9]{2,4}?$');
    assert.equal(parsed.features.hasAnchors, true);
    assert.equal(parsed.features.isRegular, true);
    assert.equal(parsed.groupCount, 0);
  });

  it('tracks capture groups and named groups', () => {
    const parsed = parseRegex('(?<year>\\d{4})-(\\d{2})-(\\d{2})');
    assert.equal(parsed.groupCount, 3);
    assert.equal(parsed.ast.items[0].name, 'year');
  });

  it('flags backreferences and lookarounds as non-regular', () => {
    const backref = parseRegex('(\\w+)\\s+\\1');
    assert.equal(backref.features.hasBackreference, true);
    assert.equal(backref.features.isRegular, false);
    assert.ok(backref.warnings.some((w) => w.code === 'BACKREFERENCE'));

    const look = parseRegex('foo(?=bar)');
    assert.equal(look.features.hasLookaround, true);
    assert.equal(look.features.isRegular, false);
  });

  it('throws RegexSyntaxError on invalid patterns', () => {
    assert.throws(() => parseRegex('(unclosed'), RegexSyntaxError);
    assert.throws(() => parseRegex('[z-a]'), RegexSyntaxError);
    assert.throws(() => parseRegex('*invalid'), RegexSyntaxError);
    assert.throws(() => parseRegex('a{5,2}'), RegexSyntaxError);
  });
});

describe('bytecode compiler & VMs', () => {
  it('compiles and disassembles readable bytecode', () => {
    const parsed = parseRegex('a(b|c)+d');
    const prog = compileBytecode(parsed);
    const dis = disassembleBytecode(prog);
    assert.ok(dis.includes('CHAR'));
    assert.ok(dis.includes('SPLIT'));
    assert.ok(dis.includes('MATCH'));
  });

  it('agrees between Backtrack VM and Pike VM on standard patterns', () => {
    const cases = [
      { pat: '^[a-z0-9]+(?:-[a-z0-9]+)*$', input: 'hello-world-2026', expect: true },
      { pat: '^[a-z0-9]+(?:-[a-z0-9]+)*$', input: 'hello--world', expect: false },
      { pat: '(\\d{4})-(\\d{2})-(\\d{2})', input: 'date: 2026-12-18', expect: true },
      { pat: '(foo|bar)+baz', input: 'foobarfoobaz', expect: true },
      { pat: '\\bcat\\b', input: 'concatenate', expect: false },
      { pat: '\\bcat\\b', input: 'the cat sat', expect: true },
    ];
    for (const tc of cases) {
      const prog = compileBytecode(parseRegex(tc.pat));
      const bt = runBacktrackVM(prog, tc.input, { recordTrace: true });
      const pike = runPikeVM(prog, tc.input, { recordTrace: true });
      assert.equal(bt.matched, tc.expect, `Backtrack mismatch for /${tc.pat}/ on "${tc.input}"`);
      assert.equal(pike.matched, tc.expect, `Pike mismatch for /${tc.pat}/ on "${tc.input}"`);
    }
  });

  it('captures submatches accurately', () => {
    const prog = compileBytecode(parseRegex('(\\d{4})-(\\d{2})-(\\d{2})'));
    const pike = runPikeVM(prog, '2026-12-18');
    assert.deepEqual(pike.captures, ['2026-12-18', '2026', '12', '18']);
  });
});

describe('NFA, DFA, Hopcroft minimization, and equivalence', () => {
  it('minimizes DFA states and exports valid DOT', () => {
    const parsed = parseRegex('(a+)+$');
    const nfa = buildNFA(parsed);
    const closure = epsilonClosure(nfa, [nfa.start]);
    assert.ok(closure.size >= 1);

    const dfa = buildDFA(nfa);
    const min = minimizeDFA(dfa);
    assert.ok(min.states.length <= dfa.states.length);
    assert.ok(nfaToDot(nfa, 'test').includes('digraph'));
    assert.ok(dfaToDot(min, 'test').includes('digraph'));
  });

  it('proves equivalent regex pairs formally', () => {
    assert.equal(checkEquivalence('(a|aa)+', 'a+').equivalent, true);
    assert.equal(checkEquivalence('[0-9]+', '\\d+').equivalent, true);
    assert.equal(checkEquivalence('(ab)*a', 'a(ba)*').equivalent, true);
  });

  it('produces exact shortest counterexample for non-equivalent regexes', () => {
    const res = checkEquivalence('a+', 'a*');
    assert.equal(res.equivalent, false);
    assert.equal(res.decidable, true);
    assert.equal(res.counterexample, '');
    assert.equal(res.acceptedBy, 'B');

    const res2 = checkEquivalence('[a-z]+', '[a-y]+');
    assert.equal(res2.equivalent, false);
    assert.equal(res2.counterexample, 'z');
    assert.equal(res2.acceptedBy, 'A');
  });

  it('marks backreference equivalence as undecidable', () => {
    const res = checkEquivalence('(\\w+)\\1', '\\w+');
    assert.equal(res.decidable, false);
  });
});
