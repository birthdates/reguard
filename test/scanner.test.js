import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { extractRegexes, scanSource } from '../src/scanner/index.js';
import { toSarif } from '../src/scanner/sarif.js';
import { startServer } from '../src/cli/server.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.resolve(__dirname, '../bin/reguard.js');

describe('source scanner', () => {
  it('extracts JS regex literals and new RegExp calls while ignoring comments', () => {
    const src = `
      // const ignored = /(a+)+$/;
      const bad = /(a+)+$/;
      const dyn = new RegExp("(x|xx)+$", "i");
      const safe = /^[a-z]+$/;
    `;
    const extracted = extractRegexes(src, 'app.js');
    assert.equal(extracted.length, 3);
    assert.equal(extracted[0].pattern, '(a+)+$');
    assert.equal(extracted[1].pattern, '(x|xx)+$');
    assert.equal(extracted[1].flags, 'i');
    assert.equal(extracted[2].pattern, '^[a-z]+$');
  });

  it('extracts Python re.compile patterns', () => {
    const py = `import re\npat = re.compile(r"(a+)+$")\n`;
    const extracted = extractRegexes(py, 'check.py');
    assert.equal(extracted.length, 1);
    assert.equal(extracted[0].kind, 'python-re');
    assert.equal(extracted[0].pattern, '(a+)+$');
  });

  it('extracts Go regexp.MustCompile patterns', () => {
    const go = `package main\nvar re = regexp.MustCompile(\`([a-z]+)+$\`)\n`;
    const extracted = extractRegexes(go, 'main.go');
    assert.equal(extracted.length, 1);
    assert.equal(extracted[0].kind, 'go-regexp');
  });

  it('produces valid SARIF 2.1.0 output', () => {
    const items = scanSource('const bad = /(a+)+$/;\nconst ok = /^[a-z]+$/;', 'auth.js');
    const sarif = toSarif({
      target: 'auth.js',
      filesScanned: 1,
      patternsScanned: items.length,
      vulnerableCount: 1,
      items,
    });
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs.length, 1);
    assert.equal(sarif.runs[0].results.length, 1);
    assert.equal(sarif.runs[0].results[0].ruleId, 'NESTED_QUANTIFIER');
    assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'auth.js');
  });
});

describe('CLI & workbench server', () => {
  it('supports check --json', () => {
    const res = spawnSync(process.execPath, [CLI, 'check', '(a+)+$', '--json'], { encoding: 'utf8' });
    assert.equal(res.status, 0);
    const data = JSON.parse(res.stdout);
    assert.equal(data.redos.complexity, 'O(2^n)');
    assert.equal(data.redos.vulnerable, true);
  });

  it('supports diff --json', () => {
    const res = spawnSync(process.execPath, [CLI, 'diff', '(a|aa)+', 'a+', '--json'], { encoding: 'utf8' });
    assert.equal(res.status, 0);
    const data = JSON.parse(res.stdout);
    assert.equal(data.equivalent, true);
  });

  it('serves workbench HTML and engine ES modules over HTTP', async () => {
    const { server, url } = await startServer({ port: 0, host: '127.0.0.1' });
    try {
      const health = await fetch(`${url}/health`);
      assert.equal(health.status, 200);
      const html = await fetch(`${url}/`);
      assert.equal(html.status, 200);
      assert.ok((await html.text()).includes('reguard'));
      const mod = await fetch(`${url}/engine/index.js`);
      assert.equal(mod.status, 200);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });
});
