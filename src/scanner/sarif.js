/**
 * @fileoverview SARIF 2.1.0 exporter for integrating reguard scan results
 * directly into GitHub Code Scanning and CI security pipelines.
 */

const SEVERITY_TO_LEVEL = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  safe: 'note',
};

/**
 * Convert a reguard scan result into a SARIF 2.1.0 log object.
 * @param {ReturnType<import('./index.js').scanPath>} scanResult
 * @param {{version?: string}} [options]
 * @returns {object}
 */
export function toSarif(scanResult, options = {}) {
  const version = options.version || '1.0.0';
  const rulesMap = new Map();
  const results = [];

  for (const item of scanResult.items) {
    if (!item.analysis.vulnerable) continue;
    for (const f of item.analysis.findings) {
      if (!rulesMap.has(f.id)) {
        rulesMap.set(f.id, {
          id: f.id,
          name: f.title.replace(/\s+/g, ''),
          shortDescription: { text: f.title },
          fullDescription: { text: f.message },
          help: { text: f.suggestion || 'Rewrite the pattern to eliminate ambiguous repetition.' },
          defaultConfiguration: { level: SEVERITY_TO_LEVEL[f.severity] || 'warning' },
          properties: {
            tags: ['security', 'redos', 'regex', 'cwe-1333'],
          },
        });
      }

      results.push({
        ruleId: f.id,
        level: SEVERITY_TO_LEVEL[f.severity] || 'warning',
        message: {
          text: `${f.title} (${f.complexity}): ${f.message}`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: {
                uri: item.file.replace(/\\/g, '/'),
              },
              region: {
                startLine: item.line,
                startColumn: item.column,
              },
            },
          },
        ],
        properties: {
          pattern: item.pattern,
          score: item.analysis.score,
          witness: item.analysis.witness?.string || null,
        },
      });
    }
  }

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'reguard',
            version,
            informationUri: 'https://github.com/birthdates/reguard',
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}
