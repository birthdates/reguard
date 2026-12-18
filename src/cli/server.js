/**
 * @fileoverview Zero-dependency local HTTP server for the reguard interactive
 * web workbench. Serves `src/web/` plus ES modules from `src/engine/` and
 * `src/scanner/` with safe path-traversal protection.
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '../..');
const WEB_ROOT = path.join(PROJECT_ROOT, 'src', 'web');
const SRC_ROOT = path.join(PROJECT_ROOT, 'src');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

function resolveSafe(base, relPath) {
  const normalized = path.normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, '');
  const resolved = path.join(base, normalized);
  if (!resolved.startsWith(base)) return null;
  return resolved;
}

/**
 * Start the local workbench server.
 * @param {{port?: number, host?: string}} [options]
 * @returns {Promise<{server: http.Server, url: string}>}
 */
export function startServer(options = {}) {
  const port = options.port ?? 4173;
  const host = options.host ?? '127.0.0.1';

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || '/', `http://${host}:${port}`);
    let pathname = decodeURIComponent(reqUrl.pathname);

    if (pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', service: 'reguard' }));
      return;
    }

    let filePath = null;
    if (pathname.startsWith('/engine/') || pathname.startsWith('/scanner/')) {
      filePath = resolveSafe(SRC_ROOT, pathname.slice(1));
    } else if (pathname === '/') {
      filePath = path.join(WEB_ROOT, 'index.html');
    } else {
      filePath = resolveSafe(WEB_ROOT, pathname.slice(1));
    }

    if (!filePath || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not found');
      return;
    }

    const ext = path.extname(filePath).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';
    res.writeHead(200, {
      'Content-Type': contentType,
      'Cache-Control': 'no-cache',
    });
    fs.createReadStream(filePath).pipe(res);
  });

  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(port, host, () => {
      const addr = server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : port;
      resolve({ server, url: `http://${host}:${actualPort}` });
    });
  });
}
