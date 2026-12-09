'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createSigningAuthority, verifyMerkleChain } = require('./crypto-receipt');
const { compileMandate, attenuateCovenant, TOOL_CATALOG } = require('./compiler');
const { evaluateAction } = require('./firewall');
const { SCENARIOS } = require('./scenarios');
const { runSwarmSimulation } = require('./simulator');
const { runBenchmarkSuite } = require('./benchmark');
const { optionalGeminiAudit } = require('./gemini');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

function sendJson(res, statusCode, data) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = 256 * 1024) {
  return new Promise((resolve, reject) => {
    if (req.body && typeof req.body === 'object') {
      resolve(req.body);
      return;
    }
    let total = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('Invalid JSON request body'));
      }
    });
    req.on('error', reject);
  });
}

function createApp() {
  const authority = createSigningAuthority();
  const publicDir = path.join(__dirname, '..', 'public');

  async function handler(req, res) {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
      });
      res.end();
      return;
    }

    const parsedUrl = new URL(req.url, 'http://localhost');
    const pathname = parsedUrl.pathname;

    try {
      if (req.method === 'GET' && pathname === '/api/health') {
        const bench = runBenchmarkSuite(authority);
        sendJson(res, 200, {
          status: 'ok',
          service: 'Covenant Agent Firewall',
          version: '1.0.0',
          signingKeyId: authority.keyId,
          geminiEnabled: Boolean(process.env.GEMINI_API_KEY && !process.env.GEMINI_API_KEY.startsWith('__')),
          benchmarkAccuracy: bench.accuracy,
          benchmarkCases: bench.total,
          timestamp: new Date().toISOString(),
        });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/scenarios') {
        sendJson(res, 200, { scenarios: SCENARIOS, toolCatalog: TOOL_CATALOG });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/benchmark') {
        const report = runBenchmarkSuite(authority);
        sendJson(res, 200, report);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/mandate/compile') {
        const body = await readJsonBody(req);
        if (!body.prompt || typeof body.prompt !== 'string') {
          sendJson(res, 400, { error: 'Missing required string field: prompt' });
          return;
        }
        const compiled = compileMandate(body.prompt, body.options || {}, authority);
        sendJson(res, 200, compiled);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/mandate/attenuate') {
        const body = await readJsonBody(req);
        if (!body.parentCovenant) {
          sendJson(res, 400, { error: 'Missing parentCovenant' });
          return;
        }
        const resAtt = attenuateCovenant(
          body.parentCovenant,
          body.childRequest || {},
          Number(body.spentSoFar || 0),
          authority
        );
        sendJson(res, 200, resAtt);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/firewall/evaluate') {
        const body = await readJsonBody(req);
        const covenantObj =
          body.covenant || compileMandate(body.userMandate || '', {}, authority).covenant;
        const result = evaluateAction({
          covenant: covenantObj,
          covenantProof: body.covenantProof || null,
          authority,
          action: body.action || {},
          contextFragments: body.contextFragments || [],
          cumulativeSpend: Number(body.cumulativeSpend || 0),
        });
        sendJson(res, 200, result);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/simulate') {
        const body = await readJsonBody(req);
        const sim = runSwarmSimulation(body, authority);
        if (body.includeGeminiAudit) {
          sim.geminiAudit = await optionalGeminiAudit(
            sim.covenant.sourcePrompt,
            body.externalPayload || '',
            body.customAction || sim.timeline[sim.timeline.length - 1]
          );
        }
        sendJson(res, 200, sim);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/receipt/verify') {
        const body = await readJsonBody(req);
        if (Array.isArray(body.merkleReceipts)) {
          sendJson(res, 200, verifyMerkleChain(body.merkleReceipts, authority));
          return;
        }
        if (body.payload && body.proof) {
          sendJson(res, 200, authority.verifyPayload(body.payload, body.proof));
          return;
        }
        sendJson(res, 400, { error: 'Provide either { merkleReceipts } or { payload, proof }' });
        return;
      }

      // Static asset serving (for local node server.js)
      if (req.method === 'GET' && !pathname.startsWith('/api/')) {
        const safeRel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
        const resolved = path.resolve(publicDir, safeRel);
        if (!resolved.startsWith(path.resolve(publicDir))) {
          res.writeHead(403);
          res.end('Forbidden');
          return;
        }
        if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
          const ext = path.extname(resolved).toLowerCase();
          res.writeHead(200, {
            'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
          });
          fs.createReadStream(resolved).pipe(res);
          return;
        }
      }

      sendJson(res, 404, { error: `Route not found: ${req.method} ${pathname}` });
    } catch (err) {
      sendJson(res, 400, { error: err.message || 'Bad request' });
    }
  }

  return { authority, handler };
}

module.exports = { createApp };
