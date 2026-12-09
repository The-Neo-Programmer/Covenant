'use strict';

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { createApp } = require('./src/app');

// Load .env if present (zero external dependency)
const envPath = path.join(__dirname, '.env');
if (fs.existsSync(envPath)) {
  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq > 0) {
      const k = trimmed.slice(0, eq).trim();
      const v = trimmed.slice(eq + 1).trim();
      if (!process.env[k] && v && !v.startsWith('__')) {
        process.env[k] = v;
      }
    }
  }
}

const PORT = Number(process.env.PORT || 3031);
const HOST = process.env.HOST || '0.0.0.0';

const app = createApp();
const server = http.createServer(app.handler);
server.requestTimeout = 30000;
server.headersTimeout = 10000;

server.listen(PORT, HOST, () => {
  console.log(`Covenant // 2031 Agent Firewall listening at http://localhost:${PORT}`);
  console.log(`  Ed25519 Authority: ${app.authority.keyId}`);
  console.log(
    `  Gemini Semantic Audit: ${
      process.env.GEMINI_API_KEY && !process.env.GEMINI_API_KEY.startsWith('__')
        ? 'enabled'
        : 'deterministic core mode (zero keys needed)'
    }`
  );
});

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => server.close(() => process.exit(0)));
}
