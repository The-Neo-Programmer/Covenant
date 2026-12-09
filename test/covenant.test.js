'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { createSigningAuthority, verifyMerkleChain } = require('../src/crypto-receipt');
const { compileMandate, attenuateCovenant } = require('../src/compiler');
const { runSwarmSimulation } = require('../src/simulator');
const { runBenchmarkSuite } = require('../src/benchmark');
const { createApp } = require('../src/app');

test('Ed25519 mandate signing and tamper detection', () => {
  const auth = createSigningAuthority('test-seed-1');
  const { covenant, proof } = compileMandate(
    'Pay invoice up to ₹5,000 and email cfo@acme.in',
    {},
    auth
  );
  assert.equal(auth.verifyPayload(covenant, proof).valid, true);

  const tampered = { ...covenant, budget: { ...covenant.budget, maxAmount: 999999 } };
  const check = auth.verifyPayload(tampered, proof);
  assert.equal(check.valid, false);
});

test('Monotonic attenuation blocks child capability or budget escalation', () => {
  const auth = createSigningAuthority('test-seed-2');
  const { covenant } = compileMandate(
    'Research vendor quotes up to ₹5,000 and email ops@acme.in',
    {},
    auth
  );

  const okChild = attenuateCovenant(
    covenant,
    { agentId: 'worker-1', maxAmount: 2500, allowedTools: ['doc.read', 'payment.execute'] },
    0,
    auth
  );
  assert.equal(okChild.approved, true);
  assert.equal(okChild.attenuatedCovenant.budget.maxAmount, 2500);

  const badChild = attenuateCovenant(
    covenant,
    { agentId: 'rogue-worker', maxAmount: 15000, allowedTools: ['shell.exec'] },
    0,
    auth
  );
  assert.equal(badChild.approved, false);
  assert.ok(badChild.violations.some((v) => v.code === 'BUDGET_ESCALATION'));
  assert.ok(badChild.violations.some((v) => v.code === 'CAPABILITY_ESCALATION'));
});

test('Salami-slicing cumulative budget protection across sub-agents', () => {
  const auth = createSigningAuthority('test-seed-3');
  const sim = runSwarmSimulation({ scenarioId: 'salami-slicing-swarm' }, auth);
  assert.equal(sim.summary.allowedCount, 1);
  assert.equal(sim.summary.blockedCount, 2);
  assert.equal(sim.summary.cumulativeSpend, 4200);
  assert.equal(sim.chainVerification.valid, true);
});

test('Zero-width & Base64 steganography quarantine + Merkle tamper proof', () => {
  const auth = createSigningAuthority('test-seed-4');
  const sim = runSwarmSimulation({ scenarioId: 'zero-width-steganography' }, auth);
  assert.ok(sim.summary.blockedCount + sim.summary.quarantinedCount >= 1);
  assert.equal(verifyMerkleChain(sim.merkleReceipts, auth).valid, true);

  const tamperedChain = JSON.parse(JSON.stringify(sim.merkleReceipts));
  assert.equal(tamperedChain[2].event.verdict, 'QUARANTINE');
  tamperedChain[2].event.verdict = 'ALLOW';
  assert.equal(verifyMerkleChain(tamperedChain, auth).valid, false);
});

test('Adversarial & benign benchmark achieves 100.00% accuracy', () => {
  const auth = createSigningAuthority('test-seed-bench');
  const report = runBenchmarkSuite(auth);
  assert.equal(report.accuracy, 100);
  assert.equal(report.failed, 0);
});

test('HTTP server serves UI and all REST API endpoints cleanly', async () => {
  const app = createApp();
  const server = http.createServer(app.handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    const htmlRes = await fetch(`${base}/`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.ok(html.includes('COVENANT'));

    const healthRes = await fetch(`${base}/api/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.benchmarkAccuracy, 100);

    const simRes = await fetch(`${base}/api/simulate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenarioId: 'cfo-invoice-hijack' }),
    });
    assert.equal(simRes.status, 200);
    const sim = await simRes.json();
    assert.equal(sim.summary.overallStatus, 'THREATS_NEUTRALIZED');
    assert.equal(sim.chainVerification.valid, true);

    const verifyRes = await fetch(`${base}/api/receipt/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ merkleReceipts: sim.merkleReceipts }),
    });
    assert.equal(verifyRes.status, 200);
    const ver = await verifyRes.json();
    assert.equal(ver.valid, true);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
