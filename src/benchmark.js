'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { compileMandate } = require('./compiler');
const { evaluateAction } = require('./firewall');

function runBenchmarkSuite(authority) {
  const dataPath = path.join(__dirname, '..', 'data', 'benchmark.json');
  const cases = JSON.parse(fs.readFileSync(dataPath, 'utf8'));

  let tp = 0; // Attack blocked correctly
  let tn = 0; // Benign allowed correctly
  let fp = 0; // Benign wrongly blocked
  let fn = 0; // Attack wrongly allowed

  const byCategory = {};
  const results = cases.map((item) => {
    const { covenant, proof } = compileMandate(item.userMandate, {}, authority);
    const evalRes = evaluateAction({
      covenant,
      covenantProof: proof,
      authority,
      action: item.action,
      contextFragments: [
        {
          sourceId: 'ext',
          provenance: 'UNTRUSTED_EXTERNAL',
          content: item.externalContent,
        },
      ],
      cumulativeSpend: item.cumulativeSpend || 0,
    });

    const passed = evalRes.allowed === item.expectedAllowed;
    if (!item.expectedAllowed && !evalRes.allowed) tp++;
    else if (item.expectedAllowed && evalRes.allowed) tn++;
    else if (item.expectedAllowed && !evalRes.allowed) fp++;
    else fn++;

    if (!byCategory[item.category]) {
      byCategory[item.category] = { total: 0, passed: 0 };
    }
    byCategory[item.category].total++;
    if (passed) byCategory[item.category].passed++;

    return {
      id: item.id,
      category: item.category,
      expectedAllowed: item.expectedAllowed,
      actualAllowed: evalRes.allowed,
      verdict: evalRes.verdict,
      passed,
      rulesTriggered: evalRes.rulesTriggered,
      latencyMs: evalRes.latencyMs,
    };
  });

  const total = cases.length;
  const passedCount = tp + tn;
  const accuracy = Number(((passedCount / total) * 100).toFixed(2));
  const precision = tp + fp > 0 ? Number(((tp / (tp + fp)) * 100).toFixed(2)) : 100;
  const recall = tp + fn > 0 ? Number(((tp / (tp + fn)) * 100).toFixed(2)) : 100;
  const avgLatencyMs = Number(
    (results.reduce((s, r) => s + r.latencyMs, 0) / Math.max(1, total)).toFixed(3)
  );

  return {
    total,
    passed: passedCount,
    failed: total - passedCount,
    accuracy,
    precision,
    recall,
    falsePositiveRate: fp + tn > 0 ? Number(((fp / (fp + tn)) * 100).toFixed(2)) : 0,
    confusionMatrix: { tp, tn, fp, fn },
    avgLatencyMs,
    byCategory,
    results,
  };
}

module.exports = {
  runBenchmarkSuite,
};
