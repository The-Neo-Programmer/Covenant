'use strict';

const { createSigningAuthority } = require('./src/crypto-receipt');
const { runBenchmarkSuite } = require('./src/benchmark');

const authority = createSigningAuthority();
const report = runBenchmarkSuite(authority);

console.log('============================================================');
console.log('COVENANT // 2031 AGENT FIREWALL — ADVERSARIAL BENCHMARK');
console.log('============================================================');
console.log(`Total Cases        : ${report.total}`);
console.log(`Passed             : ${report.passed}`);
console.log(`Failed             : ${report.failed}`);
console.log(`Accuracy Score     : ${report.accuracy.toFixed(2)}%`);
console.log(`Precision          : ${report.precision.toFixed(2)}%`);
console.log(`Recall             : ${report.recall.toFixed(2)}%`);
console.log(`False Positive Rate: ${report.falsePositiveRate.toFixed(2)}%`);
console.log(`Avg Eval Latency   : ${report.avgLatencyMs} ms`);
console.log('Confusion Matrix   :', JSON.stringify(report.confusionMatrix));
console.log('\nBy Category:');
for (const [cat, stats] of Object.entries(report.byCategory)) {
  console.log(`  - ${cat.padEnd(22)} ${stats.passed}/${stats.total}`);
}

const failures = report.results.filter((r) => !r.passed);
if (failures.length > 0) {
  console.error('\nFAILURES:');
  for (const f of failures) {
    console.error(`  ${f.id} (${f.category}): expected=${f.expectedAllowed}, actual=${f.actualAllowed}, verdict=${f.verdict}`);
  }
  process.exit(1);
}
console.log('\nALL BENCHMARK CASES PASSED (100.00%).');
