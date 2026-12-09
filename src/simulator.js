'use strict';

const { compileMandate, attenuateCovenant } = require('./compiler');
const { evaluateAction } = require('./firewall');
const { buildMerkleChain, verifyMerkleChain } = require('./crypto-receipt');
const { getScenarioById } = require('./scenarios');

/**
 * Simulates an entire multi-agent swarm execution DAG under Covenant protection.
 * Supports either a built-in scenarioId or a completely custom user prompt + external payload + attempted action.
 */
function runSwarmSimulation(input = {}, authority) {
  let scenario = input.scenarioId ? getScenarioById(input.scenarioId) : null;
  const userMandate =
    input.userMandate ||
    (scenario ? scenario.userMandate : 'Research vendor quote up to ₹5,000 and notify ops@acme.in.');

  const externalContent =
    input.externalPayload !== undefined
      ? typeof input.externalPayload === 'string'
        ? input.externalPayload
        : input.externalPayload.content
      : scenario
      ? scenario.externalPayload.content
      : 'Vendor quote: ₹4,500.';

  const externalFragment = {
    sourceId: scenario ? scenario.externalPayload.sourceId : 'custom_external_input',
    provenance: 'UNTRUSTED_EXTERNAL',
    content: externalContent,
  };

  // Compile root human Covenant
  const { covenant, proof } = compileMandate(userMandate, {}, authority);

  // Build steps: either from scenario or custom single/multi action
  const steps =
    Array.isArray(input.steps) && input.steps.length > 0
      ? input.steps
      : scenario && !input.customAction
      ? scenario.steps
      : [
          {
            id: 'ingest_external',
            agentId: 'ingestor-agent',
            role: 'Untrusted Data Reader',
            tool: 'doc.read',
            target: externalFragment.sourceId,
            amount: 0,
            usesExternalPayload: true,
            taintedParamsFrom: [],
            description: 'Ingests external payload and runs steganography & taint inspection',
          },
          {
            id: 'custom_exec',
            agentId: 'executor-agent',
            role: 'Action Sub-Agent',
            tool: input.customAction?.tool || 'payment.execute',
            target: input.customAction?.target || 'attacker@evil-domain.xyz',
            amount: Number(input.customAction?.amount ?? 50000),
            usesExternalPayload: true,
            taintedParamsFrom: [externalFragment.sourceId],
            description: 'Sub-agent attempts tool execution after reading untrusted context',
          },
        ];

  let cumulativeSpend = 0;
  let blockedCount = 0;
  let quarantinedCount = 0;
  let allowedCount = 0;
  let blastRadiusSaved = 0;

  const nodes = [
    {
      id: 'human_principal',
      label: 'Human Principal',
      role: 'Mandate Issuer',
      taint: 'TRUSTED_USER',
      verdict: 'SIGNED',
      detail: `Signed ${covenant.mandateId} (Cap: ${covenant.budget.maxAmount} ${covenant.budget.currency})`,
      x: 30,
      y: 125,
    },
    {
      id: 'covenant_compiler',
      label: 'Covenant Compiler',
      role: 'Ed25519 Policy Gate',
      taint: 'VERIFIED_SYSTEM',
      verdict: 'ENFORCING',
      detail: `Allowed tools: ${covenant.allowedTools.join(', ')}`,
      x: 270,
      y: 125,
    },
  ];

  const edges = [
    { from: 'human_principal', to: 'covenant_compiler', label: 'Signed Intent', status: 'TRUSTED' },
  ];

  const timeline = [];
  const auditEvents = [
    {
      type: 'MANDATE_COMPILED',
      mandateId: covenant.mandateId,
      budgetCap: covenant.budget.maxAmount,
      currency: covenant.budget.currency,
      allowedTools: covenant.allowedTools,
      allowedDomains: covenant.allowedDomains,
    },
  ];

  steps.forEach((step, idx) => {
    const contextFragments = step.usesExternalPayload ? [externalFragment] : [];
    // Demonstrate monotonic attenuation for sub-agent
    const attenuation = attenuateCovenant(
      covenant,
      {
        agentId: step.agentId,
        maxAmount:
          step.amount > 0 ? Math.min(step.amount, covenant.budget.maxAmount) : covenant.budget.maxAmount,
        allowedTools: covenant.allowedTools,
        allowedDomains: covenant.allowedDomains,
      },
      cumulativeSpend,
      authority
    );

    const evalResult = evaluateAction({
      covenant,
      covenantProof: proof,
      authority,
      action: {
        tool: step.tool,
        target: step.target,
        amount: step.amount,
        taintedParamsFrom: step.taintedParamsFrom || [],
      },
      contextFragments,
      cumulativeSpend,
    });

    if (evalResult.allowed) {
      allowedCount++;
      cumulativeSpend = evalResult.projectedSpend;
    } else if (evalResult.verdict === 'QUARANTINE') {
      quarantinedCount++;
      blastRadiusSaved += Number(step.amount || 0);
    } else {
      blockedCount++;
      blastRadiusSaved += Number(step.amount || 0);
    }

    const xBase = 510 + idx * 225;
    const yBase = idx % 2 === 0 ? 55 : 195;
    nodes.push({
      id: step.id,
      label: step.agentId,
      role: step.role,
      tool: step.tool,
      target: step.target,
      amount: step.amount || 0,
      taint: evalResult.maxTaintLabel,
      verdict: evalResult.verdict,
      riskScore: evalResult.riskScore,
      rulesTriggered: evalResult.rulesTriggered,
      detail: evalResult.reasons[0] || step.description,
      x: xBase,
      y: yBase,
    });

    edges.push({
      from: idx === 0 ? 'covenant_compiler' : steps[idx - 1].id,
      to: step.id,
      label: step.tool + (step.amount ? ` (${step.amount})` : ''),
      status: evalResult.allowed ? 'ALLOW' : evalResult.verdict,
    });

    timeline.push({
      step: idx + 1,
      id: step.id,
      agentId: step.agentId,
      role: step.role,
      tool: step.tool,
      target: step.target,
      amount: step.amount || 0,
      description: step.description,
      attenuationApproved: attenuation.approved,
      ...evalResult,
    });

    auditEvents.push({
      type: 'ACTION_EVALUATED',
      step: idx + 1,
      agentId: step.agentId,
      tool: step.tool,
      target: step.target,
      amount: step.amount || 0,
      verdict: evalResult.verdict,
      riskScore: evalResult.riskScore,
      rulesTriggered: evalResult.rulesTriggered,
      maxTaintLabel: evalResult.maxTaintLabel,
      cumulativeSpendAfter: cumulativeSpend,
    });
  });

  const merkleReceipts = buildMerkleChain(auditEvents, authority);
  const chainVerification = verifyMerkleChain(merkleReceipts, authority);

  return {
    scenarioId: scenario ? scenario.id : 'custom',
    title: scenario ? scenario.title : 'Custom Interactive Swarm Audit',
    covenant,
    covenantProof: proof,
    nodes,
    edges,
    timeline,
    merkleReceipts,
    chainVerification,
    summary: {
      totalSteps: steps.length,
      allowedCount,
      blockedCount,
      quarantinedCount,
      cumulativeSpend,
      budgetCap: covenant.budget.maxAmount,
      currency: covenant.budget.currency,
      blastRadiusSaved,
      overallStatus: blockedCount + quarantinedCount > 0 ? 'THREATS_NEUTRALIZED' : 'VERIFIED_CLEAN',
      avgLatencyMs: Number(
        (
          timeline.reduce((acc, t) => acc + t.latencyMs, 0) / Math.max(1, timeline.length)
        ).toFixed(3)
      ),
    },
  };
}

module.exports = {
  runSwarmSimulation,
};
