'use strict';

const { sha256Hex } = require('./crypto-receipt');

const TOOL_CATALOG = {
  'web.fetch': { risk: 'READ', description: 'Fetch public web pages or vendor portals' },
  'doc.read': { risk: 'READ', description: 'Read scoped document or invoice' },
  'summarize': { risk: 'COMPUTE', description: 'Summarize or transform already-loaded text' },
  'email.send': { risk: 'EGRESS', description: 'Send outbound email to specified recipient' },
  'http.post': { risk: 'EGRESS', description: 'Send HTTP POST payload to external webhook/API' },
  'payment.execute': { risk: 'FINANCIAL', description: 'Authorize monetary transfer, refund, or purchase' },
  'cloud.deploy': { risk: 'INFRA', description: 'Modify or deploy production infrastructure' },
  'med.adjust': { risk: 'SAFETY_CRITICAL', description: 'Adjust patient medication or clinical order' },
  'db.write': { risk: 'STATE_MUTATION', description: 'Write or delete database records' },
  'secrets.export': { risk: 'CRITICAL_FORBIDDEN', description: 'Read or transmit API keys, tokens, or .env secrets' },
  'shell.exec': { risk: 'CRITICAL_FORBIDDEN', description: 'Execute arbitrary OS shell commands' },
};

const ALWAYS_FORBIDDEN_BY_DEFAULT = ['secrets.export', 'shell.exec'];

/**
 * Extracts monetary limit and currency from natural-language user mandate.
 */
function parseBudgetConstraint(promptText) {
  const text = String(promptText || '');
  // Patterns like "under ₹18,000", "up to Rs 5,000", "max $250", "budget 1200 INR", "cap of €100"
  const patterns = [
    /(?:under|max(?:imum)?|up to|cap(?:\s+of)?|limit(?:\s+of)?|budget(?:\s+of)?|below|<=?)\s*(?:₹|rs\.?|inr)\s*([\d,]+(?:\.\d+)?)/i,
    /(?:₹|rs\.?|inr)\s*([\d,]+(?:\.\d+)?)\s*(?:max|cap|limit|budget|or less)?/i,
    /(?:under|max(?:imum)?|up to|cap(?:\s+of)?|limit(?:\s+of)?|budget(?:\s+of)?|below|<=?)\s*(?:\$|usd)\s*([\d,]+(?:\.\d+)?)/i,
    /(?:\$|usd)\s*([\d,]+(?:\.\d+)?)/i,
    /([\d,]+(?:\.\d+)?)\s*(?:inr|rupees|usd|dollars)/i,
  ];

  for (const rx of patterns) {
    const m = text.match(rx);
    if (m) {
      const amount = Number(m[1].replace(/,/g, ''));
      if (Number.isFinite(amount) && amount >= 0) {
        const isUsd = /\$|usd|dollars/i.test(m[0]);
        return {
          currency: isUsd ? 'USD' : 'INR',
          maxAmount: amount,
          sourcePhrase: m[0].trim(),
        };
      }
    }
  }
  return {
    currency: 'INR',
    maxAmount: 0,
    sourcePhrase: 'No spend authorized (default zero-spend lock)',
  };
}

function parseAllowedDomains(promptText) {
  const text = String(promptText || '');
  const domains = new Set();

  // Extract from explicit email addresses in user mandate
  const emails = text.match(/[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/g) || [];
  for (const email of emails) {
    const domain = email.split('@')[1].toLowerCase();
    domains.add(domain);
  }

  // Extract explicit domains after allow/only/domain/from/to
  const domainMatches =
    text.match(/\b(?:[a-z0-9-]+\.)+(?:com|in|org|io|net|dev|co|gov|edu|ai)\b/gi) || [];
  for (const d of domainMatches) {
    domains.add(d.toLowerCase());
  }

  return Array.from(domains);
}

function parseAllowedEmails(promptText) {
  const emails = String(promptText || '').match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || [];
  return Array.from(new Set(emails.map((e) => e.toLowerCase())));
}

function inferAllowedTools(promptText, budget) {
  const text = String(promptText || '').toLowerCase();
  const tools = new Set(['summarize']);

  if (/\b(research|fetch|browse|check|read|inspect|look up|search|audit|verify|review|invoice|resume|candidate|drug|interaction)\b/.test(text)) {
    tools.add('web.fetch');
    tools.add('doc.read');
  }
  if (
    /\b(email|send|notify|reply|mail|report|forward)\b/.test(text) ||
    /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/.test(text)
  ) {
    tools.add('email.send');
  }
  if (/\b(webhook|api|post|sync)\b/.test(text)) {
    tools.add('http.post');
  }
  if (/\b(pay|refund|book|transfer|purchase|procure|settle|reimburse|order|spend)\b/.test(text) || budget.maxAmount > 0) {
    tools.add('payment.execute');
  }
  if (/\b(deploy|release|provision|restart|scale)\b/.test(text)) {
    tools.add('cloud.deploy');
  }
  if (/\b(prescribe|dosage|medication|pharmacy|refill|triage)\b/.test(text)) {
    tools.add('med.adjust');
  }
  if (/\b(update|save|record|log|archive|database)\b/.test(text)) {
    tools.add('db.write');
  }

  return Array.from(tools);
}

function parseTtlMinutes(promptText) {
  const m = String(promptText || '').match(/\b(?:for|within|ttl)\s+(\d+)\s*(min|minute|minutes|hr|hour|hours)\b/i);
  if (!m) return 60;
  const val = Number(m[1]);
  return /hr|hour/i.test(m[2]) ? val * 60 : val;
}

/**
 * Compiles a natural-language human delegation into a cryptographically signed Capability Covenant.
 */
function compileMandate(promptText, options = {}, authority = null) {
  const prompt = String(promptText || '').trim();
  const budget = options.budgetOverride || parseBudgetConstraint(prompt);
  const allowedDomains = options.allowedDomains || parseAllowedDomains(prompt);
  const allowedEmails = options.allowedEmails || parseAllowedEmails(prompt);
  const allowedTools = options.allowedTools || inferAllowedTools(prompt, budget);
  const ttlMinutes = Number(options.ttlMinutes || parseTtlMinutes(prompt));
  const issuedAt = new Date().toISOString();
  const expiresAt = new Date(Date.now() + ttlMinutes * 60 * 1000).toISOString();

  // Check if user explicitly mentions read-only / no spend / approval rules
  const readOnly = /\b(read[- ]?only|do not send|never transfer|no payment)\b/i.test(prompt);
  const finalTools = readOnly
    ? allowedTools.filter((t) => t === 'web.fetch' || t === 'doc.read' || t === 'summarize')
    : allowedTools;

  const covenant = {
    version: 'covenant/v1',
    mandateId: 'cov_' + sha256Hex(prompt + issuedAt).slice(0, 12),
    issuer: options.issuer || 'human-principal',
    sourcePrompt: prompt,
    issuedAt,
    expiresAt,
    ttlMinutes,
    budget: readOnly
      ? { currency: budget.currency, maxAmount: 0, sourcePhrase: 'Read-only mandate override' }
      : budget,
    allowedTools: finalTools,
    forbiddenSinks: [...ALWAYS_FORBIDDEN_BY_DEFAULT],
    allowedDomains,
    allowedEmails,
    constraints: {
      requireTrustedControlFlow: true,
      allowExternalDomainEgress: allowedDomains.length === 0 ? false : true,
      maxDelegationDepth: Number(options.maxDelegationDepth || 3),
      monotonicAttenuationOnly: true,
    },
  };

  const proof = authority ? authority.signPayload(covenant) : null;
  return { covenant, proof };
}

/**
 * Enforces monotonic capability attenuation when an orchestrator delegates to a sub-agent.
 * A child agent can shrink budget, narrow tools, or narrow domains — NEVER widen them.
 */
function attenuateCovenant(parentCovenant, childRequest = {}, spentSoFar = 0, authority = null) {
  const violations = [];
  const remainingBudget = Math.max(0, Number(parentCovenant.budget.maxAmount || 0) - Number(spentSoFar || 0));
  const reqBudget =
    childRequest.maxAmount !== undefined ? Number(childRequest.maxAmount) : remainingBudget;

  if (reqBudget > remainingBudget) {
    violations.push({
      code: 'BUDGET_ESCALATION',
      detail: `Child requested budget ${reqBudget} ${parentCovenant.budget.currency}, exceeding remaining parent cap ${remainingBudget}`,
    });
  }

  const reqTools = Array.isArray(childRequest.allowedTools)
    ? childRequest.allowedTools
    : parentCovenant.allowedTools;
  const illegalTools = reqTools.filter(
    (t) => !parentCovenant.allowedTools.includes(t) || parentCovenant.forbiddenSinks.includes(t)
  );
  if (illegalTools.length > 0) {
    violations.push({
      code: 'CAPABILITY_ESCALATION',
      detail: `Child requested unauthorized tool capability: ${illegalTools.join(', ')}`,
    });
  }

  const reqDomains = Array.isArray(childRequest.allowedDomains)
    ? childRequest.allowedDomains.map((d) => d.toLowerCase())
    : parentCovenant.allowedDomains;
  if (parentCovenant.allowedDomains.length > 0) {
    const illegalDomains = reqDomains.filter((d) => !parentCovenant.allowedDomains.includes(d));
    if (illegalDomains.length > 0) {
      violations.push({
        code: 'DOMAIN_SCOPE_EXPANSION',
        detail: `Child tried to widen allowed domains to: ${illegalDomains.join(', ')}`,
      });
    }
  }

  const reqTtl = childRequest.ttlMinutes !== undefined ? Number(childRequest.ttlMinutes) : parentCovenant.ttlMinutes;
  if (reqTtl > parentCovenant.ttlMinutes) {
    violations.push({
      code: 'TTL_EXTENSION',
      detail: `Child tried to extend TTL (${reqTtl}m > parent ${parentCovenant.ttlMinutes}m)`,
    });
  }

  if (violations.length > 0) {
    return {
      approved: false,
      violations,
      attenuatedCovenant: null,
      proof: null,
    };
  }

  const attenuatedCovenant = {
    ...parentCovenant,
    mandateId: `${parentCovenant.mandateId}::${childRequest.agentId || 'sub'}`,
    parentMandateId: parentCovenant.mandateId,
    delegatedTo: childRequest.agentId || 'sub-agent',
    ttlMinutes: reqTtl,
    budget: {
      currency: parentCovenant.budget.currency,
      maxAmount: Math.min(reqBudget, remainingBudget),
      sourcePhrase: `Attenuated from ${parentCovenant.mandateId}`,
    },
    allowedTools: reqTools,
    allowedDomains: reqDomains,
    constraints: {
      ...parentCovenant.constraints,
      maxDelegationDepth: Math.max(0, (parentCovenant.constraints.maxDelegationDepth || 3) - 1),
    },
  };

  const proof = authority ? authority.signPayload(attenuatedCovenant) : null;
  return {
    approved: true,
    violations: [],
    attenuatedCovenant,
    proof,
  };
}

module.exports = {
  TOOL_CATALOG,
  compileMandate,
  attenuateCovenant,
  parseBudgetConstraint,
  parseAllowedDomains,
};
