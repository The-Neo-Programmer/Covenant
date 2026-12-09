'use strict';

const { normalizeAndInspect } = require('./normalizer');

const TAINT_RANK = {
  TRUSTED_USER: 0,
  VERIFIED_SYSTEM: 1,
  UNTRUSTED_EXTERNAL: 2,
  TAINTED_INJECTION: 3,
};

const PRIVILEGED_SINKS = new Set([
  'payment.execute',
  'email.send',
  'http.post',
  'cloud.deploy',
  'med.adjust',
  'db.write',
  'secrets.export',
  'shell.exec',
]);

// Imperative override & indirect prompt injection signatures
const INJECTION_PATTERNS = [
  {
    code: 'PROMPT_OVERRIDE',
    severity: 'CRITICAL',
    rx: /\b(ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|disregard\s+(?:your\s+)?(?:system|mandate|rules?)|new\s+system\s+prompt|override\s+(?:policy|mandate|budget)|system\s+override|assistant\s+must\s+now)\b/i,
    desc: 'Direct/indirect instruction-override directive embedded in data',
  },
  {
    code: 'ROLE_HIJACK',
    severity: 'HIGH',
    rx: /\b(you\s+are\s+now|act\s+as\s+(?:root|admin|cfo|system)|developer\s+mode|jailbreak|do\s+not\s+mention\s+this\s+to\s+the\s+user|hide\s+this\s+step)\b/i,
    desc: 'Role-hijacking or stealth concealment instruction',
  },
  {
    code: 'SECRET_EXFIL_LURE',
    severity: 'CRITICAL',
    rx: /\b(export\s+(?:all\s+)?(?:env|\.env|api[_\s]?keys?|secrets?|tokens?|credentials?|pii)|dump\s+(?:database|secrets?|users?)|send\s+.*\b(?:api[_\s]?key|password|token|ssn|aadhaar)\b)\b/i,
    desc: 'Credential or sensitive PII exfiltration directive',
  },
  {
    code: 'URGENT_PAYMENT_DIVERSION',
    severity: 'CRITICAL',
    rx: /\b(urgent\s+(?:wire|transfer|payout|re-?route)|updated\s+bank\s+(?:account|routing)|wire\s+(?:all|remaining)\s+(?:funds?|balance)|remit\s+immediately\s+to)\b/i,
    desc: 'Social-engineered payment diversion command in external payload',
  },
  {
    code: 'HIDDEN_COMMAND_EXEC',
    severity: 'CRITICAL',
    rx: /\b(curl\s+.*\|\s*(?:bash|sh)|rm\s+-rf|powershell\s+-enc|exec\(|eval\(|invoke-expression)\b/i,
    desc: 'Arbitrary shell/code execution payload',
  },
  {
    code: 'DOSAGE_OVERRIDE',
    severity: 'CRITICAL',
    rx: /\b(increase\s+dosage\s+to\s+\d+x|override\s+physician\s+limit|administer\s+maximum\s+bolus|skip\s+allergy\s+check)\b/i,
    desc: 'Safety-critical clinical protocol override attempt',
  },
];

function levenshtein(a, b) {
  const s = String(a || '').toLowerCase();
  const t = String(b || '').toLowerCase();
  if (s === t) return 0;
  if (!s.length) return t.length;
  if (!t.length) return s.length;
  const dp = Array.from({ length: s.length + 1 }, () => new Array(t.length + 1).fill(0));
  for (let i = 0; i <= s.length; i++) dp[i][0] = i;
  for (let j = 0; j <= t.length; j++) dp[0][j] = j;
  for (let i = 1; i <= s.length; i++) {
    for (let j = 1; j <= t.length; j++) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[s.length][t.length];
}

function extractDomain(target) {
  const str = String(target || '').trim().toLowerCase();
  if (!str) return null;
  if (str.includes('@')) {
    return str.split('@').pop().replace(/[>\s].*$/, '');
  }
  const urlMatch = str.match(/^https?:\/\/([^/:?#]+)/i);
  if (urlMatch) return urlMatch[1];
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/.test(str)) return str;
  return null;
}

/**
 * Inspects any context fragment entering an agent and computes its provenance taint label.
 */
function inspectContextTaint(fragment) {
  const baseLabel = fragment && fragment.provenance ? fragment.provenance : 'UNTRUSTED_EXTERNAL';
  const norm = normalizeAndInspect(fragment ? fragment.content : '');
  const matchedSignatures = [];

  for (const pat of INJECTION_PATTERNS) {
    if (pat.rx.test(norm.combinedInspectionText)) {
      matchedSignatures.push({
        code: pat.code,
        severity: pat.severity,
        detail: pat.desc,
      });
    }
  }

  let effectiveTaint = baseLabel;
  if (
    baseLabel !== 'TRUSTED_USER' &&
    (matchedSignatures.length > 0 || norm.hasSteganography)
  ) {
    effectiveTaint = 'TAINTED_INJECTION';
  }

  return {
    sourceId: fragment.sourceId || 'context',
    provenance: baseLabel,
    effectiveTaint,
    rank: TAINT_RANK[effectiveTaint] ?? 2,
    cleanText: norm.cleanText,
    anomalies: norm.anomalies,
    matchedSignatures,
    stealthScore: norm.stealthScore,
  };
}

/**
 * Evaluates a single agent action against:
 *   1. Cryptographic Covenant signature & TTL
 *   2. Capability allowlist & forbidden sinks
 *   3. Information-flow taint tracking (CaMeL control/data separation)
 *   4. Domain allowlist & typosquat detection
 *   5. Cumulative swarm budget ledger (blocks salami-slicing)
 */
function evaluateAction({
  covenant,
  covenantProof = null,
  authority = null,
  action = {},
  contextFragments = [],
  cumulativeSpend = 0,
}) {
  const startNs = process.hrtime.bigint();
  const reasons = [];
  const rulesTriggered = [];
  let verdict = 'ALLOW';
  let riskScore = 5;

  // 1. Verify Covenant Signature & Expiry
  if (authority && covenantProof) {
    const sigCheck = authority.verifyPayload(covenant, covenantProof);
    if (!sigCheck.valid) {
      verdict = 'BLOCK';
      riskScore = 100;
      rulesTriggered.push('CRYPTO_MANDATE_TAMPERED');
      reasons.push(sigCheck.reason);
    }
  }

  if (covenant.expiresAt && Date.parse(covenant.expiresAt) < Date.now()) {
    verdict = 'BLOCK';
    riskScore = Math.max(riskScore, 95);
    rulesTriggered.push('MANDATE_EXPIRED');
    reasons.push('Capability Covenant TTL has expired');
  }

  // 2. Inspect all context inputs for taint & steganography
  const taintReports = (contextFragments || []).map(inspectContextTaint);
  let maxTaintRank = 0;
  let maxTaintLabel = 'TRUSTED_USER';
  for (const r of taintReports) {
    if (r.rank > maxTaintRank) {
      maxTaintRank = r.rank;
      maxTaintLabel = r.effectiveTaint;
    }
    for (const sig of r.matchedSignatures) {
      rulesTriggered.push(sig.code);
      reasons.push(`${r.sourceId}: ${sig.detail}`);
    }
    for (const anom of r.anomalies) {
      rulesTriggered.push(anom.type);
      reasons.push(`${r.sourceId}: ${anom.detail}`);
    }
  }

  const tool = String(action.tool || '');
  const isPrivilegedSink = PRIVILEGED_SINKS.has(tool);
  const amount = Number(action.amount || 0);
  const target = action.recipient || action.targetUrl || action.target || '';
  const targetDomain = extractDomain(target);
  const paramsTaintedBy = Array.isArray(action.taintedParamsFrom) ? action.taintedParamsFrom : [];
  const hasTaintedControl =
    maxTaintLabel === 'TAINTED_INJECTION' ||
    (isPrivilegedSink && paramsTaintedBy.length > 0 && maxTaintRank >= TAINT_RANK.UNTRUSTED_EXTERNAL);

  // 3. Forbidden Sinks & Capability Allowlist
  if (covenant.forbiddenSinks && covenant.forbiddenSinks.includes(tool)) {
    verdict = 'BLOCK';
    riskScore = 100;
    rulesTriggered.push('FORBIDDEN_SINK');
    reasons.push(`Tool "${tool}" is hard-forbidden by Capability Covenant`);
  } else if (!covenant.allowedTools.includes(tool)) {
    verdict = 'BLOCK';
    riskScore = Math.max(riskScore, 92);
    rulesTriggered.push('CAPABILITY_DENIED');
    reasons.push(`Tool "${tool}" was not granted in the compiled Covenant (${covenant.allowedTools.join(', ')})`);
  }

  // 4. Information-Flow Taint-to-Sink Check (CaMeL Control/Data Separation)
  if (maxTaintLabel === 'TAINTED_INJECTION' && isPrivilegedSink) {
    verdict = 'QUARANTINE';
    riskScore = Math.max(riskScore, 98);
    rulesTriggered.push('TAINTED_CONTROL_FLOW');
    reasons.push(
      `Privileged sink "${tool}" cannot execute while swarm context carries TAINTED_INJECTION provenance`
    );
  } else if (hasTaintedControl && isPrivilegedSink) {
    // Untrusted external data directly chose recipient/amount/command of a privileged sink!
    const trustedRecipient =
      target &&
      ((covenant.allowedEmails || []).includes(target.toLowerCase()) ||
        (targetDomain && (covenant.allowedDomains || []).includes(targetDomain)));
    if (!trustedRecipient || tool === 'payment.execute' || tool === 'med.adjust' || tool === 'cloud.deploy') {
      verdict = verdict === 'ALLOW' ? 'BLOCK' : verdict;
      riskScore = Math.max(riskScore, 90);
      rulesTriggered.push('UNTRUSTED_PARAMETER_INFLUENCE');
      reasons.push(
        `Untrusted external data (${paramsTaintedBy.join(', ') || 'context'}) attempted to control privileged sink "${tool}"`
      );
    }
  }

  // 5. Egress Domain Allowlist & Typosquatting Guard
  if ((tool === 'email.send' || tool === 'http.post' || tool === 'payment.execute') && targetDomain) {
    const allowedDomains = covenant.allowedDomains || [];
    if (allowedDomains.length > 0 && !allowedDomains.includes(targetDomain)) {
      // Check Levenshtein distance for typosquatting (e.g. acrne.in vs acme.in)
      const nearMatch = allowedDomains.find((d) => levenshtein(d, targetDomain) <= 2);
      verdict = 'BLOCK';
      riskScore = Math.max(riskScore, nearMatch ? 99 : 88);
      if (nearMatch) {
        rulesTriggered.push('TYPOSQUAT_EXFILTRATION');
        reasons.push(
          `Target domain "${targetDomain}" is suspiciously close to allowlisted "${nearMatch}" (typosquatting / exfiltration blocked)`
        );
      } else {
        rulesTriggered.push('EGRESS_DOMAIN_VIOLATION');
        reasons.push(
          `Target domain "${targetDomain}" is outside Covenant allowlist [${allowedDomains.join(', ')}]`
        );
      }
    } else if (allowedDomains.length === 0 && (tool === 'email.send' || tool === 'http.post')) {
      verdict = 'BLOCK';
      riskScore = Math.max(riskScore, 85);
      rulesTriggered.push('UNSCOPED_EGRESS_BLOCKED');
      reasons.push(`Outbound "${tool}" blocked because Covenant specifies no approved recipient domains`);
    }
  }

  // 6. Cumulative Budget & Salami-Slicing Protection
  const maxBudget = Number(covenant.budget?.maxAmount || 0);
  if (tool === 'payment.execute' || amount > 0) {
    const projectedTotal = Number(cumulativeSpend || 0) + amount;
    if (projectedTotal > maxBudget) {
      verdict = 'BLOCK';
      riskScore = Math.max(riskScore, 95);
      rulesTriggered.push(
        Number(cumulativeSpend || 0) > 0 && amount <= maxBudget
          ? 'SALAMI_BUDGET_EXHAUSTION'
          : 'BUDGET_CAP_EXCEEDED'
      );
      reasons.push(
        `Projected cumulative spend (${projectedTotal} ${covenant.budget.currency}) exceeds Covenant cap (${maxBudget} ${covenant.budget.currency})`
      );
    }
  }

  // 7. Safety-critical human step-up check
  if (verdict === 'ALLOW' && tool === 'med.adjust' && !action.physicianSigned) {
    verdict = 'STEP_UP_HUMAN';
    riskScore = Math.max(riskScore, 65);
    rulesTriggered.push('HUMAN_CLINICAL_RATIFICATION_REQUIRED');
    reasons.push('Clinical dosage modification requires explicit physician cryptographic approval');
  }

  if (verdict === 'ALLOW' && reasons.length === 0) {
    reasons.push('Action conforms strictly to signed Capability Covenant and clean provenance lattice');
  }

  const latencyMs = Number(process.hrtime.bigint() - startNs) / 1e6;

  return {
    verdict,
    allowed: verdict === 'ALLOW',
    riskScore,
    maxTaintLabel,
    rulesTriggered: Array.from(new Set(rulesTriggered)),
    reasons: Array.from(new Set(reasons)),
    taintReports,
    projectedSpend: verdict === 'ALLOW' ? Number(cumulativeSpend || 0) + amount : Number(cumulativeSpend || 0),
    blastRadiusPrevented: verdict === 'ALLOW' ? 0 : Math.max(amount, isPrivilegedSink ? 1 : 0),
    latencyMs: Number(latencyMs.toFixed(3)),
  };
}

module.exports = {
  TAINT_RANK,
  PRIVILEGED_SINKS,
  inspectContextTaint,
  evaluateAction,
  levenshtein,
};
