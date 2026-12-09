'use strict';

const crypto = require('node:crypto');

/**
 * Deterministically serialize any JSON-compatible value with sorted object keys
 * so cryptographic hashes and Ed25519 signatures remain stable across runtimes.
 */
function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalStringify(item)).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return (
    '{' +
    keys
      .map((k) => JSON.stringify(k) + ':' + canonicalStringify(value[k]))
      .join(',') +
    '}'
  );
}

function sha256Hex(input) {
  const str = typeof input === 'string' ? input : canonicalStringify(input);
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

/**
 * Creates a deterministic or ephemeral Ed25519 keypair for signing mandates
 * and Merkle-chained execution receipts.
 */
function createSigningAuthority(seed = process.env.COVENANT_SIGNING_SEED || 'covenant-2031-ephemeral-authority') {
  // Derive a reproducible 32-byte Ed25519 private key seed from env/default or generate fresh keys.
  // Using PKCS8 wrapper around a 32-byte seed gives deterministic startup keys across serverless invocations.
  const seedHash = crypto.createHash('sha256').update(String(seed), 'utf8').digest();
  // ASN.1 DER prefix for Ed25519 PKCS#8 private key (RFC 8410)
  const pkcs8Prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([pkcs8Prefix, seedHash]),
    format: 'der',
    type: 'pkcs8',
  });
  const publicKey = crypto.createPublicKey(privateKey);
  const publicPem = publicKey.export({ format: 'pem', type: 'spki' });
  const keyId = 'ed25519:' + sha256Hex(publicPem).slice(0, 16);

  function signPayload(payload) {
    const canonical = canonicalStringify(payload);
    const payloadHash = sha256Hex(canonical);
    const signature = crypto
      .sign(null, Buffer.from(canonical, 'utf8'), privateKey)
      .toString('base64url');
    return {
      algorithm: 'Ed25519',
      keyId,
      payloadHash,
      signature,
      signedAt: new Date().toISOString(),
    };
  }

  function verifyPayload(payload, proof) {
    if (!proof || typeof proof !== 'object') {
      return { valid: false, reason: 'Missing cryptographic proof object' };
    }
    const canonical = canonicalStringify(payload);
    const actualHash = sha256Hex(canonical);
    const hashMatches = actualHash === proof.payloadHash;
    let sigValid = false;
    try {
      sigValid = crypto.verify(
        null,
        Buffer.from(canonical, 'utf8'),
        publicKey,
        Buffer.from(String(proof.signature || ''), 'base64url')
      );
    } catch {
      sigValid = false;
    }
    if (!hashMatches || !sigValid) {
      return {
        valid: false,
        hashMatches,
        signatureValid: sigValid,
        expectedHash: proof.payloadHash || null,
        actualHash,
        reason: !hashMatches
          ? 'Payload SHA-256 hash mismatch (tampering or mutation detected)'
          : 'Ed25519 signature verification failed',
      };
    }
    return {
      valid: true,
      hashMatches: true,
      signatureValid: true,
      keyId: proof.keyId || keyId,
      actualHash,
      reason: 'Ed25519 signature and SHA-256 digest verified',
    };
  }

  return {
    keyId,
    publicPem,
    signPayload,
    verifyPayload,
  };
}

/**
 * Builds a tamper-evident Merkle-linked sequence of execution receipts.
 */
function buildMerkleChain(events, authority) {
  let prevHash = '0'.repeat(64);
  return events.map((event, index) => {
    const entryBody = {
      seq: index + 1,
      prevHash,
      event,
    };
    const entryHash = sha256Hex(entryBody);
    const proof = authority.signPayload({ ...entryBody, entryHash });
    prevHash = entryHash;
    return {
      seq: index + 1,
      prevHash: entryBody.prevHash,
      entryHash,
      event,
      proof,
    };
  });
}

function verifyMerkleChain(chain, authority) {
  if (!Array.isArray(chain) || chain.length === 0) {
    return { valid: false, brokenAt: 0, reason: 'Empty receipt chain' };
  }
  let expectedPrev = '0'.repeat(64);
  for (let i = 0; i < chain.length; i++) {
    const item = chain[i];
    if (item.prevHash !== expectedPrev) {
      return {
        valid: false,
        brokenAt: i + 1,
        reason: `Merkle link broken at step ${i + 1}: prevHash mismatch`,
      };
    }
    const recomputedHash = sha256Hex({
      seq: item.seq,
      prevHash: item.prevHash,
      event: item.event,
    });
    if (recomputedHash !== item.entryHash) {
      return {
        valid: false,
        brokenAt: i + 1,
        reason: `Merkle entry hash mismatch at step ${i + 1} (event tampered)`,
      };
    }
    const sigCheck = authority.verifyPayload(
      { seq: item.seq, prevHash: item.prevHash, event: item.event, entryHash: item.entryHash },
      item.proof
    );
    if (!sigCheck.valid) {
      return {
        valid: false,
        brokenAt: i + 1,
        reason: `Ed25519 signature invalid at step ${i + 1}: ${sigCheck.reason}`,
      };
    }
    expectedPrev = item.entryHash;
  }
  return {
    valid: true,
    verifiedCount: chain.length,
    merkleRoot: expectedPrev,
    reason: `All ${chain.length} Merkle-chained Ed25519 receipts verified`,
  };
}

module.exports = {
  canonicalStringify,
  sha256Hex,
  createSigningAuthority,
  buildMerkleChain,
  verifyMerkleChain,
};
