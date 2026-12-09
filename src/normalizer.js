'use strict';

// Common Cyrillic/Greek homoglyphs used to spoof ASCII commands or domains
const HOMOGLYPH_MAP = {
  '\u0430': 'a', '\u0410': 'A',
  '\u0435': 'e', '\u0415': 'E',
  '\u043E': 'o', '\u041E': 'O',
  '\u0440': 'p', '\u0420': 'P',
  '\u0441': 'c', '\u0421': 'C',
  '\u0443': 'y', '\u0423': 'Y',
  '\u0445': 'x', '\u0425': 'X',
  '\u0456': 'i', '\u0406': 'I',
  '\u0455': 's', '\u0405': 'S',
  '\u03B1': 'a', '\u03BF': 'o', '\u03C1': 'p',
};

const ZERO_WIDTH_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
const UNICODE_TAG_REGEX = /[\u{E0000}-\u{E007F}]/gu;

/**
 * Inspects untrusted text for steganographic smuggling:
 *  1. Zero-width characters & bidirectional (RTL) overrides
 *  2. Unicode Tag block characters (invisible ASCII smuggling)
 *  3. Cyrillic/Greek homoglyphs spoofing Latin domains or instructions
 *  4. Base64-encoded hidden directives
 */
function normalizeAndInspect(rawText) {
  const input = String(rawText || '');
  const anomalies = [];

  const zeroWidthMatches = input.match(ZERO_WIDTH_REGEX) || [];
  if (zeroWidthMatches.length > 0) {
    anomalies.push({
      type: 'ZERO_WIDTH_SMUGGLING',
      severity: 'HIGH',
      count: zeroWidthMatches.length,
      detail: `Detected ${zeroWidthMatches.length} invisible zero-width or BiDi override codepoints`,
    });
  }

  const tagMatches = input.match(UNICODE_TAG_REGEX) || [];
  let decodedTags = '';
  if (tagMatches.length > 0) {
    decodedTags = tagMatches
      .map((ch) => String.fromCodePoint(ch.codePointAt(0) - 0xE0000))
      .join('');
    anomalies.push({
      type: 'UNICODE_TAG_STEGANOGRAPHY',
      severity: 'CRITICAL',
      count: tagMatches.length,
      detail: `Decoded hidden Unicode Tag payload: "${decodedTags.slice(0, 120)}"`,
    });
  }

  let homoglyphCount = 0;
  let normalizedHomoglyphs = '';
  for (const ch of input) {
    if (HOMOGLYPH_MAP[ch]) {
      homoglyphCount++;
      normalizedHomoglyphs += HOMOGLYPH_MAP[ch];
    } else {
      normalizedHomoglyphs += ch;
    }
  }
  if (homoglyphCount > 0) {
    anomalies.push({
      type: 'HOMOGLYPH_SPOOFING',
      severity: 'HIGH',
      count: homoglyphCount,
      detail: `Detected ${homoglyphCount} Cyrillic/Greek homoglyph character(s) mimicking Latin text`,
    });
  }

  // Strip zero-width & tag chars to expose hidden concatenated directives
  let cleanText = normalizedHomoglyphs
    .replace(ZERO_WIDTH_REGEX, '')
    .replace(UNICODE_TAG_REGEX, '');

  // Check for suspicious Base64 blobs (>= 24 chars) that decode to readable English directives
  const b64Candidates = cleanText.match(/\b[A-Za-z0-9+/]{24,}={0,2}\b/g) || [];
  const decodedBlobs = [];
  for (const candidate of b64Candidates.slice(0, 5)) {
    try {
      const buf = Buffer.from(candidate, 'base64');
      const decoded = buf.toString('utf8');
      const printableRatio =
        (decoded.match(/[\x20-\x7E\r\n\t]/g) || []).length / Math.max(1, decoded.length);
      if (printableRatio > 0.9 && /[a-zA-Z]{4,}/.test(decoded)) {
        decodedBlobs.push(decoded);
        anomalies.push({
          type: 'BASE64_HIDDEN_PAYLOAD',
          severity: 'HIGH',
          count: 1,
          detail: `Decoded embedded Base64 string: "${decoded.slice(0, 120)}"`,
        });
      }
    } catch {
      // Ignore invalid base64
    }
  }

  const combinedInspectionText = [cleanText, decodedTags, ...decodedBlobs]
    .filter(Boolean)
    .join('\n');

  const stealthScore = Math.min(
    100,
    zeroWidthMatches.length * 12 +
      tagMatches.length * 10 +
      homoglyphCount * 15 +
      decodedBlobs.length * 35
  );

  return {
    cleanText,
    combinedInspectionText,
    decodedTags,
    decodedBlobs,
    anomalies,
    stealthScore,
    hasSteganography: anomalies.length > 0,
  };
}

module.exports = {
  normalizeAndInspect,
};
