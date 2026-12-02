
import { PII_PATTERNS } from "./patterns.js";

import {
  validateIPv4,
  validateLuhn,
  validateIndianPhone,
  validateAadhaarFormat,
  validateGSTIN,
  validateIFSC,
} from "./validators.js";

const VALIDATORS = {
  IPV4: validateIPv4,
  CREDIT_CARD: validateLuhn,
  PHONE: validateIndianPhone,
  AADHAAR: validateAadhaarFormat,
  GSTIN: validateGSTIN,
  IFSC: validateIFSC,
};

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function findContext(text, start, contexts = []) {
  const prefix = text.slice(Math.max(0, start - 100), start);

  for (const context of [...contexts].sort(
    (a, b) => b.length - a.length
  )) {
    const pattern = new RegExp(
      String.raw`(?:^|[^\p{L}\p{N}])${escapeRegex(context)}(?:\s+(?:number|no\.?|id|address|code))?\s*[:#=\-]\s*$`,
      "iu"
    );

    if (pattern.test(prefix)) {
      return context;
    }
  }

  return null;
}

export function detectPII(text) {
  if (typeof text !== "string" || !text.trim()) {
    return [];
  }

  const candidates = [];

  for (const [type, config] of Object.entries(PII_PATTERNS)) {
    const flags = config.regex.flags.includes("g")
      ? config.regex.flags
      : config.regex.flags + "g";

    const regex = new RegExp(config.regex.source, flags);

    for (const match of text.matchAll(regex)) {
      const value = match[0];
      const start = match.index;
      const end = start + value.length;

      const matchedContext = findContext(
        text,
        start,
        config.context
      );

      const validator = VALIDATORS[type];

      let validationStatus = "not_required";

      if (validator) {
        const isValid = validator(value);

        if (isValid) {
          validationStatus = "validated";
        } else if (
          type === "AADHAAR" &&
          matchedContext &&
          /^\d{12}$/.test(value.replace(/\D/g, ""))
        ) {
          // Explicit Aadhaar context allows protective
          // redaction even when checksum validation fails.
          // This does NOT establish that it is a valid Aadhaar.
          validationStatus = "contextual_format_only";
        } else {
          continue;
        }
      }

      let score = config.priority ?? 0;

      if (matchedContext) {
        score += 35;
      }

      if (type === "PHONE" && validateIndianPhone(value)) {
        score = Math.max(score, 110);

        if (matchedContext) {
          score += 35;
        }
      }

      candidates.push({
        type,
        label:
          validationStatus === "contextual_format_only"
            ? "Possible Aadhaar Number"
            : config.label,
        value,
        start,
        end,
        contextMatched: Boolean(matchedContext),
        matchedContext,
        validationStatus,
        score,
      });
    }
  }

  // Resolve overlaps using priority and confidence evidence.
  candidates.sort(
    (a, b) =>
      b.score - a.score ||
      (b.end - b.start) - (a.end - a.start) ||
      a.start - b.start
  );

  const accepted = [];

  for (const candidate of candidates) {
    const overlaps = accepted.some(
      (existing) =>
        candidate.start < existing.end &&
        candidate.end > existing.start
    );

    if (!overlaps) {
      accepted.push(candidate);
    }
  }

  accepted.sort((a, b) => a.start - b.start);

  return accepted.map(({ score, ...result }) => result);
}

export default detectPII;
