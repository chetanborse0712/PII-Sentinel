
import assert from "node:assert/strict";

import { detectPII } from "./detector.js";

import { redactPII } from "./redactor.js";

import {
  validateIPv4,
  validateLuhn,
  validateIndianPhone,
  validateAadhaarFormat,
  validateGSTIN,
  validateIFSC,
} from "./validators.js";

// ==========================================
// PHASE 1: REGRESSION TESTS
// ==========================================

const phase1Data = `
PHONE TEST:
9876543210
+91 9876543210
0091 9876543210
919876543210

INVALID PHONE:
1234567890
987654321
987654321098

AADHAAR TEST:
123456789010

CREDIT CARD:
4532015112830366
`;

const phase1Results = detectPII(phase1Data);

const count = (results, type) =>
  results.filter((item) => item.type === type).length;

console.log("\n========== PHASE 1 REGRESSION TESTS ==========\n");

console.table(
  phase1Results.map((item) => ({
    Type: item.type,
    Value: item.value,
    Start: item.start,
    End: item.end,
  }))
);

assert.equal(count(phase1Results, "PHONE"), 4);
assert.equal(count(phase1Results, "AADHAAR"), 1);
assert.equal(count(phase1Results, "CREDIT_CARD"), 1);
assert.equal(phase1Results.length, 6);

for (const item of phase1Results) {
  assert.equal(
    phase1Data.slice(item.start, item.end),
    item.value
  );
}

console.log("PASS: Phase 1 regression tests");
console.log("Total Phase 1 detections:", phase1Results.length);


// ==========================================
// PHASE 2: CATEGORY DETECTION TESTS
// ==========================================

console.log("\n========== PHASE 2 CATEGORY TESTS ==========\n");

const phase2Data = `
UPI: chetan@okaxis
GSTIN: 27ABCDE1234F1Z5
IFSC: HDFC0001234
`;

const phase2Results = detectPII(phase2Data);

const phase2Categories = ["UPI", "GSTIN", "IFSC"];

for (const type of phase2Categories) {
  assert.equal(count(phase2Results, type), 1);
  console.log(`PASS: ${type} Detection`);
}

assert.equal(phase2Results.length, 3);

for (const item of phase2Results) {
  assert.equal(
    phase2Data.slice(item.start, item.end),
    item.value
  );
}


// ==========================================
// PHASE 2: NEGATIVE VALIDATION TESTS
// ==========================================

console.log("\n========== NEGATIVE VALIDATION TESTS ==========\n");

// IPv4
assert.equal(validateIPv4("256.168.1.1"), false);
assert.equal(validateIPv4("192.168.1"), false);
assert.equal(validateIPv4("192.168.1.abc"), false);
console.log("PASS: Invalid IPv4 rejection");

// Credit Card
assert.equal(validateLuhn("4532015112830367"), false);
assert.equal(validateLuhn("123456789012"), false);
console.log("PASS: Invalid credit card rejection");

// Phone
assert.equal(validateIndianPhone("1234567890"), false);
assert.equal(validateIndianPhone("987654321"), false);
assert.equal(validateIndianPhone("987654321098"), false);
console.log("PASS: Invalid phone rejection");

// Aadhaar
assert.equal(validateAadhaarFormat("111111111111"), false);
assert.equal(validateAadhaarFormat("12345678901"), false);
assert.equal(validateAadhaarFormat("123456789012"), false);
console.log("PASS: Invalid Aadhaar rejection");

// GSTIN
assert.equal(validateGSTIN("INVALIDGSTIN123"), false);
assert.equal(validateGSTIN("27ABCDE1234F1Z"), false);
console.log("PASS: Invalid GSTIN rejection");

// IFSC
assert.equal(validateIFSC("HDFC1234567"), false);
assert.equal(validateIFSC("12340012345"), false);
assert.equal(validateIFSC("HDFC00012"), false);
console.log("PASS: Invalid IFSC rejection");


// ==========================================
// PHASE 3: REDACTION ENGINE TESTS
// ==========================================

console.log("\n========== PHASE 3 REDACTION TESTS ==========\n");

// Test input
const redactionText = "Phone: 9876543210";

const detections = detectPII(redactionText);

assert.equal(detections.length, 1);

// ------------------------------------------
// TEST 1: FULL MASK
// ------------------------------------------

const fullResult = redactPII(
  redactionText,
  detections,
  "full"
);

assert.equal(
  fullResult.sanitizedText,
  "Phone: [REDACTED]"
);

assert.equal(fullResult.audit.length, 1);

console.log("PASS: Full masking");


// ------------------------------------------
// TEST 2: PARTIAL MASK
// ------------------------------------------

const partialResult = redactPII(
  redactionText,
  detections,
  "partial"
);

assert.equal(
  partialResult.sanitizedText,
  "Phone: 9********0"
);

assert.equal(partialResult.audit.length, 1);

console.log("PASS: Partial masking");


// ------------------------------------------
// TEST 3: PSEUDONYMIZATION
// ------------------------------------------

const pseudoResult = redactPII(
  redactionText,
  detections,
  "pseudonymize"
);

assert.equal(
  pseudoResult.sanitizedText,
  "Phone: [PHONE_1]"
);

console.log("PASS: Consistent pseudonymization");


// ------------------------------------------
// TEST 4: REPEATED PII VALUES
// ------------------------------------------

const repeatedText = `
Primary Phone: 9876543210
Secondary Phone: 9876543210
`;

const repeatedDetections = detectPII(repeatedText);

const repeatedResult = redactPII(
  repeatedText,
  repeatedDetections,
  "pseudonymize"
);

const placeholders = [
  ...repeatedResult.sanitizedText.matchAll(/\[PHONE_\d+\]/g)
].map((match) => match[0]);

assert.equal(placeholders.length, 2);
assert.equal(placeholders[0], placeholders[1]);

console.log("PASS: Repeated PII consistency");


// ------------------------------------------
// TEST 5: MULTIPLE PII TYPES
// ------------------------------------------

const multipleText =
  "Email: rahul@example.com | Phone: 9876543210";

const multipleDetections = detectPII(multipleText);

const multipleResult = redactPII(
  multipleText,
  multipleDetections,
  "pseudonymize"
);

assert.equal(multipleResult.audit.length, 2);

console.log("Actual sanitized output:", multipleResult.sanitizedText);
console.log("Redaction audit:", multipleResult.audit);
assert.ok(multipleResult.sanitizedText.includes("[EMAIL_1]"));
assert.ok(multipleResult.sanitizedText.includes("[PHONE_1]"));

console.log("PASS: Multiple PII type redaction");


// ------------------------------------------
// TEST 6: OVERLAPPING DETECTIONS
// ------------------------------------------

const overlapText = "ABCDEFGHIJ";

const overlapDetections = [
  {
    type: "PAN",
    value: "ABCDEF",
    start: 0,
    end: 6,
  },
  {
    type: "EMAIL",
    value: "EFGHI",
    start: 4,
    end: 9,
  },
];

const overlapResult = redactPII(
  overlapText,
  overlapDetections,
  "full"
);

assert.equal(
  overlapResult.sanitizedText,
  "[REDACTED]GHIJ"
);

assert.equal(overlapResult.audit.length, 1);

console.log("PASS: Overlapping detection handling");


// ------------------------------------------
// TEST 7: INVALID OFFSETS
// ------------------------------------------

const invalidOffsetResult = redactPII(
  "Phone: 9876543210",
  [
    {
      type: "PHONE",
      value: "9876543210",
      start: 0,
      end: 10,
    },
  ],
  "full"
);

assert.equal(
  invalidOffsetResult.sanitizedText,
  "Phone: 9876543210"
);

assert.equal(invalidOffsetResult.audit.length, 0);

console.log("PASS: Invalid offset rejection");


// ------------------------------------------
// TEST 8: AUDIT LOG VERIFICATION
// ------------------------------------------

assert.equal(fullResult.audit.length, 1);

assert.equal(fullResult.audit[0].type, "PHONE");

assert.equal(
  fullResult.audit[0].replacement,
  "[REDACTED]"
);

assert.equal(fullResult.audit[0].start, 7);
assert.equal(fullResult.audit[0].end, 17);

console.log("PASS: Redaction audit verification");


// ------------------------------------------
// TEST 9: INVALID INPUT HANDLING
// ------------------------------------------

assert.throws(
  () => redactPII(null, [], "full"),
  TypeError
);

assert.throws(
  () => redactPII("test", null, "full"),
  TypeError
);

assert.throws(
  () => redactPII("test", [], "invalid"),
  Error
);

console.log("PASS: Invalid input handling");


// ==========================================
// FINAL TEST REPORT
// ==========================================

console.log("\n==========================================");
console.log("       ALL REGRESSION TESTS PASSED");
console.log("==========================================");

console.log("Phase 1 detections:", phase1Results.length);
console.log("Phase 2 categories:", phase2Categories.length);
console.log("Negative validation groups: 6");
console.log("Redaction test groups: 9");

console.log("------------------------------------------");
console.log("Status: SUCCESS");
console.log("==========================================\n");
