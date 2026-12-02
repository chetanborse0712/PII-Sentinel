
import assert from "node:assert/strict";

import {
  validateFile,
  processFile
} from "./fileProcessor.js";

// Mock file for Node.js testing.
function createMockFile(name, content) {
  return {
    name,
    size: Buffer.byteLength(content),
    text: async () => content
  };
}

console.log("\n========== PHASE 4 FILE PROCESSING TESTS ==========\n");

// Test 1: TXT file validation.
const txtFile = createMockFile(
  "customer.txt",
  "Customer Email: chetan@example.com"
);

assert.equal(validateFile(txtFile).extension, ".txt");
console.log("PASS: TXT file validation");

// Test 2: CSV file validation.
const csvFile = createMockFile(
  "customers.csv",
  "Name,Email\nRahul,rahul@example.com"
);

assert.equal(validateFile(csvFile).extension, ".csv");
console.log("PASS: CSV file validation");

// Test 3: Unsupported file rejection.
assert.throws(
  () => validateFile(
    createMockFile("document.pdf", "test")
  ),
  /Unsupported file format/
);

console.log("PASS: Unsupported file rejection");

// Test 4: Empty file rejection.
assert.throws(
  () => validateFile(
    createMockFile("empty.txt", "")
  ),
  /empty/
);

console.log("PASS: Empty file rejection");

// Test 5: File size validation.
const largeFile = {
  name: "large.txt",
  size: 6 * 1024 * 1024,
  text: async () => "test"
};

assert.throws(
  () => validateFile(largeFile),
  /5 MB/
);

console.log("PASS: File size validation");

// Test 6: Automatic PII detection and redaction.
const sampleFile = createMockFile(
  "customer.txt",
  "Email: chetan@example.com\nPhone: 9876543210"
);

const result = await processFile(
  sampleFile,
  "full"
);

assert.equal(result.totalDetections, 2);
assert.equal(result.totalRedactions, 2);

assert.ok(
  !result.sanitizedText.includes("chetan@example.com")
);

assert.ok(
  !result.sanitizedText.includes("9876543210")
);

console.log("PASS: Automatic PII detection");
console.log("PASS: Automatic file sanitization");

// Test 7: Entity statistics.
assert.equal(result.entityCounts.EMAIL, 1);
assert.equal(result.entityCounts.PHONE, 1);

console.log("PASS: Entity statistics");

// Test 8: Sanitized filename.
assert.equal(
  result.sanitizedName,
  "customer.sanitized.txt"
);

console.log("PASS: Sanitized filename generation");

console.log("\n==============================================");
console.log("ALL PHASE 4 FILE PROCESSING TESTS PASSED");
console.log("Status: SUCCESS");
console.log("==============================================\n");
