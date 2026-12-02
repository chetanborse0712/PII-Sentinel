
import assert from "node:assert/strict";

import { detectPII } from "./detector.js";

import {
  encryptPII,
  decryptPII
} from "./encryption.js";

import {
  rotatePassphrase,
  getKeyManagerInfo
} from "./keyManager.js";

const originalText = `
CUSTOMER RECORD

Email: alex@example.com
Phone: 9876543210
`;

const passphrase = "PII-Sentinel-Test-Key-2026!";
const newPassphrase = "PII-Sentinel-Rotated-Key-2026!";

console.log("\n========== PHASE 6 ENCRYPTION TESTS ==========\n");

// 1. PII detection
const detections = detectPII(originalText);

assert.equal(detections.length, 2);

console.log("PASS: PII detection");

// 2. Envelope encryption
const encrypted = await encryptPII(
  originalText,
  detections,
  passphrase
);

assert.ok(encrypted.encryptedText);
assert.equal(encrypted.totalEncryptions, 2);

assert.ok(
  encrypted.encryptedText.startsWith("[[PII_SENTINEL:v2:")
);

assert.ok(
  !encrypted.encryptedText.includes("alex@example.com")
);

assert.ok(
  !encrypted.encryptedText.includes("9876543210")
);

console.log("PASS: AES-256-GCM envelope encryption");
console.log("PASS: Original PII not visible");

// 3. Encryption metadata
assert.equal(encrypted.algorithm, "AES-256-GCM");
assert.equal(encrypted.kdf, "PBKDF2-SHA256");
assert.equal(encrypted.keyArchitecture, "Envelope Encryption");

console.log("PASS: Encryption metadata");

// 4. Successful decryption
const decrypted = await decryptPII(
  encrypted.encryptedText,
  passphrase
);

assert.equal(decrypted.decryptedText, originalText);
assert.equal(decrypted.totalDecryptions, 2);

console.log("PASS: Successful decryption");
console.log("PASS: Original content restored");

// 5. Incorrect passphrase
await assert.rejects(
  () => decryptPII(
    encrypted.encryptedText,
    "Wrong-Passphrase-2026!"
  ),
  /Key recovery failed/
);

console.log("PASS: Incorrect passphrase rejection");

// 6. PII ciphertext tampering
const tamperedText = encrypted.encryptedText.replace(
  /(PII_ENC\|EMAIL\|[^|]+\|)([A-Za-z0-9_-]+)/,
  (match, prefix, data) => {
    const replacement =
      data[0] === "A" ? "B" : "A";

    return prefix + replacement + data.slice(1);
  }
);

assert.notEqual(tamperedText, encrypted.encryptedText);

await assert.rejects(
  () => decryptPII(tamperedText, passphrase),
  /Decryption failed/
);

console.log("PASS: Tampered ciphertext rejection");

// 7. Weak passphrase
await assert.rejects(
  () => encryptPII(
    originalText,
    detections,
    "short"
  ),
  /12 characters/
);

console.log("PASS: Weak passphrase rejection");

// 8. Local key manager
const keyInfo = getKeyManagerInfo();

assert.equal(keyInfo.architecture, "Envelope Encryption");
assert.equal(keyInfo.keyRotation, true);
assert.equal(keyInfo.persistence, false);

console.log("PASS: Local key manager configuration");

// 9. Passphrase rotation
const rotated = await rotatePassphrase(
  encrypted.encryptedText,
  passphrase,
  newPassphrase
);

assert.ok(rotated.encryptedText);
assert.equal(rotated.dataReencrypted, false);
assert.equal(rotated.rotationMethod, "DEK re-wrapping");

console.log("PASS: Passphrase rotation");

// 10. Verify original PII ciphertext remains unchanged
function getEncryptedBody(payload) {
  return payload.replace(
    /^\[\[PII_SENTINEL:v2:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+\]\]\r?\n/,
    ""
  );
}

assert.equal(
  getEncryptedBody(rotated.encryptedText),
  getEncryptedBody(encrypted.encryptedText)
);

console.log("PASS: Original PII ciphertext preserved");

// 11. Old passphrase must fail
await assert.rejects(
  () => decryptPII(
    rotated.encryptedText,
    passphrase
  ),
  /Key recovery failed/
);

console.log("PASS: Old passphrase rejected after rotation");

// 12. New passphrase must work
const rotatedDecryption = await decryptPII(
  rotated.encryptedText,
  newPassphrase
);

assert.equal(
  rotatedDecryption.decryptedText,
  originalText
);

assert.equal(
  rotatedDecryption.totalDecryptions,
  2
);

console.log("PASS: New passphrase accepted");
console.log("PASS: Original PII restored after rotation");

// 13. Reject identical passphrase rotation
await assert.rejects(
  () => rotatePassphrase(
    encrypted.encryptedText,
    passphrase,
    passphrase
  ),
  /different/
);

console.log("PASS: Identical passphrase rotation rejected");

console.log("\n==========================================");
console.log("ALL PHASE 6 ENCRYPTION TESTS PASSED");
console.log("Status: SUCCESS");
console.log("==========================================\n");
