
import test from "node:test";
import assert from "node:assert/strict";

import {
  createSessionCredential,
  verifySessionCredential,
  hasSessionCredential,
  clearSessionCredential,
  getSessionManagerInfo,
} from "./sessionManager.js";

// Minimal sessionStorage mock for Node.js tests.
const memoryStorage = new Map();

globalThis.sessionStorage = {
  getItem(key) {
    return memoryStorage.get(key) ?? null;
  },

  setItem(key, value) {
    memoryStorage.set(key, String(value));
  },

  removeItem(key) {
    memoryStorage.delete(key);
  },
};

test("Phase 7.1 - Session Manager", async (t) => {
  const passphrase = "MySeparateSessionPassphrase2026!";

  await t.test("Session credential initially absent", () => {
    clearSessionCredential();
    assert.equal(hasSessionCredential(), false);
  });

  await t.test("Weak passphrase rejected", async () => {
    await assert.rejects(
      createSessionCredential("weak123"),
      /at least 12 characters/
    );
  });

  await t.test("Create session credential", async () => {
    const result = await createSessionCredential(passphrase);

    assert.equal(result.success, true);
    assert.equal(hasSessionCredential(), true);
  });

  await t.test("Plaintext passphrase not stored", () => {
    const stored = memoryStorage.values().next().value;

    assert.ok(stored);
    assert.equal(stored.includes(passphrase), false);
  });

  await t.test("Correct passphrase accepted", async () => {
    assert.equal(
      await verifySessionCredential(passphrase),
      true
    );
  });

  await t.test("Incorrect passphrase rejected", async () => {
    assert.equal(
      await verifySessionCredential("WrongSessionPassphrase2026!"),
      false
    );
  });

  await t.test("Credential metadata available", () => {
    const info = getSessionManagerInfo();

    assert.equal(info.algorithm, "PBKDF2-SHA256");
    assert.equal(info.iterations, 310000);
    assert.equal(info.scope, "Current browser tab");
  });

  await t.test("Clear session credential", () => {
    clearSessionCredential();

    assert.equal(hasSessionCredential(), false);
  });
});
