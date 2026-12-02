
const STORAGE_KEY = "pii-sentinel-session-credential";
const SESSION_VERSION = 1;
const KDF_ITERATIONS = 310000;
const MIN_PASSPHRASE_LENGTH = 12;

function getCrypto() {
  if (!globalThis.crypto?.subtle) {
    throw new Error("Web Crypto API is unavailable.");
  }
  return globalThis.crypto;
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex) {
  if (typeof hex !== "string" || !/^(?:[0-9a-f]{2})+$/i.test(hex)) {
    throw new Error("Invalid session credential format.");
  }

  return new Uint8Array(
    hex.match(/.{2}/g).map((b) => parseInt(b, 16))
  );
}

function getSessionStorage() {
  try {
    return globalThis.sessionStorage;
  } catch {
    throw new Error("Session storage is unavailable.");
  }
}

function validatePassphrase(passphrase) {
  if (typeof passphrase !== "string" ||
      passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(
      "Session passphrase must contain at least 12 characters."
    );
  }
}

async function deriveSessionVerifier(passphrase, salt) {
  const crypto = getCrypto();

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  return new Uint8Array(
    await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt,
        iterations: KDF_ITERATIONS,
        hash: "SHA-256",
      },
      key,
      256
    )
  );
}

export async function createSessionCredential(passphrase) {
  validatePassphrase(passphrase);

  const crypto = getCrypto();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const verifier = await deriveSessionVerifier(passphrase, salt);

  const credential = {
    version: SESSION_VERSION,
    algorithm: "PBKDF2-SHA256",
    iterations: KDF_ITERATIONS,
    salt: bytesToHex(salt),
    verifier: bytesToHex(verifier),
  };

  getSessionStorage().setItem(
    STORAGE_KEY,
    JSON.stringify(credential)
  );

  return {
    success: true,
    algorithm: credential.algorithm,
    iterations: credential.iterations,
  };
}

export async function verifySessionCredential(passphrase) {
  validatePassphrase(passphrase);

  const stored = getSessionStorage().getItem(STORAGE_KEY);

  if (!stored) {
    throw new Error("No session credential has been configured.");
  }

  let credential;

  try {
    credential = JSON.parse(stored);
  } catch {
    throw new Error("Session credential data is corrupted.");
  }

  if (
    credential.version !== SESSION_VERSION ||
    credential.algorithm !== "PBKDF2-SHA256" ||
    credential.iterations !== KDF_ITERATIONS
  ) {
    throw new Error("Unsupported session credential format.");
  }

  const salt = hexToBytes(credential.salt);
  const expected = hexToBytes(credential.verifier);

  if (salt.length !== 16 || expected.length !== 32) {
    throw new Error("Invalid session credential data.");
  }

  const actual = await deriveSessionVerifier(passphrase, salt);

  let difference = 0;

  for (let i = 0; i < expected.length; i++) {
    difference |= expected[i] ^ actual[i];
  }

  return difference === 0;
}

export function hasSessionCredential() {
  return Boolean(
    getSessionStorage().getItem(STORAGE_KEY)
  );
}

export function clearSessionCredential() {
  getSessionStorage().removeItem(STORAGE_KEY);
}

export function getSessionManagerInfo() {
  return {
    algorithm: "PBKDF2-SHA256",
    iterations: KDF_ITERATIONS,
    minimumPassphraseLength: MIN_PASSPHRASE_LENGTH,
    storage: "Browser sessionStorage",
    scope: "Current browser tab",
    version: SESSION_VERSION,
  };
}
