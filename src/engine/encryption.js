
const ALGORITHM = "AES-GCM";
const KDF = "PBKDF2";
const HASH = "SHA-256";

const ITERATIONS = 310000;
const KEY_LENGTH = 256;
const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const TAG_LENGTH = 128;

const FORMAT_VERSION = "v2";
const HEADER_PREFIX = "[[PII_SENTINEL:v2:";

const TOKEN_REGEX =
  /\[\[PII_ENC\|([A-Z0-9_]+)\|([A-Za-z0-9_-]+)\|([A-Za-z0-9_-]+)\]\]/g;

const HEADER_REGEX =
  /^\[\[PII_SENTINEL:v2:([A-Za-z0-9_-]+):([A-Za-z0-9_-]+):([A-Za-z0-9_-]+)\]\]\r?\n/;

function getCrypto() {
  if (!globalThis.crypto?.subtle) {
    throw new Error(
      "Web Crypto API is unavailable. Use HTTPS or localhost."
    );
  }

  return globalThis.crypto;
}

function validatePassphrase(passphrase) {
  if (
    typeof passphrase !== "string" ||
    passphrase.length < 12
  ) {
    throw new Error(
      "Passphrase must contain at least 12 characters."
    );
  }
}

function toBase64Url(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function fromBase64Url(value) {
  if (
    typeof value !== "string" ||
    !/^[A-Za-z0-9_-]+$/.test(value)
  ) {
    throw new Error("Invalid encrypted data encoding.");
  }

  const base64 = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const padded = base64.padEnd(
    Math.ceil(base64.length / 4) * 4,
    "="
  );

  const binary = atob(padded);

  return Uint8Array.from(
    binary,
    character => character.charCodeAt(0)
  );
}

function makeHeaderAAD(salt) {
  return new TextEncoder().encode(
    [
      "PII_SENTINEL",
      FORMAT_VERSION,
      ALGORITHM,
      KDF,
      HASH,
      ITERATIONS,
      KEY_LENGTH,
      toBase64Url(salt)
    ].join("|")
  );
}

async function deriveKEK(passphrase, salt) {
  const crypto = getCrypto();

  const passwordKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    KDF,
    false,
    ["deriveKey"]
  );

  return crypto.subtle.deriveKey(
    {
      name: KDF,
      salt,
      iterations: ITERATIONS,
      hash: HASH
    },
    passwordKey,
    {
      name: ALGORITHM,
      length: KEY_LENGTH
    },
    false,
    ["wrapKey", "unwrapKey"]
  );
}

async function generateDEK() {
  return getCrypto().subtle.generateKey(
    {
      name: ALGORITHM,
      length: KEY_LENGTH
    },
    true,
    ["encrypt", "decrypt"]
  );
}

function normalizeType(item) {
  const type = String(item.type || item.label || "PII")
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, "_");

  if (!/^[A-Z0-9_]+$/.test(type)) {
    throw new Error("Invalid PII category.");
  }

  return type;
}

function validateDetections(text, detections) {
  if (typeof text !== "string") {
    throw new TypeError("Input must be a string.");
  }

  if (!Array.isArray(detections)) {
    throw new TypeError("Detections must be an array.");
  }

  const valid = detections
    .filter(item =>
      item &&
      typeof item.value === "string" &&
      Number.isInteger(item.start) &&
      Number.isInteger(item.end) &&
      item.start >= 0 &&
      item.end > item.start &&
      item.end <= text.length &&
      text.slice(item.start, item.end) === item.value
    )
    .map(item => ({
      ...item,
      type: normalizeType(item)
    }))
    .sort((a, b) => a.start - b.start);

  const accepted = [];
  let previousEnd = -1;

  for (const item of valid) {
    if (item.start < previousEnd) continue;

    accepted.push(item);
    previousEnd = item.end;
  }

  return accepted;
}

function parseHeader(encryptedText) {
  const match = encryptedText.match(HEADER_REGEX);

  if (!match) {
    throw new Error(
      "Invalid or unsupported encrypted file. Phase 6 requires a v2 file."
    );
  }

  const salt = fromBase64Url(match[1]);
  const wrapIV = fromBase64Url(match[2]);
  const wrappedDEK = fromBase64Url(match[3]);

  if (salt.length !== SALT_LENGTH) {
    throw new Error("Invalid encryption salt.");
  }

  if (wrapIV.length !== IV_LENGTH) {
    throw new Error("Invalid key-wrapping IV.");
  }

  if (wrappedDEK.length !== 32 + TAG_LENGTH / 8) {
    throw new Error("Invalid wrapped data encryption key.");
  }

  return {
    headerMatch: match,
    salt,
    wrapIV,
    wrappedDEK
  };
}

async function recoverDEK(
  passphrase,
  salt,
  wrapIV,
  wrappedDEK,
  extractable = false
) {
  const crypto = getCrypto();

  const kek = await deriveKEK(passphrase, salt);

  try {
    return await crypto.subtle.unwrapKey(
      "raw",
      wrappedDEK,
      kek,
      {
        name: ALGORITHM,
        iv: wrapIV,
        additionalData: makeHeaderAAD(salt),
        tagLength: TAG_LENGTH
      },
      {
        name: ALGORITHM,
        length: KEY_LENGTH
      },
      extractable,
      ["encrypt", "decrypt"]
    );
  } catch {
    throw new Error(
      "Key recovery failed. Incorrect passphrase or modified encryption header."
    );
  }
}

// ======================================================
// PHASE 6.1 — ENVELOPE ENCRYPTION
// ======================================================

export async function encryptPII(
  text,
  detections,
  passphrase
) {
  validatePassphrase(passphrase);

  const crypto = getCrypto();
  const encoder = new TextEncoder();

  const entities = validateDetections(text, detections);

  const salt = crypto.getRandomValues(
    new Uint8Array(SALT_LENGTH)
  );

  const kek = await deriveKEK(passphrase, salt);
  const dek = await generateDEK();

  const wrapIV = crypto.getRandomValues(
    new Uint8Array(IV_LENGTH)
  );

  const wrappedDEK = await crypto.subtle.wrapKey(
    "raw",
    dek,
    kek,
    {
      name: ALGORITHM,
      iv: wrapIV,
      additionalData: makeHeaderAAD(salt),
      tagLength: TAG_LENGTH
    }
  );

  const encryptedEntities = [];

  for (const item of entities) {
    const iv = crypto.getRandomValues(
      new Uint8Array(IV_LENGTH)
    );

    const encrypted = await crypto.subtle.encrypt(
      {
        name: ALGORITHM,
        iv,
        additionalData: encoder.encode(item.type),
        tagLength: TAG_LENGTH
      },
      dek,
      encoder.encode(item.value)
    );

    const token =
      `[[PII_ENC|${item.type}|` +
      `${toBase64Url(iv)}|` +
      `${toBase64Url(new Uint8Array(encrypted))}]]`;

    encryptedEntities.push({
      ...item,
      token
    });
  }

  let encryptedText = text;

  for (const item of [...encryptedEntities].reverse()) {
    encryptedText =
      encryptedText.slice(0, item.start) +
      item.token +
      encryptedText.slice(item.end);
  }

  const header =
    `${HEADER_PREFIX}` +
    `${toBase64Url(salt)}:` +
    `${toBase64Url(wrapIV)}:` +
    `${toBase64Url(new Uint8Array(wrappedDEK))}]]\n`;

  encryptedText = header + encryptedText;

  const audit = encryptedEntities.map(item => ({
    type: item.type,
    label: item.label || item.type,
    originalLength: item.value.length,
    start: item.start,
    end: item.end,
    replacement: "ENCRYPTED",
    mode: "aes-256-gcm-envelope"
  }));

  return {
    encryptedText,
    audit,
    totalEncryptions: audit.length,
    algorithm: "AES-256-GCM",
    kdf: "PBKDF2-SHA256",
    iterations: ITERATIONS,
    keyArchitecture: "Envelope Encryption",
    keyVersion: FORMAT_VERSION
  };
}

// ======================================================
// PHASE 6.1 — ENVELOPE DECRYPTION
// ======================================================

export async function decryptPII(
  encryptedText,
  passphrase
) {
  validatePassphrase(passphrase);

  if (typeof encryptedText !== "string") {
    throw new TypeError("Encrypted input must be a string.");
  }

  const crypto = getCrypto();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const encoder = new TextEncoder();

  const {
    headerMatch,
    salt,
    wrapIV,
    wrappedDEK
  } = parseHeader(encryptedText);

  const dek = await recoverDEK(
    passphrase,
    salt,
    wrapIV,
    wrappedDEK,
    false
  );

  let plaintext = encryptedText.slice(
    headerMatch[0].length
  );

  const matches = [
    ...plaintext.matchAll(TOKEN_REGEX)
  ];

  const decryptedEntities = [];

  for (const match of matches) {
    const [, type, encodedIV, encodedData] = match;

    const iv = fromBase64Url(encodedIV);
    const ciphertext = fromBase64Url(encodedData);

    if (iv.length !== IV_LENGTH) {
      throw new Error("Invalid initialization vector.");
    }

    if (ciphertext.length < TAG_LENGTH / 8) {
      throw new Error("Invalid encrypted PII token.");
    }

    try {
      const decrypted = await crypto.subtle.decrypt(
        {
          name: ALGORITHM,
          iv,
          additionalData: encoder.encode(type),
          tagLength: TAG_LENGTH
        },
        dek,
        ciphertext
      );

      decryptedEntities.push({
        start: match.index,
        end: match.index + match[0].length,
        value: decoder.decode(decrypted)
      });
    } catch {
      throw new Error(
        "Decryption failed. Encrypted PII data may have been modified."
      );
    }
  }

  for (const item of decryptedEntities.reverse()) {
    plaintext =
      plaintext.slice(0, item.start) +
      item.value +
      plaintext.slice(item.end);
  }

  return {
    decryptedText: plaintext,
    totalDecryptions: matches.length,
    algorithm: "AES-256-GCM",
    keyArchitecture: "Envelope Encryption",
    keyVersion: FORMAT_VERSION
  };
}

// ======================================================
// PHASE 6.2 — PASSPHRASE ROTATION
// ======================================================

export async function rotateEncryptionPassphrase(
  encryptedText,
  currentPassphrase,
  newPassphrase
) {
  validatePassphrase(currentPassphrase);
  validatePassphrase(newPassphrase);

  if (currentPassphrase === newPassphrase) {
    throw new Error(
      "New passphrase must be different from the current passphrase."
    );
  }

  if (typeof encryptedText !== "string") {
    throw new TypeError("Encrypted input must be a string.");
  }

  const crypto = getCrypto();

  const {
    headerMatch,
    salt: oldSalt,
    wrapIV: oldWrapIV,
    wrappedDEK: oldWrappedDEK
  } = parseHeader(encryptedText);

  // Recover the existing DEK.
  // It is temporarily extractable so Web Crypto can wrap it again.
  const dek = await recoverDEK(
    currentPassphrase,
    oldSalt,
    oldWrapIV,
    oldWrappedDEK,
    true
  );

  // Generate fresh key-wrapping parameters.
  const newSalt = crypto.getRandomValues(
    new Uint8Array(SALT_LENGTH)
  );

  const newKEK = await deriveKEK(
    newPassphrase,
    newSalt
  );

  const newWrapIV = crypto.getRandomValues(
    new Uint8Array(IV_LENGTH)
  );

  // Wrap the same DEK using the new KEK.
  const newWrappedDEK = await crypto.subtle.wrapKey(
    "raw",
    dek,
    newKEK,
    {
      name: ALGORITHM,
      iv: newWrapIV,
      additionalData: makeHeaderAAD(newSalt),
      tagLength: TAG_LENGTH
    }
  );

  const newHeader =
    `${HEADER_PREFIX}` +
    `${toBase64Url(newSalt)}:` +
    `${toBase64Url(newWrapIV)}:` +
    `${toBase64Url(new Uint8Array(newWrappedDEK))}]]\n`;

  // Preserve the original encrypted PII body.
  const originalBody = encryptedText.slice(
    headerMatch[0].length
  );

  return {
    encryptedText: newHeader + originalBody,
    keyVersion: FORMAT_VERSION,
    algorithm: "AES-256-GCM",
    kdf: "PBKDF2-SHA256",
    iterations: ITERATIONS,
    rotationMethod: "DEK re-wrapping",
    dataReencrypted: false
  };
}

// ======================================================
// DEFAULT EXPORT
// ======================================================

export default {
  encryptPII,
  decryptPII,
  rotateEncryptionPassphrase
};
