import { rotateEncryptionPassphrase } from "./encryption.js";

export async function rotatePassphrase(
  encryptedText,
  currentPassphrase,
  newPassphrase
) {
  if (
    typeof currentPassphrase !== "string" ||
    currentPassphrase.length < 12
  ) {
    throw new Error("Current passphrase is invalid.");
  }

  if (
    typeof newPassphrase !== "string" ||
    newPassphrase.length < 12
  ) {
    throw new Error(
      "New passphrase must contain at least 12 characters."
    );
  }

  if (currentPassphrase === newPassphrase) {
    throw new Error(
      "New passphrase must be different from the current passphrase."
    );
  }

  if (typeof encryptedText !== "string" || !encryptedText.trim()) {
    throw new Error("Encrypted payload is required.");
  }

  return rotateEncryptionPassphrase(
    encryptedText,
    currentPassphrase,
    newPassphrase
  );
}

export function getKeyManagerInfo() {
  return {
    architecture: "Envelope Encryption",
    keyEncryptionKey: "PBKDF2-SHA256",
    dataEncryptionKey: "AES-256-GCM",
    storage: "Memory only",
    persistence: false,
    keyRotation: true,
    version: "v2"
  };
}

export default {
  rotatePassphrase,
  getKeyManagerInfo
};