# 🛡️ PII Sentinel

### Privacy-Focused Personally Identifiable Information Detection, Redaction & Encryption Platform

PII Sentinel is a browser-based privacy engineering application designed to identify, validate, redact, pseudonymize, and encrypt Personally Identifiable Information (PII).

Built with React, Vite, JavaScript, and the Web Crypto API, the application provides a local-first approach to sensitive-data processing.

---

## 🚀 Features

### 1. PII Detection
- Email address detection
- Indian phone number detection
- IPv4 address detection
- PAN detection
- Aadhaar number detection
- Credit card number detection
- GSTIN detection
- IFSC code detection
- UPI ID detection

### 2. PII Validation
- IPv4 format validation
- Luhn algorithm for credit card validation
- Indian phone number validation
- Verhoeff checksum for Aadhaar candidate validation
- GSTIN format validation
- IFSC format validation

### 3. Data Redaction
Multiple redaction modes:
- Full redaction
- Partial redaction
- Pseudonymization

Includes overlap handling and redaction audit information.

### 4. File Processing
- TXT file processing
- CSV file processing
- Sanitized file generation
- File size validation
- Downloadable sanitized output

### 5. AES-256-GCM Encryption
- Browser-based encryption using Web Crypto API
- PBKDF2-SHA256 key derivation
- 310,000 PBKDF2 iterations
- Random salt and initialization vectors
- Authenticated encryption
- Passphrase-protected PII recovery

### 6. Envelope Encryption — Phase 6

PII Sentinel implements an envelope encryption architecture:

- **DEK (Data Encryption Key):** Randomly generated AES-256 key used to encrypt detected PII.
- **KEK (Key Encryption Key):** Derived from the user's passphrase using PBKDF2-SHA256.
- **DEK wrapping:** The KEK protects the DEK using authenticated AES-GCM key wrapping.
- **Passphrase rotation:** Re-wraps the existing DEK using a newly derived KEK without re-encrypting the PII ciphertext.
- **Versioned format:** Encrypted payloads use a versioned header.

---

## 🏗️ Architecture

```text
                PII SENTINEL
                     |
                     v
               User Input
                     |
                     v
               PII Detector
                     |
                     v
              PII Validators
                     |
                     v
              Redaction Engine
                     |
             +-------+-------+
             |               |
             v               v
       Sanitization     Encryption
                             |
                             v
                       Generate DEK
                             |
                             v
                       Derive KEK
                             |
                             v
                        Wrap DEK
                             |
                             v
                    AES-256-GCM PII
                             |
                             v
                     Encrypted Output
```

---

## 🔐 Encryption Architecture

| Component | Technology |
|---|---|
| Data encryption | AES-256-GCM |
| Key derivation | PBKDF2-SHA256 |
| PBKDF2 iterations | 310,000 |
| Salt length | 16 bytes |
| IV length | 12 bytes |
| Authentication tag | 128 bits |
| Key architecture | Envelope Encryption |
| Encrypted format | Version 2 |

**Important:** The encryption feature protects detected PII values, not the entire document. Ordinary text outside detected PII remains readable.

Passphrases and derived KEKs are not intentionally persisted by the application. Browser-based processing does not protect against a compromised device, malicious extensions, or application-level attacks.

---

## 🛠️ Technology Stack

**Frontend**
- React
- JavaScript
- HTML5
- CSS3

**Build Tool**
- Vite

**Security**
- Web Crypto API
- AES-256-GCM
- PBKDF2-SHA256
- Luhn Algorithm
- Verhoeff Algorithm

**Development & Testing**
- Node.js
- npm
- Git
- GitHub

---

## 📂 Project Structure

```text
PII-Sentinel/
│
├── public/
│
├── src/
│   ├── assets/
│   │
│   ├── components/
│   │
│   ├── engine/
│   │   ├── detector.js
│   │   ├── encryption.js
│   │   ├── encryption.test.js
│   │   ├── fileProcessor.js
│   │   ├── fileProcessor.test.js
│   │   ├── keyManager.js
│   │   ├── patterns.js
│   │   ├── redactor.js
│   │   ├── test.js
│   │   └── validators.js
│   │
│   ├── utils/
│   │
│   ├── App.jsx
│   ├── App.css
│   ├── index.css
│   └── main.jsx
│
├── .gitignore
├── index.html
├── package.json
├── package-lock.json
├── README.md
└── vite.config.js
```

---

## ⚙️ Installation & Setup

### Prerequisites

- Node.js
- npm
- Git

### 1. Clone the repository

```bash
git clone https://github.com/chetanborse0712/PII-Sentinel.git
```

### 2. Navigate to the project

```bash
cd PII-Sentinel
```

### 3. Install dependencies

```bash
npm install
```

### 4. Start the development server

```bash
npm run dev
```

Open the local URL displayed by Vite in your browser.

---

## 🧪 Testing

Run the encryption regression tests:

```bash
node --test src/engine/encryption.test.js
```

Run the file-processing tests:

```bash
node --test src/engine/fileProcessor.test.js
```

The encryption test suite covers:
- PII detection
- AES-256-GCM envelope encryption
- Successful decryption
- Incorrect passphrase rejection
- Ciphertext tamper detection
- Weak passphrase rejection
- Local key manager configuration
- Passphrase rotation
- Preservation of encrypted PII ciphertext

---

## 🔒 Privacy & Security Considerations

- Input processing is designed to happen locally in the browser.
- Encryption keys are not intentionally stored in localStorage.
- AES-GCM provides authenticated encryption.
- Random IVs are generated for encryption operations.
- Passphrase rotation does not repair a compromised DEK.
- JavaScript cannot guarantee secure memory erasure.
- Real personal information and production credentials should never be committed to the repository.

PII Sentinel is a developing security project and has not yet undergone an independent security audit. It should not be treated as a certified compliance solution.

---

## 🗺️ Development Roadmap

- [x] Phase 1 — PII Detection Engine
- [x] Phase 2 — PII Validation
- [x] Phase 3 — Redaction & Pseudonymization
- [x] Phase 4 — File Processing
- [x] Phase 5 — AES-256-GCM Encryption
- [x] Phase 6 — Envelope Encryption & Passphrase Rotation
- [ ] Phase 7 — Advanced Security & Privacy Controls
- [ ] Phase 8 — Advanced Reporting & Audit Management
- [ ] Phase 9 — Production Hardening

---

## 👨‍💻 Author

**Chetan Borse**

Cybersecurity Enthusiast | VAPT | Security Engineering

GitHub: [@chetanborse0712](https://github.com/chetanborse0712)

LinkedIn: [Chetan Borse](https://www.linkedin.com/in/chetan-borse-3034b425b/)

---

## 📜 License

No open-source license has been added yet. All rights are reserved by the repository owner unless a license is added.

---

**Built with a focus on privacy engineering and cybersecurity.** 🛡️
