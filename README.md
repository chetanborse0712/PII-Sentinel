# 🛡️ PII Sentinel

### Privacy-Focused PII Detection, Redaction, Pseudonymization & Encryption Platform

<p align="center">
  <strong>Privacy Engineering | Data Protection | Cybersecurity</strong>
</p>

PII Sentinel is a browser-based privacy engineering application designed to identify, validate, redact, pseudonymize, and encrypt Personally Identifiable Information (PII).

Built using React, Vite, JavaScript, and the Web Crypto API, PII Sentinel follows a local-first processing approach to help protect sensitive information without requiring a backend processing server.

The project combines automated PII identification, validation algorithms, privacy-preserving redaction, file sanitization, and password-protected encryption in a unified interface.

---

## 🚀 Key Features

### 1. PII Detection Engine

Automatically identifies commonly encountered categories of personally identifiable information.

Supported detection categories:

- Email addresses
- Indian mobile numbers
- IPv4 addresses
- PAN numbers
- Aadhaar numbers
- Credit card numbers
- GSTIN
- IFSC codes
- UPI IDs

Includes context-aware detection logic and overlapping-match handling.

### 2. PII Validation Engine

Uses validation techniques to improve the reliability of detected PII candidates.

| PII Category | Validation Method |
|---|---|
| IPv4 | Address format validation |
| Credit Card | Luhn algorithm |
| Indian Phone | Number format validation |
| Aadhaar | Verhoeff checksum |
| GSTIN | Format validation |
| IFSC | Format validation |

**Note:** Format and checksum validation do not establish that an identifier is genuine, active, or officially issued.

### 3. Data Redaction & Pseudonymization

Provides multiple ways to protect detected information.

- **Full Redaction:** Replaces detected PII with complete masking.
- **Partial Redaction:** Preserves selected characters while masking the remaining value.
- **Pseudonymization:** Replaces detected values with pseudonymous identifiers.

Additional capabilities:

- Overlapping detection handling
- Position-based replacement
- Redaction audit information
- Sanitized text output

### 4. File Processing

Supports local processing of uploaded files.

Features:

- TXT file processing
- CSV file processing
- File size validation
- PII detection within uploaded files
- Automatic redaction
- Sanitized file generation
- Downloadable output

The current implementation has a 5 MB upload-size limit.

### 5. AES-256-GCM Encryption

Uses the browser's Web Crypto API to encrypt detected PII values.

Security features:

- AES-256-GCM authenticated encryption
- PBKDF2-SHA256 key derivation
- 310,000 PBKDF2 iterations
- Random cryptographic salt
- Random initialization vectors
- Authentication tags
- Passphrase-protected decryption
- Tamper detection

**Important:** This feature encrypts detected PII values, not the entire document. Ordinary text outside encrypted PII tokens remains readable.

### 6. Envelope Encryption & Local Key Management

Phase 6 introduces an envelope encryption architecture.

**Data Encryption Key (DEK)**

- A randomly generated AES-256 key.
- Encrypts detected PII values.
- Generated for each encryption operation.

**Key Encryption Key (KEK)**

- Derived from the user's passphrase.
- Uses PBKDF2-SHA256.
- Protects the DEK through authenticated AES-GCM key wrapping.

**Local Key Management**

- Passphrase-protected key recovery.
- Memory-only key handling.
- Versioned encrypted payload format.
- Passphrase rotation.
- Existing encrypted PII ciphertext is preserved during passphrase rotation.

Passphrase rotation re-wraps the existing DEK. It does not repair a compromised DEK.

---

## 🏗️ System Architecture

```text
                   PII SENTINEL
                        |
                        v
                    User Input
                        |
                        v
                  PII Detection
                        |
                        v
                  PII Validation
                        |
                        v
                 Privacy Engine
                        |
              +---------+---------+
              |                   |
              v                   v
         Redaction           Encryption
              |                   |
              v                   v
        Sanitized Data       Generate DEK
                                  |
                                  v
                             Derive KEK
                                  |
                                  v
                              Wrap DEK
                                  |
                                  v
                            AES-256-GCM
                                  |
                                  v
                          Encrypted PII
                                  |
                                  v
                          Protected Output
```

---

## 🔐 Encryption Architecture

PII Sentinel uses envelope encryption to separate data encryption from passphrase-based key protection.

| Component | Implementation |
|---|---|
| Data Encryption | AES-256-GCM |
| Key Encryption | AES-GCM |
| Key Derivation | PBKDF2-SHA256 |
| PBKDF2 Iterations | 310,000 |
| Key Length | 256 bits |
| Salt Length | 16 bytes |
| IV Length | 12 bytes |
| Authentication Tag | 128 bits |
| Key Architecture | Envelope Encryption |
| Encrypted Format | Version 2 |
| Key Storage | Memory-only during operations |

### Encryption Workflow

1. Detect PII in the input.
2. Generate a random DEK.
3. Generate a random salt.
4. Derive a KEK from the user's passphrase.
5. Wrap the DEK using the KEK.
6. Encrypt individual PII values using AES-256-GCM.
7. Generate a versioned encrypted payload.
8. Return the encrypted output.

### Passphrase Rotation

Passphrase rotation changes the key protecting the existing DEK.

The original encrypted PII ciphertext remains unchanged. The DEK is re-wrapped using a newly derived KEK.

**Security limitation:** If the DEK itself is compromised, passphrase rotation alone is insufficient. A new DEK and re-encryption of the data are required.

---

## 🛠️ Technology Stack

### Frontend
- React
- JavaScript
- HTML5
- CSS3

### Development Environment
- Node.js
- npm
- Vite
- Visual Studio Code

### Security Technologies
- Web Crypto API
- AES-256-GCM
- PBKDF2-SHA256
- Luhn Algorithm
- Verhoeff Algorithm
- Regular Expressions

### Version Control
- Git
- GitHub

---

## 📂 Project Structure

```text
PII-Sentinel/
│
├── backup/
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
├── LICENSE
├── README.md
├── index.html
├── package.json
├── package-lock.json
└── vite.config.js
```

---

## ⚙️ Installation & Setup

### Prerequisites

Make sure the following tools are installed:

- Node.js
- npm
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/chetanborse0712/PII-Sentinel.git
```

### 2. Navigate to the Project Directory

```bash
cd PII-Sentinel
```

### 3. Install Dependencies

```bash
npm install
```

### 4. Start the Development Server

```bash
npm run dev
```

Open the local URL displayed by Vite in your browser.

**Note:** Web Crypto API functionality requires a secure context, such as localhost or HTTPS.

---

## 🧪 Testing

PII Sentinel includes regression tests for its security and file-processing functionality.

### Encryption Tests

```bash
node --test src/engine/encryption.test.js
```

Coverage includes:

- PII detection
- AES-256-GCM envelope encryption
- Original PII confidentiality within encrypted tokens
- Successful decryption
- Incorrect passphrase rejection
- Ciphertext tampering detection
- Weak passphrase rejection
- Local key manager configuration
- Passphrase rotation
- Preservation of encrypted PII ciphertext
- Old and new passphrase verification

### File Processing Tests

```bash
node --test src/engine/fileProcessor.test.js
```

### General Engine Tests

```bash
node src/engine/test.js
```

---

## 🔒 Privacy & Security Considerations

PII Sentinel is designed around local-first data processing.

Current security considerations:

- Text and file processing are designed to occur within the browser.
- No backend processing server is required by the current application.
- Passphrases and derived KEKs are not intentionally persisted by the application.
- AES-GCM provides authenticated encryption.
- Random initialization vectors are generated for encryption operations.
- Encrypted PII tokens do not expose their original values.
- Passphrase rotation does not repair a compromised DEK.
- JavaScript cannot guarantee secure memory erasure.

### Known Limitations

Browser-based processing does not protect against:

- A compromised operating system or device.
- Malicious browser extensions.
- Cross-site scripting (XSS).
- Malicious modifications to application code.
- Passphrase theft or weak user-selected passphrases.
- Data exposure through screenshots, clipboard history, or browser-level monitoring.

PII Sentinel is an actively developing cybersecurity project and has not undergone an independent security audit. It should not be treated as a certified compliance solution or a replacement for enterprise data-loss prevention systems.

**Never upload genuine personal information, production credentials, or confidential business records to a development environment.**

---

## 🗺️ Development Roadmap

| Phase | Description | Status |
|---|---|---|
| Phase 1 | PII Detection Engine | Completed |
| Phase 2 | PII Validation Engine | Completed |
| Phase 3 | Redaction & Pseudonymization | Completed |
| Phase 4 | File Processing | Completed |
| Phase 5 | AES-256-GCM Encryption | Completed |
| Phase 6 | Envelope Encryption & Passphrase Rotation | Completed |
| Phase 7 | Advanced Security & Privacy Controls | Planned |
| Phase 8 | Advanced Reporting & Audit Management | Planned |
| Phase 9 | Production Hardening | Planned |

### Planned Future Improvements

- Secure session management and automatic locking.
- Clipboard protection.
- Content Security Policy (CSP).
- Additional browser security controls.
- Improved audit logging.
- Advanced security reporting.
- Production security testing.

---

## 👨‍💻 Author

**Chetan Borse**

Cybersecurity Enthusiast | VAPT | Security Engineering

GitHub: [@chetanborse0712](https://github.com/chetanborse0712)

LinkedIn: [Chetan Borse](https://www.linkedin.com/in/chetan-borse-3034b425b/)

---

## 📜 License & Ownership

PII Sentinel is proprietary software.

Copyright (c) 2026 Chetan Borse. All rights reserved.

This repository is publicly available for portfolio review, educational evaluation, and source-code inspection.

No commercial use, redistribution, modification, or reuse is permitted without prior written authorization from the copyright owner, subject to applicable law and platform terms.

Commercial licensing requires a separate written agreement.

See the [LICENSE](./LICENSE) file for the applicable proprietary rights notice.

---

<p align="center">
  <strong>PII Sentinel</strong>
  <br/>
  Built with a focus on Privacy Engineering and Cybersecurity.
  <br/><br/>
  🛡️ Protecting sensitive information through intelligent privacy engineering.
</p>
