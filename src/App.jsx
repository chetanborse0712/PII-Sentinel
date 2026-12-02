import {
  createSessionCredential,
  verifySessionCredential,
  hasSessionCredential,
} from "./engine/sessionManager.js";

import { useEffect, useRef, useState } from "react";

import {
  ShieldCheck,
  LayoutDashboard,
  FileSearch,
  History,
  Settings,
  Upload,
  FileText,
  LockKeyhole,
  Activity,
  ArrowRight,
  Trash2,
  Zap,
  CheckCircle2,
  Menu,
  X,
  Terminal,
  Eye,
  Fingerprint,
  ScanSearch,
  Shield,
  AlertCircle,
  Download,
  Unlock,
  Lock,
} from "lucide-react";

import { detectPII } from "./engine/detector.js";
import { redactPII } from "./engine/redactor.js";
import { encryptPII, decryptPII } from "./engine/encryption.js";
import { rotatePassphrase, getKeyManagerInfo } from "./engine/keyManager.js";

import {
  validateFile,
  processFile,
  downloadSanitizedFile,
} from "./engine/fileProcessor.js";

// ==========================================
// SAMPLE DATA
// ==========================================

const sampleData = `CUSTOMER SUPPORT RECORD
-----------------------
Name: Rahul Sharma
Email: rahul.sharma@example.com
Phone: 9876543210
IP Address: 192.168.1.105
PAN: ABCDE1234F
Aadhaar: 1234 5678 9012
Credit Card: 4532015112830366

TRANSACTION DETAILS
-------------------
Customer Email: rahul.sharma@example.com
Contact: 9876543210
Source IP: 10.0.0.15

NOTE:
Synthetic sample data for PII detection testing.
`;

const navItems = [
  { name: "Overview", icon: LayoutDashboard },
  { name: "Data Sanitizer", icon: FileSearch },
  { name: "Audit History", icon: History },
  { name: "Settings", icon: Settings },
];

const stats = [
  {
    label: "PII Categories",
    value: "06",
    detail: "Detection targets",
    icon: Fingerprint,
    color: "text-teal-400",
  },
  {
    label: "Redaction Modes",
    value: "03",
    detail: "Privacy options",
    icon: Shield,
    color: "text-blue-400",
  },
  {
    label: "External Uploads",
    value: "0",
    detail: "No processing server",
    icon: LockKeyhole,
    color: "text-emerald-400",
  },
  {
    label: "Engine Status",
    value: "Ready",
    detail: "Detection + redaction active",
    icon: Activity,
    color: "text-emerald-400",
  },
];

// ==========================================
// UTILITY FUNCTIONS
// ==========================================

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;

  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }

  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

// ==========================================
// SIDEBAR
// ==========================================

function SidebarContent({
  activeNav,
  setActiveNav,
  setMobileOpen,
}) {
  return (
    <>
      <div className="mb-12 flex items-center gap-3 px-2">
        <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-teal-400/20 bg-teal-400/10">
          <ShieldCheck className="text-teal-400" size={27} />
        </div>

        <div>
          <h1 className="text-lg font-bold tracking-wide text-white">
            PII<span className="text-teal-400"> SENTINEL</span>
          </h1>

          <p className="text-[9px] tracking-[0.2em] text-slate-500">
            PRIVACY PROTECTION
          </p>
        </div>
      </div>

      <p className="mb-3 px-3 text-[10px] font-bold tracking-[0.2em] text-slate-500">
        WORKSPACE
      </p>

      <nav className="space-y-2">
        {navItems.map((item) => {
          const Icon = item.icon;
          const active = activeNav === item.name;

          return (
            <button
              key={item.name}
              type="button"
              onClick={() => {
                setActiveNav(item.name);
                setMobileOpen(false);
              }}
              className={`flex w-full items-center gap-3 rounded-xl border px-3 py-3 text-sm transition ${
                active
                  ? "border-teal-400/15 bg-teal-400/10 text-teal-300"
                  : "border-transparent text-slate-400 hover:bg-white/5 hover:text-white"
              }`}
            >
              <Icon size={18} />

              {item.name}

              {active && (
                <span className="ml-auto h-1.5 w-1.5 rounded-full bg-teal-400" />
              )}
            </button>
          );
        })}
      </nav>

      <div className="mt-auto rounded-2xl border border-teal-400/10 bg-teal-400/5 p-4">
        <div className="mb-2 flex items-center gap-2 text-teal-300">
          <LockKeyhole size={16} />
          <span className="text-xs font-semibold">
            Local Processing
          </span>
        </div>

        <p className="text-xs leading-5 text-slate-400">
          Text and files are processed in this browser. No external
          processing server is used by this application.
        </p>

        <div className="mt-3 flex items-center gap-2 text-[10px] text-emerald-400">
          <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
          Browser-only processing
        </div>
      </div>

      <p className="mt-5 border-t border-white/5 pt-4 text-[10px] text-slate-600">
        VERSION 0.1.0
      </p>
    </>
  );
}

// ==========================================
// MAIN APPLICATION
// ==========================================

function App() {
  const [activeNav, setActiveNav] = useState("Overview");

  const [text, setText] = useState("");

  const [fileName, setFileName] = useState("");
  const [fileSize, setFileSize] = useState(0);

  const [selectedFile, setSelectedFile] = useState(null);
  const [fileResult, setFileResult] = useState(null);

  const [mobileOpen, setMobileOpen] = useState(false);

  const [detections, setDetections] = useState([]);
  const [hasAnalyzed, setHasAnalyzed] = useState(false);

  const [fileError, setFileError] = useState("");

  const [redactionMode, setRedactionMode] = useState("full");

  const [sanitizedText, setSanitizedText] = useState("");
  const [redactionLog, setRedactionLog] = useState([]);

  // Phase 6 envelope encryption, decryption, and key management state.
  const [encryptionPassphrase, setEncryptionPassphrase] = useState("");
  const [encryptedText, setEncryptedText] = useState("");
  const [encryptionAudit, setEncryptionAudit] = useState([]);
  const [encryptionMetadata, setEncryptionMetadata] = useState(null);
  const [encryptionError, setEncryptionError] = useState("");
  const [decryptionPassphrase, setDecryptionPassphrase] = useState("");
  const [decryptionInput, setDecryptionInput] = useState("");
  const [decryptedText, setDecryptedText] = useState("");
  const [decryptionError, setDecryptionError] = useState("");
  const [decryptionStatus, setDecryptionStatus] = useState("");

  // Phase 6 passphrase rotation state.
  const [rotationCurrentPassphrase, setRotationCurrentPassphrase] = useState("");
  const [rotationNewPassphrase, setRotationNewPassphrase] = useState("");
  const [rotationConfirmPassphrase, setRotationConfirmPassphrase] = useState("");
  const [rotationError, setRotationError] = useState("");
  const [rotationStatus, setRotationStatus] = useState("");
  const [isRotating, setIsRotating] = useState(false);

  // Phase 7.1: independent browser-tab session protection.
  const [sessionConfigured, setSessionConfigured] = useState(false);
  const [sessionUnlocked, setSessionUnlocked] = useState(false);
  const [sessionPassphrase, setSessionPassphrase] = useState("");
  const [sessionConfirmPassphrase, setSessionConfirmPassphrase] = useState("");
  const [sessionError, setSessionError] = useState("");
  const [sessionStatus, setSessionStatus] = useState("");
  const [sessionBusy, setSessionBusy] = useState(false);

  const fileInput = useRef(null);

  // ========================================
  // PHASE 7.1: SESSION INITIALIZATION
  // ========================================

  useEffect(() => {
    try {
      setSessionConfigured(hasSessionCredential());
    } catch (error) {
      console.error("Session storage initialization failed:", error);
      setSessionError(
        "Browser session storage is unavailable. Enable site storage and reload the application."
      );
    }
  }, []);

  // ========================================
  // ENGINE SMOKE TEST
  // ========================================

  useEffect(() => {
    const testResults = detectPII(
      "Email: rahul@example.com Phone: 9876543210"
    );

    console.info("PII Sentinel engine smoke test:", testResults);

    console.info(
      "Smoke test detection count:",
      testResults.length
    );
  }, []);

  // ========================================
  // RESET PROCESSING RESULTS
  // ========================================

  const resetResults = () => {
    setDetections([]);
    setHasAnalyzed(false);
    setSanitizedText("");
    setRedactionLog([]);
    setFileResult(null);
    setFileError("");

    setEncryptionPassphrase("");
    setEncryptedText("");
    setEncryptionAudit([]);
    setEncryptionMetadata(null);
    setEncryptionError("");
    setDecryptionPassphrase("");
    setDecryptionInput("");
    setDecryptedText("");
    setDecryptionError("");
    setDecryptionStatus("");
    setRotationCurrentPassphrase("");
    setRotationNewPassphrase("");
    setRotationConfirmPassphrase("");
    setRotationError("");
    setRotationStatus("");
    setIsRotating(false);
  };

  // ========================================
  // PHASE 7.1: CREATE OR VERIFY SESSION
  // ========================================

  const handleSessionSubmit = async () => {
    setSessionError("");
    setSessionStatus("");

    if (sessionPassphrase.length < 12) {
      setSessionError("Session passphrase must contain at least 12 characters.");
      return;
    }

    setSessionBusy(true);

    try {
      if (!sessionConfigured) {
        if (sessionPassphrase !== sessionConfirmPassphrase) {
          throw new Error("Session passphrase and confirmation do not match.");
        }

        await createSessionCredential(sessionPassphrase);
        setSessionConfigured(true);
        setSessionUnlocked(true);
        setSessionStatus("Session protection configured successfully.");
      } else {
        const valid = await verifySessionCredential(sessionPassphrase);

        if (!valid) {
          throw new Error("Incorrect session passphrase. Access denied.");
        }

        setSessionUnlocked(true);
        setSessionStatus("Session unlocked successfully.");
      }

      setSessionPassphrase("");
      setSessionConfirmPassphrase("");
    } catch (error) {
      setSessionError(error.message || "Unable to verify the session passphrase.");
    } finally {
      setSessionBusy(false);
    }
  };

  const handleSessionLock = () => {
    // Clear sensitive workspace values before returning to the lock screen.
    setText("");
    setFileName("");
    setFileSize(0);
    setSelectedFile(null);
    setFileResult(null);
    resetResults();

    if (fileInput.current) {
      fileInput.current.value = "";
    }

    setSessionPassphrase("");
    setSessionConfirmPassphrase("");
    setSessionError("");
    setSessionStatus("");
    setSessionUnlocked(false);
    setActiveNav("Overview");
  };

  // ========================================
  // LOAD SAMPLE DATA
  // ========================================

  const loadSample = () => {
    setText(sampleData);

    setFileName("sample_customer_data.txt");

    setFileSize(
      new Blob([sampleData]).size
    );

    setSelectedFile(null);

    resetResults();

    if (fileInput.current) {
      fileInput.current.value = "";
    }
  };

  // ========================================
  // PHASE 4 FILE UPLOAD
  // ========================================

  const handleFile = async (file) => {
    if (!file) return;

    try {
      // Validate file using Phase 4 engine.
      const fileInfo = validateFile(file);

      // Read file content.
      const content = await file.text();

      if (!content.trim()) {
        throw new Error(
          "The uploaded file contains no readable text."
        );
      }

      // Store uploaded file and content.
      setSelectedFile(file);

      setText(content);

      setFileName(file.name);

      setFileSize(fileInfo.size);

      resetResults();

    } catch (error) {
      console.error("File upload failed:", error);

      setFileError(
        error.message || "Unable to upload file."
      );

      setSelectedFile(null);
      setFileResult(null);
    }
  };

  // ========================================
  // MANUAL TEXT INPUT
  // ========================================

  const handleTextChange = (value) => {
    setText(value);

    setFileName("");
    setFileSize(0);

    setSelectedFile(null);

    resetResults();

    if (fileInput.current) {
      fileInput.current.value = "";
    }
  };

  // ========================================
  // CLEAR INPUT
  // ========================================

  const clearInput = () => {
    setText("");

    setFileName("");
    setFileSize(0);

    setSelectedFile(null);

    resetResults();

    if (fileInput.current) {
      fileInput.current.value = "";
    }
  };

  // ========================================
  // PHASE 4 PROCESSING PIPELINE
  // ========================================

  const analyzeText = async () => {
    if (!text.trim()) return;

    try {
      setFileError("");

      let results;
      let redaction;

      // Uploaded file processing.
      if (selectedFile) {
        const result = await processFile(
          selectedFile,
          redactionMode
        );

        setFileResult(result);

        results = result.detections;

        redaction = {
          sanitizedText: result.sanitizedText,
          audit: result.audit,
        };
      }

      // Manual text processing.
      else {
        results = detectPII(text);

        redaction = redactPII(
          text,
          results,
          redactionMode
        );

        setFileResult(null);
      }

      setDetections(results);

      setSanitizedText(
        redaction.sanitizedText
      );

      setRedactionLog(
        redaction.audit
      );

      setHasAnalyzed(true);

    } catch (error) {
      console.error(
        "PII analysis or redaction failed:",
        error
      );

      setFileError(
        error.message || "PII processing failed."
      );

      setHasAnalyzed(false);
    }
  };

  // ========================================
  // CHANGE REDACTION MODE
  // ========================================

  const changeRedactionMode = async (mode) => {
    setRedactionMode(mode);

    if (!hasAnalyzed) return;

    try {
      setFileError("");

      // Reprocess uploaded file using selected mode.
      if (selectedFile) {
        const result = await processFile(
          selectedFile,
          mode
        );

        setFileResult(result);

        setDetections(result.detections);

        setSanitizedText(
          result.sanitizedText
        );

        setRedactionLog(
          result.audit
        );
      }

      // Reprocess manually entered text.
      else {
        const redaction = redactPII(
          text,
          detections,
          mode
        );

        setSanitizedText(
          redaction.sanitizedText
        );

        setRedactionLog(
          redaction.audit
        );
      }

    } catch (error) {
      console.error(
        "Redaction mode change failed:",
        error
      );

      setFileError(
        error.message || "Unable to apply redaction mode."
      );
    }
  };

  // ========================================
  // DOWNLOAD SANITIZED OUTPUT
  // ========================================

  const downloadSanitized = () => {
    if (!hasAnalyzed) return;

    try {
      // Use Phase 4 download engine for uploaded files.
      if (fileResult) {
        downloadSanitizedFile(fileResult);
        return;
      }

      // Manual text download.
      const blob = new Blob(
        [sanitizedText],
        {
          type: "text/plain;charset=utf-8",
        }
      );

      const url = URL.createObjectURL(blob);

      const anchor = document.createElement("a");

      anchor.href = url;

      anchor.download = "pii-sentinel-sanitized.txt";

      document.body.appendChild(anchor);

      anchor.click();

      anchor.remove();

      URL.revokeObjectURL(url);

    } catch (error) {
      console.error("Download failed:", error);

      setFileError(
        error.message || "Unable to download sanitized file."
      );
    }
  };

  // ========================================
  // PHASE 6: ENCRYPT DETECTED PII
  // ========================================

  const handleEncryptPII = async () => {
    if (!hasAnalyzed || detections.length === 0) {
      setEncryptionError("Analyze text containing PII before encrypting.");
      return;
    }

    try {
      setEncryptionError("");
      setDecryptionError("");
      setDecryptionStatus("");
      setDecryptedText("");

      const result = await encryptPII(
        text,
        detections,
        encryptionPassphrase
      );

      setEncryptedText(result.encryptedText);
      setEncryptionAudit(result.audit || []);
      setEncryptionMetadata({
        algorithm: result.algorithm,
        kdf: result.kdf,
        iterations: result.iterations,
        totalEncryptions: result.totalEncryptions,
      });

      setDecryptionInput(result.encryptedText);
      setDecryptionPassphrase(encryptionPassphrase);
    } catch (error) {
      console.error("PII encryption failed:", error);
      setEncryptionError(
        error.message || "Unable to encrypt detected PII."
      );
      setEncryptedText("");
      setEncryptionAudit([]);
      setEncryptionMetadata(null);
    }
  };

  // ========================================
  // PHASE 6: DECRYPT ENCRYPTED PII
  // ========================================

  const handleDecryptPII = async () => {
    if (!decryptionInput.trim()) {
      setDecryptionError("Paste or generate an encrypted PII payload first.");
      return;
    }

    try {
      setDecryptionError("");
      setDecryptionStatus("");

      const result = await decryptPII(
        decryptionInput,
        decryptionPassphrase
      );

      setDecryptedText(result.decryptedText);
      setDecryptionStatus(
        `Successfully decrypted ${result.totalDecryptions} protected value(s) using ${result.algorithm}.`
      );
    } catch (error) {
      console.error("PII decryption failed:", error);
      setDecryptedText("");
      setDecryptionStatus("");
      setDecryptionError(
        error.message || "Decryption failed. Check the passphrase and encrypted data."
      );
    }
  };

  // ========================================
  // DOWNLOAD ENCRYPTED OUTPUT
  // ========================================

  const downloadEncrypted = () => {
    if (!encryptedText) return;

    const blob = new Blob(
      [encryptedText],
      { type: "text/plain;charset=utf-8" }
    );
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");

    anchor.href = url;
    anchor.download = "pii-sentinel-encrypted.txt";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  };

  // ========================================
  // PHASE 6: ROTATE ENCRYPTION PASSPHRASE
  // ========================================

  const handleRotatePassphrase = async () => {
    const payload = decryptionInput.trim() || encryptedText.trim();

    if (!payload) {
      setRotationError("Load or create an encrypted v2 payload before rotating its passphrase.");
      setRotationStatus("");
      return;
    }

    if (rotationNewPassphrase !== rotationConfirmPassphrase) {
      setRotationError("New passphrase and confirmation do not match.");
      setRotationStatus("");
      return;
    }

    if (rotationNewPassphrase.length < 12) {
      setRotationError("New passphrase must contain at least 12 characters.");
      setRotationStatus("");
      return;
    }

    if (rotationCurrentPassphrase === rotationNewPassphrase) {
      setRotationError("New passphrase must be different from the current passphrase.");
      setRotationStatus("");
      return;
    }

    setIsRotating(true);
    setRotationError("");
    setRotationStatus("");

    try {
      const result = await rotatePassphrase(
        payload,
        rotationCurrentPassphrase,
        rotationNewPassphrase
      );

      // Keep the rotated payload in both encryption and decryption views.
      setEncryptedText(result.encryptedText);
      setDecryptionInput(result.encryptedText);

      // Update in-memory passphrase fields to reflect the new credential.
      setEncryptionPassphrase(rotationNewPassphrase);
      setDecryptionPassphrase(rotationNewPassphrase);
      setDecryptedText("");
      setDecryptionStatus("");
      setDecryptionError("");

      setRotationStatus(
        "Passphrase rotated successfully. The existing PII ciphertext was preserved; download the updated encrypted file."
      );
      setRotationCurrentPassphrase("");
      setRotationNewPassphrase("");
      setRotationConfirmPassphrase("");
    } catch (error) {
      console.error("Passphrase rotation failed:", error);
      setRotationError(error.message || "Unable to rotate the passphrase.");
    } finally {
      setIsRotating(false);
    }
  };

  // ========================================
  // DETECTION STATISTICS
  // ========================================

  const detectionCounts = detections.reduce(
    (counts, item) => {
      counts[item.type] =
        (counts[item.type] || 0) + 1;

      return counts;
    },
    {}
  );

  const sidebarProps = {
    activeNav,
    setActiveNav,
    setMobileOpen,
  };

  // ========================================
  // PHASE 7.1: SESSION GATE
  // ========================================

  if (!sessionUnlocked) {
    return (
      <main className="flex min-h-screen items-center justify-center bg-[#080c14] px-4 py-10 text-slate-200">
        <section className="w-full max-w-md rounded-2xl border border-teal-400/15 bg-[#101722] p-6 shadow-2xl sm:p-8">
          <div className="mb-6 flex h-14 w-14 items-center justify-center rounded-2xl border border-teal-400/20 bg-teal-400/10">
            <ShieldCheck size={30} className="text-teal-300" />
          </div>

          <p className="text-[10px] font-bold tracking-[0.22em] text-teal-300">
            PII SENTINEL · SECURE SESSION
          </p>

          <h1 className="mt-3 text-2xl font-bold text-white">
            {sessionConfigured ? "Unlock your workspace" : "Set up session protection"}
          </h1>

          <p className="mt-2 text-sm leading-6 text-slate-400">
            {sessionConfigured
              ? "Enter your separate session passphrase to access PII Sentinel."
              : "Create a session passphrase. This is separate from the passphrase used to encrypt PII data."}
          </p>

          <form
            className="mt-6 space-y-4"
            onSubmit={(event) => {
              event.preventDefault();
              handleSessionSubmit();
            }}
          >
            <div>
              <label htmlFor="session-passphrase" className="mb-2 block text-xs font-medium text-slate-300">
                Session passphrase
              </label>
              <input
                id="session-passphrase"
                type="password"
                autoComplete={sessionConfigured ? "current-password" : "new-password"}
                value={sessionPassphrase}
                onChange={(event) => setSessionPassphrase(event.target.value)}
                placeholder="At least 12 characters"
                minLength={12}
                required
                className="w-full rounded-xl border border-white/10 bg-[#0b111d] px-4 py-3 text-sm text-white outline-none transition focus:border-teal-400/50"
              />
            </div>

            {!sessionConfigured && (
              <div>
                <label htmlFor="session-confirm-passphrase" className="mb-2 block text-xs font-medium text-slate-300">
                  Confirm session passphrase
                </label>
                <input
                  id="session-confirm-passphrase"
                  type="password"
                  autoComplete="new-password"
                  value={sessionConfirmPassphrase}
                  onChange={(event) => setSessionConfirmPassphrase(event.target.value)}
                  placeholder="Re-enter session passphrase"
                  minLength={12}
                  required
                  className="w-full rounded-xl border border-white/10 bg-[#0b111d] px-4 py-3 text-sm text-white outline-none transition focus:border-teal-400/50"
                />
              </div>
            )}

            {sessionError && (
              <p role="alert" className="rounded-lg border border-red-400/20 bg-red-400/5 p-3 text-xs leading-5 text-red-300">
                {sessionError}
              </p>
            )}

            {sessionStatus && (
              <p role="status" className="rounded-lg border border-emerald-400/20 bg-emerald-400/5 p-3 text-xs leading-5 text-emerald-300">
                {sessionStatus}
              </p>
            )}

            <button
              type="submit"
              disabled={sessionBusy || sessionPassphrase.length < 12 || (!sessionConfigured && sessionConfirmPassphrase.length < 12)}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-teal-400 py-3 text-sm font-bold text-slate-950 transition hover:bg-teal-300 disabled:cursor-not-allowed disabled:opacity-40"
            >
              {sessionBusy ? "Please wait..." : sessionConfigured ? "Unlock PII Sentinel" : "Create session"}
              <ArrowRight size={16} />
            </button>
          </form>

          <div className="mt-6 rounded-xl border border-amber-400/10 bg-amber-400/5 p-3">
            <p className="text-[11px] leading-5 text-amber-200/80">
              The session verifier is stored in this browser tab's sessionStorage, not the plaintext passphrase. Losing this passphrase means you cannot unlock this configured session. This client-side gate is an access-control layer, not protection against a compromised browser or device.
            </p>
          </div>

          <p className="mt-5 text-center text-[10px] text-slate-600">
            Local session · PBKDF2-SHA256 · Browser tab scope
          </p>
        </section>
      </main>
    );
  }

  // ========================================
  // USER INTERFACE
  // ========================================

  return (
    <div className="min-h-screen bg-[#080c14] text-slate-200">

      <div className="flex min-h-screen">

        {/* DESKTOP SIDEBAR */}

        <aside className="hidden w-64 shrink-0 flex-col border-r border-white/5 bg-[#0b111d] p-5 lg:flex">
          <SidebarContent {...sidebarProps} />
        </aside>

        {/* MOBILE SIDEBAR */}

        {mobileOpen && (
          <div className="fixed inset-0 z-50 bg-black/70 lg:hidden">

            <div className="flex h-full w-72 flex-col bg-[#0b111d] p-5">

              <div className="mb-5 flex justify-end">

                <button
                  type="button"
                  aria-label="Close navigation"
                  onClick={() => setMobileOpen(false)}
                  className="text-slate-300 hover:text-white"
                >
                  <X size={22} />
                </button>

              </div>

              <SidebarContent {...sidebarProps} />

            </div>

          </div>
        )}

        {/* MAIN AREA */}

        <main className="min-w-0 flex-1">

          {/* TOP NAVIGATION */}

          <header className="flex h-20 items-center justify-between border-b border-white/5 px-5 sm:px-8">

            <div className="flex items-center gap-3">

              <button
                type="button"
                aria-label="Open navigation"
                className="text-slate-300 lg:hidden"
                onClick={() => setMobileOpen(true)}
              >
                <Menu size={22} />
              </button>

              <div>

                <p className="text-xs text-slate-500">
                  Workspace / {activeNav}
                </p>

                <h2 className="mt-1 text-lg font-semibold text-white">
                  {activeNav === "Overview"
                    ? "Security Overview"
                    : activeNav}
                </h2>

              </div>

            </div>

            <div className="flex items-center gap-3">

              <div className="hidden items-center gap-2 rounded-full border border-emerald-500/20 bg-emerald-500/5 px-3 py-2 sm:flex">

                <span className="h-2 w-2 rounded-full bg-emerald-400" />

                <span className="text-xs text-emerald-400">
                  Local Mode
                </span>

              </div>

              <button
                type="button"
                onClick={handleSessionLock}
                className="flex items-center gap-2 rounded-lg border border-amber-400/20 bg-amber-400/5 px-3 py-2 text-xs font-semibold text-amber-300 transition hover:bg-amber-400/10"
                title="Lock session and clear the current workspace"
              >
                <Lock size={14} />
                <span className="hidden sm:inline">Lock session</span>
              </button>

              <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-white/10 bg-white/5 text-sm font-bold text-teal-300">
                PS
              </div>

            </div>

          </header>

          <div className="mx-auto max-w-[1500px] space-y-8 p-5 sm:p-8">

            {/* HERO */}

            <section className="relative overflow-hidden rounded-2xl border border-teal-400/15 bg-gradient-to-br from-[#102b32] via-[#101b29] to-[#111827] p-6 sm:p-8">

              <div className="pointer-events-none absolute -right-12 -top-20 h-64 w-64 rounded-full border border-teal-300/10" />

              <div className="pointer-events-none absolute -right-2 -top-10 h-44 w-44 rounded-full border border-teal-300/10" />

              <div className="relative z-10 max-w-2xl">

                <div className="mb-4 inline-flex items-center gap-2 rounded-full border border-teal-300/20 bg-teal-300/10 px-3 py-1.5 text-[10px] font-semibold tracking-wider text-teal-300">

                  <Zap size={12} />

                  PRIVACY-FIRST DATA PROTECTION

                </div>

                <h1 className="text-2xl font-bold text-white sm:text-3xl">

                  Protect sensitive data.

                  <br />

                  <span className="text-teal-400">
                    Control your privacy.
                  </span>

                </h1>

                <p className="mt-3 max-w-xl text-sm leading-6 text-slate-400">

                  Detect, classify and sanitize sensitive information directly
                  inside your browser with PII Sentinel.

                </p>

                <button
                  type="button"
                  onClick={() =>
                    document
                      .getElementById("sanitizer")
                      ?.scrollIntoView({
                        behavior: "smooth",
                      })
                  }
                  className="mt-6 flex items-center gap-2 rounded-xl bg-teal-400 px-5 py-3 text-sm font-bold text-slate-950 transition hover:bg-teal-300"
                >

                  Start sanitizing

                  <ArrowRight size={16} />

                </button>

              </div>

            </section>

            {/* STATISTICS */}

            <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">

              {stats.map((stat) => {

                const Icon = stat.icon;

                return (

                  <div
                    key={stat.label}
                    className="rounded-2xl border border-white/5 bg-[#101722] p-5 transition hover:border-teal-400/20"
                  >

                    <div className="mb-5 flex items-center justify-between">

                      <span className="text-xs text-slate-400">
                        {stat.label}
                      </span>

                      <Icon
                        size={19}
                        className={stat.color}
                      />

                    </div>

                    <h3 className="text-2xl font-bold text-white">
                      {stat.value}
                    </h3>

                    <p className="mt-1 text-[11px] text-slate-500">
                      {stat.detail}
                    </p>

                  </div>

                );

              })}

            </section>

            {/* SANITIZATION WORKSPACE */}

            <section
              id="sanitizer"
              className="scroll-mt-6 space-y-5"
            >

              <div className="flex flex-wrap items-end justify-between gap-3">

                <div>

                  <h2 className="text-lg font-bold text-white">
                    Data Sanitization Workspace
                  </h2>

                  <p className="mt-1 text-xs text-slate-500">
                    Import or paste data to prepare it for analysis.
                  </p>

                </div>

                <button
                  type="button"
                  onClick={loadSample}
                  className="flex items-center gap-2 rounded-lg border border-teal-400/20 bg-teal-400/5 px-3 py-2 text-xs font-semibold text-teal-300 hover:bg-teal-400/10"
                >

                  <Terminal size={15} />

                  Load sample data

                </button>

              </div>

              {/* REDACTION MODE */}

              <div className="rounded-2xl border border-white/10 bg-[#101722] p-4">

                <div className="flex flex-wrap items-center justify-between gap-3">

                  <div>

                    <h3 className="text-sm font-semibold text-white">
                      Redaction mode
                    </h3>

                    <p className="mt-1 text-xs text-slate-500">
                      Choose how detected sensitive values should be transformed.
                    </p>

                  </div>

                  <select
                    value={redactionMode}
                    onChange={(event) =>
                      changeRedactionMode(event.target.value)
                    }
                    className="rounded-lg border border-white/10 bg-[#0b111d] px-3 py-2 text-xs text-slate-200 outline-none focus:border-teal-400/40"
                  >

                    <option value="full">
                      Full Mask
                    </option>

                    <option value="partial">
                      Partial Mask
                    </option>

                    <option value="pseudonymize">
                      Consistent Pseudonymization
                    </option>

                  </select>

                </div>

                <p className="mt-3 text-[10px] leading-5 text-slate-500">

                  {redactionMode === "full" &&
                    "Every detected value is replaced with [REDACTED]."}

                  {redactionMode === "partial" &&
                    "A limited portion is retained for recognition; the remaining characters are masked."}

                  {redactionMode === "pseudonymize" &&
                    "Repeated occurrences of the same detected value receive the same placeholder within this document."}

                </p>

              </div>

              <div className="grid gap-5 xl:grid-cols-2">

                {/* INPUT PANEL */}

                <div className="overflow-hidden rounded-2xl border border-white/10 bg-[#101722]">

                  <div className="flex items-center justify-between border-b border-white/5 px-5 py-4">

                    <div className="flex items-center gap-2">

                      <FileText
                        size={17}
                        className="text-teal-400"
                      />

                      <span className="text-sm font-semibold text-white">
                        Original Input
                      </span>

                    </div>

                    <span className="rounded-md bg-slate-700/30 px-2 py-1 text-[10px] text-slate-400">
                      TXT / CSV
                    </span>

                  </div>

                  <div className="p-4">

                    {/* FILE UPLOAD */}

                    <label
                      htmlFor="file-upload"
                      className="flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed border-slate-700 bg-[#0b111d] px-4 py-5 text-center transition hover:border-teal-400/40 hover:bg-teal-400/5"
                    >

                      <div className="mb-2 rounded-xl bg-teal-400/10 p-3 text-teal-400">

                        <Upload size={22} />

                      </div>

                      <span className="text-xs font-semibold text-slate-200">
                        Click to upload your file
                      </span>

                      <span className="mt-1 text-[10px] text-slate-500">
                        TXT or CSV Â· Maximum 5 MB
                      </span>

                      <input
                        ref={fileInput}
                        id="file-upload"
                        type="file"
                        accept=".txt,.csv"
                        className="hidden"
                        onChange={(event) =>
                          handleFile(event.target.files?.[0])
                        }
                      />

                    </label>

                    {/* DIVIDER */}

                    <div className="my-4 flex items-center gap-3">

                      <div className="h-px flex-1 bg-white/5" />

                      <span className="text-[10px] text-slate-600">
                        OR PASTE TEXT
                      </span>

                      <div className="h-px flex-1 bg-white/5" />

                    </div>

                    {/* TEXT INPUT */}

                    <textarea
                      value={text}
                      onChange={(event) =>
                        handleTextChange(event.target.value)
                      }
                      placeholder="Paste your raw text here..."
                      spellCheck="false"
                      className="h-64 w-full resize-y rounded-xl border border-white/5 bg-[#0b111d] p-4 font-mono text-xs leading-6 text-slate-300 outline-none placeholder:text-slate-600 focus:border-teal-400/40"
                    />

                    <div className="mt-3 flex flex-wrap items-center justify-between gap-3">

                      <span className="text-[10px] text-slate-500">
                        {text.length.toLocaleString()} characters
                      </span>

                      <button
                        type="button"
                        onClick={clearInput}
                        className="flex items-center gap-1.5 text-xs text-slate-500 hover:text-red-400"
                      >

                        <Trash2 size={13} />

                        Clear input

                      </button>

                    </div>

                  </div>

                  {/* SELECTED FILE */}

                  {fileName && (

                    <div className="mx-4 mb-4 flex items-center gap-3 rounded-lg border border-teal-400/10 bg-teal-400/5 p-3">

                      <FileText
                        size={17}
                        className="text-teal-400"
                      />

                      <div className="min-w-0 flex-1">

                        <p className="truncate text-xs text-slate-200">
                          {fileName}
                        </p>

                        <p className="text-[10px] text-slate-500">
                          {formatBytes(fileSize)}
                        </p>

                      </div>

                      <CheckCircle2
                        size={16}
                        className="text-emerald-400"
                      />

                    </div>

                  )}

                  {/* FILE ERROR */}

                  {fileError && (

                    <div className="mx-4 mb-4 flex items-center gap-2 rounded-lg border border-red-400/20 bg-red-400/5 p-3 text-xs text-red-300">

                      <AlertCircle size={15} />

                      {fileError}

                    </div>

                  )}

                </div>

                {/* DETECTION RESULTS */}

                <div className="flex flex-col overflow-hidden rounded-2xl border border-white/10 bg-[#101722]">

                  <div className="flex items-center justify-between border-b border-white/5 px-5 py-4">

                    <div className="flex items-center gap-2">

                      <Eye
                        size={17}
                        className="text-blue-400"
                      />

                      <span className="text-sm font-semibold text-white">
                        Detection Results
                      </span>

                    </div>

                    <span className="rounded-md bg-teal-400/10 px-2 py-1 text-[10px] text-teal-300">
                      CLIENT-SIDE
                    </span>

                  </div>

                  <div className="flex-1 p-5">

                    {!hasAnalyzed ? (

                      <div className="flex h-full min-h-64 flex-col items-center justify-center text-center">

                        <div className="mb-5 flex h-20 w-20 items-center justify-center rounded-2xl border border-teal-400/10 bg-teal-400/5">

                          <ScanSearch
                            size={36}
                            className="text-teal-400"
                          />

                        </div>

                        <h3 className="text-base font-semibold text-white">
                          Ready for PII Analysis
                        </h3>

                        <p className="mt-2 max-w-xs text-xs leading-6 text-slate-500">

                          Load sample data or paste text, then analyze it to
                          identify sensitive information.

                        </p>

                      </div>

                    ) : (

                      <div>

                        <div className="mb-4 flex items-center justify-between">

                          <div>

                            <p className="text-2xl font-bold text-white">
                              {detections.length}
                            </p>

                            <p className="text-xs text-slate-500">
                              Detected entities
                            </p>

                          </div>

                          <span className="rounded-lg border border-emerald-400/20 bg-emerald-400/5 px-3 py-2 text-xs text-emerald-300">
                            Analysis complete
                          </span>

                        </div>

                        {detections.length === 0 ? (

                          <p className="rounded-lg bg-white/5 p-4 text-sm text-slate-400">
                            No matching PII patterns were detected.
                          </p>

                        ) : (

                          <div className="max-h-64 space-y-2 overflow-y-auto">

                            {detections.map((item, index) => (

                              <div
                                key={`${item.type}-${item.start}-${index}`}
                                className="flex items-center justify-between gap-3 rounded-lg border border-white/5 bg-[#0b111d] p-3"
                              >

                                <div className="min-w-0">

                                  <p className="text-xs font-semibold text-teal-300">
                                    {item.label}
                                  </p>

                                  <p className="truncate font-mono text-xs text-slate-300">
                                    {item.value}
                                  </p>

                                </div>

                                <span className="shrink-0 text-[10px] text-slate-500">
                                  {item.start}â€“{item.end}
                                </span>

                              </div>

                            ))}

                          </div>

                        )}

                        {/* ENTITY COUNTS */}

                        <div className="mt-5 border-t border-white/5 pt-4">

                          <p className="mb-3 text-xs font-semibold text-slate-300">
                            Entity counts
                          </p>

                          <div className="grid grid-cols-2 gap-2">

                            {Object.entries(detectionCounts).map(
                              ([type, count]) => (

                                <div
                                  key={type}
                                  className="rounded-lg bg-white/5 p-3"
                                >

                                  <p className="text-xs text-slate-400">
                                    {type.replace("_", " ")}
                                  </p>

                                  <p className="mt-1 text-lg font-bold text-white">
                                    {count}
                                  </p>

                                </div>

                              )
                            )}

                          </div>

                        </div>

                      </div>

                    )}

                  </div>

                  {/* ANALYZE BUTTON */}

                  <div className="border-t border-white/5 p-4">

                    <button
                      type="button"
                      disabled={!text.trim()}
                      onClick={analyzeText}
                      className="flex w-full items-center justify-center gap-2 rounded-xl bg-teal-400 py-3 text-sm font-bold text-slate-950 transition hover:bg-teal-300 disabled:cursor-not-allowed disabled:opacity-30"
                    >

                      <ScanSearch size={17} />

                      Analyze PII

                      <ArrowRight size={16} />

                    </button>

                    <p className="mt-2 text-center text-[10px] text-slate-600">
                      Detection runs locally in your browser.
                    </p>

                  </div>

                </div>

              </div>

              {/* ================================== */}
              {/* SANITIZATION COMPARISON            */}
              {/* ================================== */}

              {hasAnalyzed && (

                <section className="overflow-hidden rounded-2xl border border-teal-400/15 bg-[#101722]">

                  <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/5 px-5 py-4">

                    <div>

                      <h3 className="text-sm font-semibold text-white">
                        Sanitization Comparison
                      </h3>

                      <p className="mt-1 text-[10px] text-slate-500">

                        Original and transformed text Â·{" "}
                        {redactionLog.length} replacement(s)

                      </p>

                    </div>

                    <button
                      type="button"
                      onClick={downloadSanitized}
                      className="flex items-center gap-2 rounded-lg bg-teal-400 px-3 py-2 text-xs font-bold text-slate-950 transition hover:bg-teal-300"
                    >

                      <Download size={15} />

                      Download sanitized file

                    </button>

                  </div>

                  {/* ORIGINAL AND SANITIZED TEXT */}

                  <div className="grid gap-4 p-4 xl:grid-cols-2">

                    <div className="min-w-0">

                      <p className="mb-2 text-xs font-semibold text-slate-400">
                        ORIGINAL TEXT
                      </p>

                      <pre className="max-h-80 min-h-48 overflow-auto whitespace-pre-wrap break-words rounded-xl border border-white/5 bg-[#0b111d] p-4 font-mono text-xs leading-6 text-slate-300">
                        {text}
                      </pre>

                    </div>

                    <div className="min-w-0">

                      <p className="mb-2 text-xs font-semibold text-teal-300">
                        SANITIZED OUTPUT
                      </p>

                      <pre className="max-h-80 min-h-48 overflow-auto whitespace-pre-wrap break-words rounded-xl border border-teal-400/10 bg-[#0b111d] p-4 font-mono text-xs leading-6 text-emerald-200">
                        {sanitizedText}
                      </pre>

                    </div>

                  </div>

                  {/* REDACTION AUDIT */}

                  <div className="border-t border-white/5 px-5 py-4">

                    <p className="mb-2 text-xs font-semibold text-slate-300">
                      Redaction audit
                    </p>

                    {redactionLog.length === 0 ? (

                      <p className="text-xs text-slate-500">
                        No replacements were necessary because no PII
                        patterns were detected.
                      </p>

                    ) : (

                      <div className="flex flex-wrap gap-2">

                        {Object.entries(

                          redactionLog.reduce((counts, item) => {

                            counts[item.type] =
                              (counts[item.type] || 0) + 1;

                            return counts;

                          }, {})

                        ).map(([type, count]) => (

                          <span
                            key={type}
                            className="rounded-lg border border-white/5 bg-white/5 px-3 py-2 text-[10px] text-slate-300"
                          >

                            {type.replace("_", " ")}: {count}

                          </span>

                        ))}

                      </div>

                    )}

                  </div>

                </section>

              )}

              {/* ================================== */}
              {/* PHASE 6 ENCRYPTION AND KEY MANAGEMENT WORKSPACE        */}
              {/* ================================== */}

              {hasAnalyzed && (
                <section className="overflow-hidden rounded-2xl border border-blue-400/20 bg-[#101722]">
                  <div className="border-b border-white/5 px-5 py-4">
                    <div className="flex items-center gap-2">
                      <Lock size={17} className="text-blue-400" />
                      <h3 className="text-sm font-semibold text-white">
                        Secure PII Encryption
                      </h3>
                      <span className="rounded-md bg-blue-400/10 px-2 py-1 text-[10px] text-blue-300">
                        PHASE 6 · ENVELOPE ENCRYPTION
                      </span>
                    </div>
                    <p className="mt-2 text-xs leading-5 text-slate-400">
                      Encrypt detected PII values with a passphrase. Ordinary
                      text outside detected PII remains readable and is not
                      encrypted by this feature.
                    </p>
                  </div>

                  <div className="grid gap-5 p-5 xl:grid-cols-2">
                    <div className="min-w-0 space-y-3">
                      <div>
                        <h4 className="text-sm font-semibold text-white">
                          Encrypt detected values
                        </h4>
                        <p className="mt-1 text-[11px] text-slate-500">
                          Use a strong passphrase of at least 12 characters.
                          Keep it safe; it is required for decryption.
                        </p>
                      </div>

                      <label className="block text-xs text-slate-400" htmlFor="encryption-passphrase">
                        Encryption passphrase
                      </label>
                      <input
                        id="encryption-passphrase"
                        type="password"
                        autoComplete="new-password"
                        value={encryptionPassphrase}
                        onChange={(event) => setEncryptionPassphrase(event.target.value)}
                        placeholder="Enter a strong passphrase (12+ characters)"
                        className="w-full rounded-lg border border-white/10 bg-[#0b111d] px-3 py-3 text-xs text-slate-200 outline-none focus:border-blue-400/40"
                      />

                      <button
                        type="button"
                        onClick={handleEncryptPII}
                        disabled={detections.length === 0 || encryptionPassphrase.length < 12}
                        className="flex w-full items-center justify-center gap-2 rounded-xl bg-blue-400 py-3 text-sm font-bold text-slate-950 transition hover:bg-blue-300 disabled:cursor-not-allowed disabled:opacity-30"
                      >
                        <Lock size={16} />
                        Encrypt {detections.length} detected value(s)
                      </button>

                      {encryptionError && (
                        <p role="alert" className="rounded-lg border border-red-400/20 bg-red-400/5 p-3 text-xs text-red-300">
                          {encryptionError}
                        </p>
                      )}

                      {encryptedText && (
                        <div className="space-y-3 rounded-xl border border-blue-400/15 bg-blue-400/5 p-3">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="text-xs font-semibold text-blue-300">
                              Encryption complete
                            </span>
                            <button
                              type="button"
                              onClick={downloadEncrypted}
                              className="flex items-center gap-2 rounded-lg bg-blue-400 px-3 py-2 text-xs font-bold text-slate-950 hover:bg-blue-300"
                            >
                              <Download size={14} />
                              Download encrypted file
                            </button>
                          </div>

                          {encryptionMetadata && (
                            <div className="grid grid-cols-2 gap-2 text-[11px]">
                              <div className="rounded-lg bg-black/20 p-2">
                                <p className="text-slate-500">Algorithm</p>
                                <p className="mt-1 font-semibold text-slate-200">
                                  {encryptionMetadata.algorithm}
                                </p>
                              </div>
                              <div className="rounded-lg bg-black/20 p-2">
                                <p className="text-slate-500">Encrypted values</p>
                                <p className="mt-1 font-semibold text-slate-200">
                                  {encryptionMetadata.totalEncryptions}
                                </p>
                              </div>
                              <div className="col-span-2 rounded-lg bg-black/20 p-2">
                                <p className="text-slate-500">Key derivation</p>
                                <p className="mt-1 font-semibold text-slate-200">
                                  {encryptionMetadata.kdf} Â· {encryptionMetadata.iterations?.toLocaleString()} iterations
                                </p>
                              </div>
                            </div>
                          )}

                          <pre className="max-h-52 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-white/5 bg-[#0b111d] p-3 font-mono text-[10px] leading-5 text-blue-200">{encryptedText}</pre>

                          <p className="text-[10px] leading-5 text-slate-500">
                            The encrypted payload includes a version header,
                            salt and authenticated ciphertext tokens. Store
                            the passphrase separately from this file.
                          </p>
                        </div>
                      )}

                      {encryptionAudit.length > 0 && (
                        <div className="flex flex-wrap gap-2">
                          {encryptionAudit.map((item, index) => (
                            <span
                              key={`${item.type}-${item.start}-${index}`}
                              className="rounded-md border border-blue-400/10 bg-blue-400/5 px-2 py-1 text-[10px] text-blue-200"
                            >
                              {item.type}: encrypted
                            </span>
                          ))}
                        </div>
                      )}
                    </div>

                    <div className="min-w-0 space-y-3">
                      <div>
                        <h4 className="text-sm font-semibold text-white">
                          Decrypt protected values
                        </h4>
                        <p className="mt-1 text-[11px] text-slate-500">
                          The encrypted output is loaded here automatically.
                          You can also paste an encrypted payload from a file.
                        </p>
                      </div>

                      <label className="block text-xs text-slate-400" htmlFor="decryption-input">
                        Encrypted payload
                      </label>
                      <textarea
                        id="decryption-input"
                        value={decryptionInput}
                        onChange={(event) => {
                          setDecryptionInput(event.target.value);
                          setDecryptedText("");
                          setDecryptionStatus("");
                          setDecryptionError("");
                        }}
                        placeholder="Paste the complete PII Sentinel encrypted payload here..."
                        spellCheck="false"
                        className="h-32 w-full resize-y rounded-lg border border-white/10 bg-[#0b111d] p-3 font-mono text-[10px] leading-5 text-slate-300 outline-none focus:border-blue-400/40"
                      />

                      <label className="block text-xs text-slate-400" htmlFor="decryption-passphrase">
                        Decryption passphrase
                      </label>
                      <input
                        id="decryption-passphrase"
                        type="password"
                        autoComplete="current-password"
                        value={decryptionPassphrase}
                        onChange={(event) => setDecryptionPassphrase(event.target.value)}
                        placeholder="Enter the original encryption passphrase"
                        className="w-full rounded-lg border border-white/10 bg-[#0b111d] px-3 py-3 text-xs text-slate-200 outline-none focus:border-blue-400/40"
                      />

                      <button
                        type="button"
                        onClick={handleDecryptPII}
                        disabled={!decryptionInput.trim() || decryptionPassphrase.length < 12}
                        className="flex w-full items-center justify-center gap-2 rounded-xl border border-blue-400/20 bg-blue-400/10 py-3 text-sm font-semibold text-blue-200 transition hover:bg-blue-400/15 disabled:cursor-not-allowed disabled:opacity-30"
                      >
                        <Unlock size={16} />
                        Decrypt PII
                      </button>

                      {decryptionError && (
                        <p role="alert" className="rounded-lg border border-red-400/20 bg-red-400/5 p-3 text-xs text-red-300">
                          {decryptionError}
                        </p>
                      )}

                      {decryptionStatus && (
                        <p role="status" className="rounded-lg border border-emerald-400/20 bg-emerald-400/5 p-3 text-xs text-emerald-300">
                          {decryptionStatus}
                        </p>
                      )}

                      {decryptedText && (
                        <div className="rounded-xl border border-emerald-400/15 bg-emerald-400/5 p-3">
                          <p className="mb-2 text-xs font-semibold text-emerald-300">
                            Restored content
                          </p>
                          <pre className="max-h-52 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-white/5 bg-[#0b111d] p-3 font-mono text-[10px] leading-5 text-emerald-100">{decryptedText}</pre>
                        </div>
                      )}
                    </div>
                  </div>
                </section>
              )}

              {/* ================================== */}
              {/* PHASE 6.2 LOCAL KEY MANAGEMENT      */}
              {/* ================================== */}

              {hasAnalyzed && (encryptedText || decryptionInput.trim()) && (
                <section className="overflow-hidden rounded-2xl border border-teal-400/20 bg-[#101722]">
                  <div className="border-b border-white/5 px-5 py-4">
                    <div className="flex flex-wrap items-center gap-2">
                      <LockKeyhole size={17} className="text-teal-400" />
                      <h3 className="text-sm font-semibold text-white">
                        Local Key Management
                      </h3>
                      <span className="rounded-md bg-teal-400/10 px-2 py-1 text-[10px] text-teal-300">
                        PHASE 6.2 · PASSPHRASE ROTATION
                      </span>
                    </div>
                    <p className="mt-2 text-xs leading-5 text-slate-400">
                      Change the passphrase protecting the data encryption key. The existing PII ciphertext is not re-encrypted.
                    </p>
                  </div>

                  <div className="grid gap-5 p-5 xl:grid-cols-2">
                    <div className="space-y-3">
                      <div>
                        <h4 className="text-sm font-semibold text-white">Rotate passphrase</h4>
                        <p className="mt-1 text-[11px] text-slate-500">
                          Enter the current passphrase and choose a different new passphrase of at least 12 characters.
                        </p>
                      </div>

                      <label htmlFor="rotation-current-passphrase" className="block text-xs text-slate-400">
                        Current passphrase
                      </label>
                      <input
                        id="rotation-current-passphrase"
                        type="password"
                        autoComplete="current-password"
                        value={rotationCurrentPassphrase}
                        onChange={(event) => setRotationCurrentPassphrase(event.target.value)}
                        placeholder="Current encryption passphrase"
                        className="w-full rounded-lg border border-white/10 bg-[#0b111d] px-3 py-3 text-xs text-slate-200 outline-none focus:border-teal-400/40"
                      />

                      <label htmlFor="rotation-new-passphrase" className="block text-xs text-slate-400">
                        New passphrase
                      </label>
                      <input
                        id="rotation-new-passphrase"
                        type="password"
                        autoComplete="new-password"
                        value={rotationNewPassphrase}
                        onChange={(event) => setRotationNewPassphrase(event.target.value)}
                        placeholder="New passphrase (12+ characters)"
                        className="w-full rounded-lg border border-white/10 bg-[#0b111d] px-3 py-3 text-xs text-slate-200 outline-none focus:border-teal-400/40"
                      />

                      <label htmlFor="rotation-confirm-passphrase" className="block text-xs text-slate-400">
                        Confirm new passphrase
                      </label>
                      <input
                        id="rotation-confirm-passphrase"
                        type="password"
                        autoComplete="new-password"
                        value={rotationConfirmPassphrase}
                        onChange={(event) => setRotationConfirmPassphrase(event.target.value)}
                        placeholder="Confirm new passphrase"
                        className="w-full rounded-lg border border-white/10 bg-[#0b111d] px-3 py-3 text-xs text-slate-200 outline-none focus:border-teal-400/40"
                      />

                      <button
                        type="button"
                        onClick={handleRotatePassphrase}
                        disabled={isRotating || !rotationCurrentPassphrase || rotationNewPassphrase.length < 12 || rotationConfirmPassphrase.length < 12}
                        className="flex w-full items-center justify-center gap-2 rounded-xl bg-teal-400 py-3 text-sm font-bold text-slate-950 transition hover:bg-teal-300 disabled:cursor-not-allowed disabled:opacity-30"
                      >
                        <LockKeyhole size={16} />
                        {isRotating ? "Rotating passphrase..." : "Rotate encryption passphrase"}
                      </button>

                      {rotationError && (
                        <p role="alert" className="rounded-lg border border-red-400/20 bg-red-400/5 p-3 text-xs text-red-300">
                          {rotationError}
                        </p>
                      )}

                      {rotationStatus && (
                        <div className="space-y-3 rounded-lg border border-emerald-400/20 bg-emerald-400/5 p-3">
                          <p role="status" className="text-xs leading-5 text-emerald-300">
                            {rotationStatus}
                          </p>
                          <button
                            type="button"
                            onClick={downloadEncrypted}
                            className="flex items-center gap-2 rounded-lg bg-emerald-400 px-3 py-2 text-xs font-bold text-slate-950 hover:bg-emerald-300"
                          >
                            <Download size={14} />
                            Download rotated encrypted file
                          </button>
                        </div>
                      )}
                    </div>

                    <div className="space-y-3">
                      <h4 className="text-sm font-semibold text-white">Key architecture</h4>
                      <div className="grid grid-cols-2 gap-2 text-[11px]">
                        <div className="rounded-lg bg-[#0b111d] p-3">
                          <p className="text-slate-500">Key encryption key</p>
                          <p className="mt-1 font-semibold text-slate-200">{getKeyManagerInfo().keyEncryptionKey}</p>
                        </div>
                        <div className="rounded-lg bg-[#0b111d] p-3">
                          <p className="text-slate-500">Data encryption key</p>
                          <p className="mt-1 font-semibold text-slate-200">{getKeyManagerInfo().dataEncryptionKey}</p>
                        </div>
                        <div className="rounded-lg bg-[#0b111d] p-3">
                          <p className="text-slate-500">Key storage</p>
                          <p className="mt-1 font-semibold text-slate-200">{getKeyManagerInfo().storage}</p>
                        </div>
                        <div className="rounded-lg bg-[#0b111d] p-3">
                          <p className="text-slate-500">Format version</p>
                          <p className="mt-1 font-semibold text-slate-200">{getKeyManagerInfo().version}</p>
                        </div>
                      </div>
                      <div className="rounded-lg border border-amber-400/10 bg-amber-400/5 p-3">
                        <p className="text-xs font-semibold text-amber-300">Important</p>
                        <p className="mt-1 text-[11px] leading-5 text-slate-400">
                          Rotation changes the key that wraps the DEK. It does not repair a compromised DEK. Keep the downloaded rotated file and new passphrase safe; the previous payload still uses the old passphrase.
                        </p>
                      </div>
                    </div>
                  </div>
                </section>
              )}

            </section>

            {/* PRIVACY STATUS */}

            <section className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-emerald-400/10 bg-emerald-400/5 p-4">

              <div className="flex items-center gap-3">

                <LockKeyhole
                  size={20}
                  className="text-emerald-400"
                />

                <div>

                  <p className="text-xs font-semibold text-emerald-300">
                    Privacy-first architecture
                  </p>

                  <p className="mt-1 text-[10px] text-slate-500">
                    Input processing stays in the browser.
                  </p>

                </div>

              </div>

              <span className="text-[10px] text-slate-500">
                PII SENTINEL Â· 0.1.0
              </span>

            </section>

            {/* FOOTER */}

            <footer className="pb-3 text-center text-[10px] text-slate-600">
              Built for privacy engineering and cybersecurity.
            </footer>

          </div>

        </main>

      </div>

    </div>
  );
}

export default App;


