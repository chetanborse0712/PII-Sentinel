
import { detectPII } from "./detector.js";
import { redactPII } from "./redactor.js";

const MAX_FILE_SIZE = 5 * 1024 * 1024;

const SUPPORTED_EXTENSIONS = [".txt", ".csv"];

// Validate uploaded file.
export function validateFile(file) {
  if (!file || typeof file.text !== "function") {
    throw new TypeError("Invalid file supplied");
  }

  if (!file.name || typeof file.name !== "string") {
    throw new Error("File name is missing");
  }

  const extension = file.name
    .slice(file.name.lastIndexOf("."))
    .toLowerCase();

  if (!SUPPORTED_EXTENSIONS.includes(extension)) {
    throw new Error("Unsupported file format. Upload TXT or CSV.");
  }

  if (file.size > MAX_FILE_SIZE) {
    throw new Error("File exceeds the maximum size of 5 MB.");
  }

  if (file.size === 0) {
    throw new Error("The uploaded file is empty.");
  }

  return {
    extension,
    size: file.size
  };
}

// Read and process uploaded file.
export async function processFile(file, mode = "full") {
  const fileInfo = validateFile(file);

  // Extract file content.
  const originalText = await file.text();

  if (!originalText.trim()) {
    throw new Error("The uploaded file contains no readable text.");
  }

  // Detect PII entities.
  const detections = detectPII(originalText);

  // Sanitize detected entities.
  const result = redactPII(
    originalText,
    detections,
    mode
  );

  // Generate entity statistics.
  const entityCounts = {};

  for (const item of result.audit) {
    entityCounts[item.type] =
      (entityCounts[item.type] || 0) + 1;
  }

  const sanitizedName = file.name.replace(
    /\.(txt|csv)$/i,
    ".sanitized.$1"
  );

  return {
    originalName: file.name,
    sanitizedName,
    extension: fileInfo.extension,
    fileSize: fileInfo.size,

    originalText,
    sanitizedText: result.sanitizedText,

    detections,
    audit: result.audit,

    totalDetections: detections.length,
    totalRedactions: result.totalRedactions,

    entityCounts,
    mode
  };
}

// Download sanitized output.
export function downloadSanitizedFile(result) {
  if (
    !result ||
    typeof result.sanitizedText !== "string" ||
    typeof result.sanitizedName !== "string"
  ) {
    throw new TypeError("Invalid sanitization result");
  }

  const blob = new Blob(
    [result.sanitizedText],
    {
      type: result.extension === ".csv"
        ? "text/csv;charset=utf-8"
        : "text/plain;charset=utf-8"
    }
  );

  const url = URL.createObjectURL(blob);

  const link = document.createElement("a");

  link.href = url;
  link.download = result.sanitizedName;

  document.body.appendChild(link);
  link.click();
  link.remove();

  URL.revokeObjectURL(url);
}
