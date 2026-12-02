
const MODES = ["full", "partial", "pseudonymize"];

// Normalize detected entity types.
function getType(entity) {
  return String(entity.type || entity.label || "PII")
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, "_");
}

// Partial masking: preserve first and last alphanumeric characters.
function partialMask(value) {
  const chars = [...value];

  const indexes = chars
    .map((char, index) =>
      /[a-zA-Z0-9]/.test(char) ? index : -1
    )
    .filter(index => index !== -1);

  if (indexes.length <= 2) {
    return chars.map((char, index) =>
      indexes.includes(index) ? "*" : char
    ).join("");
  }

  const first = indexes[0];
  const last = indexes[indexes.length - 1];

  return chars.map((char, index) => {
    if (!/[a-zA-Z0-9]/.test(char)) return char;

    if (index === first || index === last) {
      return char;
    }

    return "*";
  }).join("");
}

// Generate consistent pseudonyms.
function pseudonym(value, type, state) {
  const key = `${type}:${value.toLowerCase()}`;

  if (!state.map.has(key)) {
    const count = (state.counts.get(type) || 0) + 1;

    state.counts.set(type, count);

    state.map.set(
      key,
      `[${type}_${count}]`
    );
  }

  return state.map.get(key);
}

// Validate and sanitize detected entities.
function validateDetections(text, detections) {
  return detections
    .filter(item => {
      return (
        item &&
        typeof item.value === "string" &&
        Number.isInteger(item.start) &&
        Number.isInteger(item.end) &&
        item.start >= 0 &&
        item.end > item.start &&
        item.end <= text.length &&
        text.slice(item.start, item.end) === item.value
      );
    })
    .map(item => ({
      ...item,
      type: getType(item)
    }));
}

// Remove overlapping detections.
function removeOverlaps(detections) {
  const sorted = [...detections].sort(
    (a, b) =>
      a.start - b.start ||
      b.priority - a.priority ||
      (b.end - b.start) - (a.end - a.start)
  );

  const accepted = [];
  let previousEnd = -1;

  for (const item of sorted) {
    if (item.start < previousEnd) {
      continue;
    }

    accepted.push(item);
    previousEnd = item.end;
  }

  return accepted;
}

// Main redaction engine.
export function redactPII(text, detections, mode = "full") {
  if (typeof text !== "string") {
    throw new TypeError("Input must be a string");
  }

  if (!Array.isArray(detections)) {
    throw new TypeError("Detections must be an array");
  }

  if (!MODES.includes(mode)) {
    throw new Error(`Invalid redaction mode: ${mode}`);
  }

  // State for consistent pseudonymization.
  const state = {
    map: new Map(),
    counts: new Map()
  };

  // Validate detections.
  const validDetections = validateDetections(
    text,
    detections
  );

  // Resolve overlapping detections.
  const entities = removeOverlaps(validDetections);

  const audit = [];

  let sanitizedText = text;

  // Process from right to left to preserve offsets.
  for (const item of [...entities].reverse()) {
    let replacement;

    switch (mode) {
      case "full":
        replacement = "[REDACTED]";
        break;

      case "partial":
        replacement = partialMask(item.value);
        break;

      case "pseudonymize":
        replacement = pseudonym(
          item.value,
          item.type,
          state
        );
        break;
    }

    sanitizedText =
      sanitizedText.slice(0, item.start) +
      replacement +
      sanitizedText.slice(item.end);

    audit.push({
      type: item.type,
      label: item.label || item.type,
      originalLength: item.value.length,
      start: item.start,
      end: item.end,
      replacement,
      mode
    });
  }

  // Restore original document order.
  audit.sort((a, b) => a.start - b.start);

  return {
    sanitizedText,
    audit,
    totalRedactions: audit.length,
    mode
  };
}

export default redactPII;
