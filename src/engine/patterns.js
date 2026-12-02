
export const PII_PATTERNS = {
  EMAIL: {
    label: "Email Address",
    regex: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,
    priority: 100,
    context: ["email", "e-mail", "mail address", "contact email"],
  },

  PHONE: {
    label: "Indian Phone Number",
    regex: /(?<!\d)(?:(?:\+91|0091|91)[ -]?)?[6-9]\d{9}(?!\d)/g,
    priority: 60,
    context: ["phone", "mobile", "contact number", "telephone", "cell"],
  },

  IPV4: {
    label: "IPv4 Address",
    regex: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    priority: 50,
    context: ["ip", "ip address", "ipv4", "server address", "host"],
  },

  PAN: {
    label: "Indian PAN",
    regex: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/gi,
    priority: 80,
    context: ["pan", "pan number", "permanent account number", "tax id"],
  },

  AADHAAR: {
    label: "Aadhaar Number",
    regex: /(?<!\d)(?:\d{4}[ -]?){2}\d{4}(?!\d)/g,
    priority: 90,
    context: ["aadhaar", "aadhar", "uid", "uidai", "identity number"],
  },

  CREDIT_CARD: {
    label: "Credit Card Number",
    regex: /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g,
    priority: 100,
    context: ["credit card", "card number", "debit card", "card no"],
  },

  GSTIN: {
    label: "Indian GSTIN",
    regex: /\b[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b/gi,
    priority: 85,
    context: ["gstin", "gst number", "gst identification", "gst registration"],
  },

  IFSC: {
    label: "Indian IFSC Code",
    regex: /\b[A-Z]{4}0[A-Z0-9]{6}\b/gi,
    priority: 65,
    context: ["ifsc", "bank code", "branch code"],
  },

  UPI: {
    label: "UPI ID",
    regex: /\b[a-zA-Z0-9._-]{2,256}@[a-zA-Z][a-zA-Z0-9-]{1,63}(?![a-zA-Z0-9.-])/g,
    priority: 70,
    context: ["upi", "upi id", "vpa", "payment address"],
  },
};
