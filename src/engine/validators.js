
export function validateIPv4(ip) {
  const parts = ip.split(".");

  if (parts.length !== 4) return false;

  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;

    const number = Number(part);
    return number >= 0 && number <= 255;
  });
}

export function validateLuhn(value) {
  const digits = value.replace(/\D/g, "");

  if (!/^\d{13,19}$/.test(digits)) return false;

  let sum = 0;
  let doubleDigit = false;

  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = Number(digits[i]);

    if (doubleDigit) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }

    sum += digit;
    doubleDigit = !doubleDigit;
  }

  return sum % 10 === 0;
}

export function validateIndianPhone(value) {
  const digits = value.replace(/\D/g, "");

  let normalized = digits;

  if (digits.startsWith("0091") && digits.length === 14) {
    normalized = digits.slice(4);
  } else if (digits.startsWith("91") && digits.length === 12) {
    normalized = digits.slice(2);
  }

  return /^[6-9]\d{9}$/.test(normalized);
}

// Verhoeff checksum tables
const VERHOEFF_D = [
  [0,1,2,3,4,5,6,7,8,9],
  [1,2,3,4,0,6,7,8,9,5],
  [2,3,4,0,1,7,8,9,5,6],
  [3,4,0,1,2,8,9,5,6,7],
  [4,0,1,2,3,9,5,6,7,8],
  [5,9,8,7,6,0,4,3,2,1],
  [6,5,9,8,7,1,0,4,3,2],
  [7,6,5,9,8,2,1,0,4,3],
  [8,7,6,5,9,3,2,1,0,4],
  [9,8,7,6,5,4,3,2,1,0],
];

const VERHOEFF_P = [
  [0,1,2,3,4,5,6,7,8,9],
  [1,5,7,6,2,8,3,0,9,4],
  [5,8,0,3,7,9,6,1,4,2],
  [8,9,1,6,0,4,3,5,2,7],
  [9,4,5,3,1,2,6,8,7,0],
  [4,2,8,6,5,7,3,9,0,1],
  [2,7,9,3,8,0,6,4,1,5],
  [7,0,4,6,9,1,3,2,5,8],
];

export function validateAadhaarFormat(value) {
  const digits = value.replace(/\D/g, "");

  if (!/^\d{12}$/.test(digits)) return false;

  if (/^(\d)\1{11}$/.test(digits)) return false;

  // Verhoeff checksum validation
  let checksum = 0;

  for (let i = 0; i < digits.length; i++) {
    const digit = Number(digits[digits.length - 1 - i]);

    checksum = VERHOEFF_D[checksum][
      VERHOEFF_P[i % 8][digit]
    ];
  }

  return checksum === 0;
}

export function validateGSTIN(value) {
  const gstin = value.trim().toUpperCase();

  if (!/^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$/.test(gstin)) {
    return false;
  }

  return true;
}


export function validateIFSC(value) {
  const ifsc = value.trim().toUpperCase();

  return /^[A-Z]{4}0[A-Z0-9]{6}$/.test(ifsc);
}
