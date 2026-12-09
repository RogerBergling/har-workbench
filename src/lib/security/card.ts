export interface CardBrandMatch {
  brand: string
  digits: string
}

const CARD_BRANDS: Array<{
  brand: string
  lengths: number[]
  matches: (digits: string) => boolean
}> = [
  {
    brand: 'Visa',
    lengths: [13, 16, 19],
    matches: (digits) => /^4/.test(digits),
  },
  {
    brand: 'Mastercard',
    lengths: [16],
    matches: (digits) => /^(5[1-5]|2(?:2(?:2[1-9]|[3-9]\d)|[3-6]\d{2}|7(?:[01]\d|20)))/.test(digits),
  },
  {
    brand: 'American Express',
    lengths: [15],
    matches: (digits) => /^3[47]/.test(digits),
  },
  {
    brand: 'Discover',
    lengths: [16, 19],
    matches: (digits) => /^(6011|65|64[4-9])/.test(digits),
  },
  {
    brand: 'Diners Club',
    lengths: [14, 16, 19],
    matches: (digits) => /^(300|301|302|303|304|305|3095|36|38|39)/.test(digits),
  },
  {
    brand: 'JCB',
    lengths: [16, 17, 18, 19],
    matches: (digits) => /^35(?:2[89]|[3-8]\d)/.test(digits),
  },
  {
    brand: 'UnionPay',
    lengths: [16, 17, 18, 19],
    matches: (digits) => /^62/.test(digits),
  },
  {
    brand: 'Maestro',
    lengths: [12, 13, 14, 15, 16, 17, 18, 19],
    matches: (digits) => /^(5018|5020|5038|5893|6304|6759|676[1-3])/.test(digits),
  },
]

/** Checks the Luhn checksum on a digit string of plausible card length. */
export function luhnValid(value: string): boolean {
  const digits = value.replace(/\D/g, '')
  if (digits.length < 13 || digits.length > 19) return false
  let sum = 0
  let double = false
  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let digit = digits.charCodeAt(index) - 48
    if (double) {
      digit *= 2
      if (digit > 9) digit -= 9
    }
    sum += digit
    double = !double
  }
  return sum % 10 === 0
}

/** 13-digit Unix epoch milliseconds in the 2000–2100 range are timestamps, not cards. */
export function timestampLike(value: string): boolean {
  const digits = value.replace(/\D/g, '')
  if (digits.length !== 13 || !digits.startsWith('1')) return false
  const numeric = Number(digits)
  return numeric >= 946_684_800_000 && numeric <= 4_102_444_800_000
}

/** Returns the issuer only when the number has a known card prefix and length. */
export function cardBrand(value: string): string | null {
  const digits = value.replace(/\D/g, '')
  if (digits.length < 13 || digits.length > 19) return null
  for (const candidate of CARD_BRANDS) {
    if (candidate.lengths.includes(digits.length) && candidate.matches(digits)) {
      return candidate.brand
    }
  }
  return null
}

/** Strict payment-card check used for findings: Luhn + known issuer + not a timestamp. */
export function isPaymentCardNumber(value: string): boolean {
  const digits = value.replace(/\D/g, '')
  return luhnValid(digits) && !timestampLike(digits) && cardBrand(digits) !== null
}

/**
 * Broader redaction check: Luhn-valid numbers are masked even when the issuer is
 * unknown, but timestamp-like values are left intact.
 */
export function isCardLike(value: string): boolean {
  const digits = value.replace(/\D/g, '')
  return luhnValid(digits) && !timestampLike(digits)
}
