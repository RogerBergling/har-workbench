import { describe, expect, it } from 'vitest'
import { cardBrand, isCardLike, isPaymentCardNumber, luhnValid, timestampLike } from './card'

describe('payment card detection', () => {
  it('accepts known card brands with valid Luhn checksums', () => {
    expect(isPaymentCardNumber('4111111111111111')).toBe(true)
    expect(cardBrand('4111111111111111')).toBe('Visa')
    expect(isPaymentCardNumber('4111 1111 1111 1111')).toBe(true)
    expect(cardBrand('5555555555554444')).toBe('Mastercard')
    expect(cardBrand('378282246310005')).toBe('American Express')
    expect(cardBrand('6011111111111117')).toBe('Discover')
  })

  it('rejects Luhn-valid millisecond timestamps', () => {
    expect(luhnValid('1779261618308')).toBe(true)
    expect(timestampLike('1779261618308')).toBe(true)
    expect(isPaymentCardNumber('1779261618308')).toBe(false)
    expect(isCardLike('1779261618308')).toBe(false)
  })

  it('rejects Luhn-valid identifiers without a known issuer prefix', () => {
    expect(luhnValid('1455485964726021')).toBe(true)
    expect(cardBrand('1455485964726021')).toBeNull()
    expect(isPaymentCardNumber('1455485964726021')).toBe(false)
    // Redaction remains conservative for unknown Luhn-valid values.
    expect(isCardLike('1455485964726021')).toBe(true)
  })

  it('rejects invalid checksums and wrong lengths', () => {
    expect(isPaymentCardNumber('4111111111111112')).toBe(false)
    expect(isPaymentCardNumber('411111111111')).toBe(false)
    expect(cardBrand('41111111111111111111')).toBeNull()
  })
})
