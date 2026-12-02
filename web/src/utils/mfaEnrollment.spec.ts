import { describe, expect, it } from 'vitest'
import {
  fitsEnrollmentQRCode,
  isValidMFAEnrollment,
  maxMFAAccountNameBytes,
  maxOTPAuthURIBytes,
  maxQRCodeBytesLevelM,
} from './mfaEnrollment'

const validEnrollment = {
  secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
  otpauth_uri:
    'otpauth://totp/SentinelEDR%3Aadmin?algorithm=SHA1&digits=6&issuer=SentinelEDR&period=30&secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
}

describe('isValidMFAEnrollment', () => {
  it('accepts the bounded SentinelEDR TOTP contract', () => {
    expect(isValidMFAEnrollment(validEnrollment)).toBe(true)
  })

  it.each([
    { ...validEnrollment, secret: 'lowercase-secret' },
    { ...validEnrollment, otpauth_uri: validEnrollment.otpauth_uri.replace('otpauth:', 'https:') },
    { ...validEnrollment, otpauth_uri: `${validEnrollment.otpauth_uri}&secret=duplicate` },
    {
      ...validEnrollment,
      otpauth_uri: validEnrollment.otpauth_uri.replace('period=30', 'period=60'),
    },
    { ...validEnrollment, otpauth_uri: `${validEnrollment.otpauth_uri}${'x'.repeat(1024)}` },
  ])('rejects an enrollment outside the fixed contract', (value) => {
    expect(isValidMFAEnrollment(value)).toBe(false)
  })
})

// Mirrors center/internal/auth/mfa.go GenerateEnrollment: url.URL.String() keeps
// ':' in the path and percent-encodes every other non-unreserved byte of the label.
function centerEnrollmentURI(username: string, secret = validEnrollment.secret): string {
  return (
    'otpauth://totp/SentinelEDR:' +
    encodeURIComponent(username) +
    '?algorithm=SHA1&digits=6&issuer=SentinelEDR&period=30&secret=' +
    secret
  )
}

describe('isValidMFAEnrollment length bound (M4.508a⑥)', () => {
  it('derives the bound from the generator: 4096-byte username fully percent-encoded', () => {
    expect(maxOTPAuthURIBytes).toBe(12408)
    const worst = centerEnrollmentURI('%'.repeat(maxMFAAccountNameBytes))
    expect(new TextEncoder().encode(worst).length).toBe(maxOTPAuthURIBytes)
    expect(isValidMFAEnrollment({ secret: validEnrollment.secret, otpauth_uri: worst })).toBe(true)
  })

  it('accepts a long multi-byte username that Center can legitimately emit', () => {
    // 1365 CJK chars (3 bytes each) + 1 ASCII = 4096 UTF-8 bytes; ~12 KiB once encoded.
    const username = '审'.repeat(1365) + 'a'
    expect(new TextEncoder().encode(username).length).toBe(4096)
    const uri = centerEnrollmentURI(username)
    expect(uri.length).toBeGreaterThan(1024)
    expect(isValidMFAEnrollment({ secret: validEnrollment.secret, otpauth_uri: uri })).toBe(true)
  })

  it('rejects a label above the Center username budget even inside the URI bound', () => {
    const uri = centerEnrollmentURI('a'.repeat(maxMFAAccountNameBytes + 1))
    expect(new TextEncoder().encode(uri).length).toBeLessThan(maxOTPAuthURIBytes)
    expect(isValidMFAEnrollment({ secret: validEnrollment.secret, otpauth_uri: uri })).toBe(false)
  })

  it('rejects one byte past the derived URI bound', () => {
    const uri = centerEnrollmentURI('%'.repeat(maxMFAAccountNameBytes)) + 'x'
    expect(new TextEncoder().encode(uri).length).toBe(maxOTPAuthURIBytes + 1)
    expect(isValidMFAEnrollment({ secret: validEnrollment.secret, otpauth_uri: uri })).toBe(false)
  })
})

describe('fitsEnrollmentQRCode (M4.508a⑥)', () => {
  it('matches the version-40 level-M byte capacity exactly', () => {
    expect(fitsEnrollmentQRCode('x'.repeat(maxQRCodeBytesLevelM))).toBe(true)
    expect(fitsEnrollmentQRCode('x'.repeat(maxQRCodeBytesLevelM + 1))).toBe(false)
    expect(fitsEnrollmentQRCode(validEnrollment.otpauth_uri)).toBe(true)
  })
})
