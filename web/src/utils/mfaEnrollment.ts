import type { MFASetupResponse } from '@/api'

const totpSecretPattern = /^[A-Z2-7]{32}$/

// Center's longest possible username (storage.MaxLoginUsernameBytes = 4 KiB of UTF-8).
export const maxMFAAccountNameBytes = 4096

// Upper bound of the URI center/internal/auth/mfa.go can generate, derived from the
// generator rather than guessed: url.URL{Scheme:"otpauth",Host:"totp",
// Path:"/SentinelEDR:"+username}.String() plus the fixed, sorted query.
//   "otpauth://totp"                                    14 bytes
//   "/SentinelEDR:"                                     13 bytes
//   username, every byte percent-encoded (%XX)          4096 × 3 = 12288 bytes
//   "?"                                                 1 byte
//   "algorithm=SHA1&digits=6&issuer=SentinelEDR&period=30&secret=" + 32 Base32 chars
//                                                       92 bytes
// Total: 12408 bytes. The bound only limits parsing cost of an untrusted success
// value; it must never reject a URI Center can legitimately emit.
export const maxOTPAuthURIBytes = 14 + 13 + maxMFAAccountNameBytes * 3 + 1 + 92

const accountLabelPrefix = '/SentinelEDR:'

export function isValidMFAEnrollment(value: MFASetupResponse): boolean {
  if (!totpSecretPattern.test(value.secret)) return false
  if (
    !value.otpauth_uri ||
    new TextEncoder().encode(value.otpauth_uri).length > maxOTPAuthURIBytes
  ) {
    return false
  }

  let uri: URL
  let label: string
  try {
    uri = new URL(value.otpauth_uri)
    label = decodeURIComponent(uri.pathname)
  } catch {
    return false
  }

  if (
    uri.protocol !== 'otpauth:' ||
    uri.hostname !== 'totp' ||
    !label.startsWith(accountLabelPrefix) ||
    label.length <= accountLabelPrefix.length ||
    new TextEncoder().encode(label.slice(accountLabelPrefix.length)).length >
      maxMFAAccountNameBytes ||
    uri.hash
  ) {
    return false
  }

  const expected = new Map([
    ['secret', value.secret],
    ['issuer', 'SentinelEDR'],
    ['algorithm', 'SHA1'],
    ['digits', '6'],
    ['period', '30'],
  ])
  if ([...uri.searchParams.keys()].length !== expected.size) return false
  for (const [key, expectedValue] of expected) {
    const values = uri.searchParams.getAll(key)
    if (values.length !== 1 || values[0] !== expectedValue) return false
  }
  return true
}

// Byte-mode capacity of the largest QR symbol (version 40) at error-correction
// level M, the level MFAEnrollmentQRCode renders with. otpauth URIs always contain
// lowercase letters, so qrcodegen encodes them in byte mode and this is exact.
export const maxQRCodeBytesLevelM = 2331

export function fitsEnrollmentQRCode(uri: string): boolean {
  return new TextEncoder().encode(uri).length <= maxQRCodeBytesLevelM
}
