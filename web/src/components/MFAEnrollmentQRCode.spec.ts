import { afterEach, describe, expect, it, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import MFAEnrollmentQRCode from './MFAEnrollmentQRCode.vue'

const enrollmentURI =
  'otpauth://totp/SentinelEDR%3Aadmin?algorithm=SHA1&digits=6&issuer=SentinelEDR&period=30&secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'

describe('MFAEnrollmentQRCode', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('renders locally without exposing the TOTP value in QR DOM attributes', () => {
    const fetch = vi.fn()
    vi.stubGlobal('fetch', fetch)

    const wrapper = mount(MFAEnrollmentQRCode, { props: { value: enrollmentURI } })
    const frame = wrapper.get('.totp-qr-frame')

    expect(frame.find('svg').exists()).toBe(true)
    expect(frame.html()).not.toContain('otpauth://')
    expect(frame.html()).not.toContain('JBSWY3DPEHPK3PXP')
    expect(fetch).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('不会发送到外部服务')
  })

  it('M4.508a⑥ renders the largest encodable URI without throwing', () => {
    const prefix =
      'otpauth://totp/SentinelEDR:?algorithm=SHA1&digits=6&issuer=SentinelEDR&period=30&secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
    const value = prefix + 'a'.repeat(2331 - prefix.length)
    expect(value.length).toBe(2331)
    const wrapper = mount(MFAEnrollmentQRCode, { props: { value } })
    expect(wrapper.find('.totp-qr-frame svg').exists()).toBe(true)
  })

  it('M4.508a⑥ falls back to manual entry when a long username exceeds QR capacity', () => {
    const value = `otpauth://totp/SentinelEDR:${encodeURIComponent('审'.repeat(1000))}?algorithm=SHA1&digits=6&issuer=SentinelEDR&period=30&secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP`
    expect(value.length).toBeGreaterThan(2331)
    const wrapper = mount(MFAEnrollmentQRCode, { props: { value } })
    expect(wrapper.find('svg').exists()).toBe(false)
    expect(wrapper.text()).toContain('二维码不可用')
    expect(wrapper.text()).toContain('手工密钥')
    expect(wrapper.html()).not.toContain('otpauth://')
    expect(wrapper.html()).not.toContain('JBSWY3DPEHPK3PXP')
  })
})
