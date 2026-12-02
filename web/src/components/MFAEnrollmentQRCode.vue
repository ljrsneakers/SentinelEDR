<script setup lang="ts">
import { computed } from 'vue'
import { QrcodeSvg } from 'qrcode.vue'
import { fitsEnrollmentQRCode } from '@/utils/mfaEnrollment'

const props = defineProps<{ value: string }>()

// qrcodegen throws "Data too long" from QrcodeSvg's setup for URIs above the
// version-40 capacity (long usernames are percent-encoded up to 3×). Never hand
// such a value to the renderer; the manual secret and TOTP link remain usable.
const encodable = computed(() => fitsEnrollmentQRCode(props.value))
</script>

<template>
  <section v-if="!encodable" class="totp-qr totp-qr-unavailable" aria-labelledby="totp-qr-heading">
    <div class="totp-qr-copy">
      <strong id="totp-qr-heading">二维码不可用</strong>
      <span
        >账户名较长，设置链接超出二维码容量。请改用下方的手工密钥或 TOTP
        链接添加到身份验证器。</span
      >
    </div>
  </section>
  <section v-else class="totp-qr" aria-labelledby="totp-qr-heading">
    <div class="totp-qr-copy">
      <strong id="totp-qr-heading">用身份验证器扫描</strong>
      <span>二维码只在当前浏览器本地生成，不会发送到外部服务。</span>
    </div>
    <div class="totp-qr-frame" role="img" aria-label="SentinelEDR 身份验证器设置二维码">
      <QrcodeSvg
        :value="value"
        :size="188"
        :margin="3"
        level="M"
        background="#ffffff"
        foreground="#07111f"
      />
    </div>
  </section>
</template>

<style scoped>
.totp-qr {
  display: grid;
  grid-template-columns: minmax(180px, 1fr) auto;
  align-items: center;
  gap: var(--sp-5);
  padding: var(--sp-4);
  border: 1px solid var(--c-border-strong);
  border-radius: var(--r-md);
  background:
    linear-gradient(135deg, color-mix(in srgb, var(--c-accent) 10%, transparent), transparent 52%),
    var(--c-surface);
}

.totp-qr-copy {
  align-self: start;
}

.totp-qr-unavailable {
  grid-template-columns: 1fr;
}

.totp-qr-copy strong,
.totp-qr-copy span {
  display: block;
}

.totp-qr-copy strong {
  color: var(--c-text);
  letter-spacing: 0.02em;
}

.totp-qr-copy span {
  max-width: 34rem;
  margin-top: var(--sp-2);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.6;
}

.totp-qr-frame {
  position: relative;
  display: grid;
  place-items: center;
  width: 204px;
  height: 204px;
  padding: 8px;
  border: 1px solid color-mix(in srgb, var(--c-accent) 70%, white);
  background: #ffffff;
  box-shadow:
    0 0 0 4px var(--c-accent-soft),
    0 18px 42px rgb(0 0 0 / 28%);
}

.totp-qr-frame::before,
.totp-qr-frame::after {
  position: absolute;
  width: 20px;
  height: 20px;
  border-color: var(--c-accent);
  content: '';
  pointer-events: none;
}

.totp-qr-frame::before {
  top: -5px;
  left: -5px;
  border-top: 2px solid;
  border-left: 2px solid;
}

.totp-qr-frame::after {
  right: -5px;
  bottom: -5px;
  border-right: 2px solid;
  border-bottom: 2px solid;
}

@media (max-width: 640px) {
  .totp-qr {
    grid-template-columns: 1fr;
  }

  .totp-qr-frame {
    justify-self: center;
  }
}
</style>
