<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { createAgentInstaller, listAgentInstallers } from '@/api'
import type {
  AgentInstallerCreateInput,
  AgentInstallerDownload,
  AgentInstallerProgress,
  AgentInstallerStatus,
} from '@/api'
import { toMessage } from '@/composables/useAsync'
import { useCopy } from '@/composables/useCopy'
import { formatDateTime, formatRelative, shortId } from '@/utils/format'

const rows = ref<AgentInstallerProgress[]>([])
const endpoint = ref('')
const loading = ref(false)
const issuing = ref(false)
const error = ref<string | null>(null)
const issueError = ref<string | null>(null)
const receipt = ref<AgentInstallerDownload | null>(null)
const hostname = ref('')
const architecture = ref<'amd64' | 'arm64'>('amd64')
const ttlHours = ref(24)
const acknowledged = ref(false)
const { copiedKey, copy } = useCopy()

const normalizedHostname = computed(() => hostname.value.trim().toLowerCase())
const hostnameValid = computed(() => {
  const value = normalizedHostname.value
  return (
    value.length >= 1 &&
    value.length <= 253 &&
    !value.endsWith('.') &&
    value.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
  )
})
const canIssue = computed(
  () => hostnameValid.value && acknowledged.value && !issuing.value && endpoint.value.length > 0,
)
const installCommand = computed(() =>
  receipt.value ? `sudo bash ./${receipt.value.filename}` : '',
)

const statusLabels: Record<AgentInstallerStatus, string> = {
  waiting_for_install: '等待安装',
  expired: '凭据已过期',
  enrolled: '已注册',
  online: '已在线',
  revoked: '已吊销',
}

async function load(): Promise<void> {
  loading.value = true
  error.value = null
  try {
    const page = await listAgentInstallers()
    rows.value = page.items
    endpoint.value = page.endpoint
  } catch (e) {
    error.value = toMessage(e)
  } finally {
    loading.value = false
  }
}

async function issue(): Promise<void> {
  if (!canIssue.value) return
  issuing.value = true
  issueError.value = null
  receipt.value = null
  const input: AgentInstallerCreateInput = {
    hostname: normalizedHostname.value,
    architecture: architecture.value,
    ttl_hours: ttlHours.value,
  }
  try {
    const download = await createAgentInstaller(input)
    const objectURL = URL.createObjectURL(download.blob)
    try {
      const anchor = document.createElement('a')
      anchor.href = objectURL
      anchor.download = download.filename
      anchor.rel = 'noopener'
      anchor.click()
    } finally {
      URL.revokeObjectURL(objectURL)
    }
    receipt.value = download
    hostname.value = ''
    acknowledged.value = false
    await load()
  } catch (e) {
    issueError.value = toMessage(e)
  } finally {
    issuing.value = false
  }
}

function statusClass(status: AgentInstallerStatus): string {
  return `status-${status.replaceAll('_', '-')}`
}

onMounted(load)
</script>

<template>
  <div class="page installer-page">
    <header class="page-head">
      <div>
        <div class="eyebrow">ZERO-TOUCH ENROLLMENT / 01</div>
        <h1 class="page-title">安装新探针</h1>
        <p class="page-subtitle">为一台 Linux 主机签发一次性、主机绑定的安全安装包</p>
      </div>
      <button class="btn btn-sm" type="button" :disabled="loading" @click="load">
        {{ loading ? '读取中…' : '刷新进度' }}
      </button>
    </header>

    <div class="trust-rail" aria-label="安全安装流程">
      <div class="rail-step active">
        <span>01</span><strong>冻结目标</strong><small>主机名与架构</small>
      </div>
      <div class="rail-line"></div>
      <div class="rail-step">
        <span>02</span><strong>一次签发</strong><small>包不在 Center 留存</small>
      </div>
      <div class="rail-line"></div>
      <div class="rail-step">
        <span>03</span><strong>mTLS 上线</strong><small>数据库权威进度</small>
      </div>
    </div>

    <div class="installer-grid">
      <form class="card issuance-panel" @submit.prevent="issue">
        <div class="panel-index">01 / ISSUE</div>
        <div class="panel-heading">
          <div>
            <h2>注册目标</h2>
            <p>主机名必须与目标 Linux 的 <code>hostname</code> 输出完全一致。</p>
          </div>
          <span class="secure-chip">OWNER · FULL SESSION</span>
        </div>

        <label class="field-block">
          <span>Linux 主机名</span>
          <input
            v-model="hostname"
            class="input mono"
            autocomplete="off"
            spellcheck="false"
            placeholder="web-01.example"
            maxlength="253"
            required
          />
          <small v-if="hostname && !hostnameValid" class="field-error"
            >请输入规范的小写 DNS 主机名</small
          >
        </label>

        <div class="field-pair">
          <label class="field-block">
            <span>处理器架构</span>
            <select v-model="architecture" class="select">
              <option value="amd64">AMD64 / x86_64</option>
              <option value="arm64">ARM64 / aarch64</option>
            </select>
          </label>
          <label class="field-block">
            <span>凭据有效期</span>
            <select v-model="ttlHours" class="select">
              <option :value="1">1 小时</option>
              <option :value="8">8 小时</option>
              <option :value="24">24 小时</option>
              <option :value="72">3 天</option>
              <option :value="168">7 天</option>
            </select>
          </label>
        </div>

        <div class="endpoint-proof">
          <span>固定 Center 入口</span>
          <code>{{ endpoint || '未配置' }}</code>
          <small>该地址由服务端配置冻结，不能在浏览器中改写。</small>
        </div>

        <label class="acknowledgement">
          <input v-model="acknowledged" type="checkbox" />
          <span>我确认安装包在注册前等同于凭据；仅通过可信通道传输，并在安装成功后删除。</span>
        </label>

        <div v-if="issueError" class="inline-error" role="alert">{{ issueError }}</div>
        <button class="btn btn-primary issue-button" :disabled="!canIssue">
          <span class="download-mark" aria-hidden="true">↓</span>
          {{ issuing ? '正在签发…' : '签发并下载一次' }}
        </button>
        <p class="one-shot-note">响应完成后 Center 不保留安装包，也不提供再次下载。</p>
      </form>

      <aside class="card instruction-panel">
        <div class="panel-index">02 / INSTALL</div>
        <h2>目标机操作</h2>
        <ol>
          <li>
            <span>1</span>
            <p>通过可信通道把 `.run` 文件传到目标 Linux。</p>
          </li>
          <li>
            <span>2</span>
            <p>核对下方 SHA-256，再以 root 权限执行固定命令。</p>
          </li>
          <li>
            <span>3</span>
            <p>安装器完成校验、systemd 安装、mTLS 注册和令牌清除。</p>
          </li>
        </ol>

        <div v-if="receipt" class="receipt" role="status">
          <div class="receipt-head"><span class="pulse"></span>安装包已签发</div>
          <div class="receipt-row">
            <span>文件</span><code>{{ receipt.filename }}</code>
          </div>
          <div class="receipt-row">
            <span>SHA-256</span><code class="digest">{{ receipt.sha256 }}</code>
            <button class="copy-button" type="button" @click="copy(receipt.sha256, 'hash')">
              {{ copiedKey === 'hash' ? '已复制' : '复制' }}
            </button>
          </div>
          <div class="receipt-row">
            <span>命令</span><code>{{ installCommand }}</code>
            <button class="copy-button" type="button" @click="copy(installCommand, 'command')">
              {{ copiedKey === 'command' ? '已复制' : '复制' }}
            </button>
          </div>
          <div class="receipt-meta">
            签发 {{ shortId(receipt.id) }} · {{ formatDateTime(receipt.expires_at) }} 前有效
          </div>
        </div>
        <div v-else class="receipt-empty">
          <div class="empty-glyph">⌁</div>
          <p>完成左侧签发后，这里只在当前页面显示校验摘要与安装命令。</p>
        </div>
      </aside>
    </div>

    <section class="card progress-panel">
      <div class="progress-head">
        <div>
          <div class="panel-index">03 / PROGRESS</div>
          <h2>最近安装进度</h2>
        </div>
        <span class="progress-count">{{ rows.length }} TARGETS</span>
      </div>
      <div v-if="error" class="inline-error progress-error" role="alert">{{ error }}</div>
      <div v-else-if="!loading && !rows.length" class="progress-empty">暂无 Web 签发记录</div>
      <div v-else class="progress-table-wrap">
        <table class="progress-table">
          <thead>
            <tr>
              <th>目标</th>
              <th>架构</th>
              <th>状态</th>
              <th>签发</th>
              <th>有效期 / 心跳</th>
              <th>资产</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in rows" :key="item.id">
              <td>
                <strong>{{ item.hostname }}</strong
                ><small class="mono">{{ shortId(item.id) }}</small>
              </td>
              <td class="mono">{{ item.architecture }}</td>
              <td>
                <span class="status-pill" :class="statusClass(item.status)"
                  ><i></i>{{ statusLabels[item.status] }}</span
                >
              </td>
              <td>{{ formatRelative(item.issued_at) }}</td>
              <td>
                {{
                  item.last_heartbeat
                    ? formatRelative(item.last_heartbeat)
                    : formatDateTime(item.expires_at)
                }}
              </td>
              <td>
                <RouterLink v-if="item.agent_id" :to="`/agents/${item.agent_id}`" class="asset-link"
                  >Agent {{ shortId(item.agent_id) }}</RouterLink
                >
                <RouterLink v-else :to="`/servers/${item.server_id}`" class="asset-link"
                  >Server {{ shortId(item.server_id) }}</RouterLink
                >
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>
</template>

<style scoped>
.installer-page {
  --installer-amber: #f6b73c;
}
.eyebrow,
.panel-index {
  color: var(--c-accent);
  font: 700 10px/1 var(--font-mono);
  letter-spacing: 0.16em;
}
.trust-rail {
  display: flex;
  align-items: center;
  margin-bottom: var(--sp-5);
  padding: 14px 18px;
  border: 1px solid var(--c-border);
  border-radius: var(--r-lg);
  background: linear-gradient(90deg, rgba(56, 189, 248, 0.06), transparent 60%), var(--c-surface);
}
.rail-step {
  display: grid;
  grid-template-columns: 30px auto;
  column-gap: 10px;
  align-items: center;
  min-width: 150px;
}
.rail-step span {
  grid-row: 1/3;
  display: grid;
  place-items: center;
  width: 30px;
  height: 30px;
  border: 1px solid var(--c-border-strong);
  border-radius: 50%;
  color: var(--c-text-muted);
  font: 700 11px var(--font-mono);
}
.rail-step.active span {
  color: var(--c-text-inverse);
  border-color: var(--c-accent);
  background: var(--c-accent);
  box-shadow: 0 0 24px rgba(56, 189, 248, 0.25);
}
.rail-step strong {
  font-size: 12px;
}
.rail-step small {
  color: var(--c-text-faint);
  font-size: 10px;
}
.rail-line {
  height: 1px;
  flex: 1;
  min-width: 24px;
  margin: 0 14px;
  background: linear-gradient(90deg, var(--c-accent), var(--c-border));
}
.installer-grid {
  display: grid;
  grid-template-columns: minmax(0, 1.25fr) minmax(320px, 0.75fr);
  gap: var(--sp-4);
  align-items: stretch;
}
.issuance-panel,
.instruction-panel {
  padding: var(--sp-5);
  position: relative;
  overflow: hidden;
}
.issuance-panel::before {
  content: '';
  position: absolute;
  width: 240px;
  height: 240px;
  right: -120px;
  top: -120px;
  border: 1px solid rgba(56, 189, 248, 0.18);
  border-radius: 50%;
  box-shadow:
    0 0 0 36px rgba(56, 189, 248, 0.025),
    0 0 0 72px rgba(56, 189, 248, 0.018);
  pointer-events: none;
}
.panel-heading {
  display: flex;
  justify-content: space-between;
  gap: 16px;
  margin: 14px 0 22px;
}
.panel-heading h2,
.instruction-panel h2,
.progress-head h2 {
  margin: 0;
  font-size: 18px;
}
.panel-heading p {
  margin: 5px 0 0;
  color: var(--c-text-muted);
  font-size: 12px;
}
.secure-chip {
  align-self: start;
  padding: 5px 8px;
  border: 1px solid rgba(34, 197, 94, 0.3);
  border-radius: 3px;
  color: var(--c-success);
  background: rgba(34, 197, 94, 0.07);
  font: 700 9px var(--font-mono);
  letter-spacing: 0.08em;
}
.field-block {
  display: grid;
  gap: 7px;
  margin-bottom: 16px;
  color: var(--c-text-muted);
  font-size: 12px;
}
.field-pair {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
}
.field-error {
  color: var(--c-danger);
}
.endpoint-proof {
  display: grid;
  gap: 6px;
  margin: 4px 0 16px;
  padding: 12px;
  border-left: 2px solid var(--c-accent);
  background: rgba(56, 189, 248, 0.055);
}
.endpoint-proof span {
  color: var(--c-text-muted);
  font-size: 11px;
}
.endpoint-proof code {
  overflow-wrap: anywhere;
}
.endpoint-proof small {
  color: var(--c-text-faint);
  font-size: 10px;
}
.acknowledgement {
  display: flex;
  gap: 10px;
  align-items: flex-start;
  padding: 12px;
  border: 1px solid rgba(246, 183, 60, 0.23);
  background: rgba(246, 183, 60, 0.05);
  color: #d9c395;
  font-size: 11px;
  line-height: 1.6;
}
.acknowledgement input {
  margin-top: 3px;
  accent-color: var(--installer-amber);
}
.issue-button {
  width: 100%;
  margin-top: 16px;
  height: 40px;
}
.download-mark {
  font: 700 18px var(--font-mono);
}
.one-shot-note {
  margin: 8px 0 0;
  text-align: center;
  color: var(--c-text-faint);
  font-size: 10px;
}
.inline-error {
  margin-top: 12px;
  padding: 10px 12px;
  border: 1px solid rgba(239, 68, 68, 0.3);
  background: var(--c-critical-soft);
  color: #fca5a5;
  font-size: 12px;
}
.instruction-panel {
  background: linear-gradient(160deg, rgba(246, 183, 60, 0.045), transparent 45%), var(--c-surface);
}
.instruction-panel h2 {
  margin: 14px 0 18px;
}
.instruction-panel ol {
  list-style: none;
  padding: 0;
  margin: 0;
  display: grid;
  gap: 13px;
}
.instruction-panel li {
  display: grid;
  grid-template-columns: 24px 1fr;
  gap: 10px;
}
.instruction-panel li > span {
  display: grid;
  place-items: center;
  width: 24px;
  height: 24px;
  border: 1px solid var(--c-border-strong);
  color: var(--installer-amber);
  font: 700 10px var(--font-mono);
}
.instruction-panel li p {
  margin: 2px 0 0;
  color: var(--c-text-muted);
  font-size: 12px;
  line-height: 1.5;
}
.receipt {
  margin-top: 20px;
  border: 1px solid rgba(34, 197, 94, 0.28);
  background: rgba(34, 197, 94, 0.045);
}
.receipt-head {
  padding: 10px 12px;
  border-bottom: 1px solid rgba(34, 197, 94, 0.2);
  color: var(--c-success);
  font-size: 12px;
  font-weight: 700;
}
.pulse {
  display: inline-block;
  width: 7px;
  height: 7px;
  margin-right: 8px;
  border-radius: 50%;
  background: var(--c-success);
  box-shadow: 0 0 0 4px rgba(34, 197, 94, 0.12);
}
.receipt-row {
  display: grid;
  grid-template-columns: 52px minmax(0, 1fr) auto;
  gap: 8px;
  align-items: start;
  padding: 9px 12px;
  border-bottom: 1px solid var(--c-border);
  font-size: 10px;
}
.receipt-row > span {
  color: var(--c-text-faint);
}
.receipt-row code {
  overflow-wrap: anywhere;
}
.digest {
  font-size: 9px;
}
.copy-button {
  border: 0;
  background: transparent;
  color: var(--c-accent);
  font-size: 10px;
  cursor: pointer;
}
.receipt-meta {
  padding: 9px 12px;
  color: var(--c-text-faint);
  font-size: 9px;
}
.receipt-empty {
  display: grid;
  place-items: center;
  min-height: 150px;
  margin-top: 20px;
  border: 1px dashed var(--c-border-strong);
  color: var(--c-text-faint);
  text-align: center;
}
.receipt-empty p {
  max-width: 260px;
  font-size: 11px;
  line-height: 1.6;
}
.empty-glyph {
  font-size: 34px;
  color: var(--c-border-strong);
}
.progress-panel {
  margin-top: var(--sp-4);
  overflow: hidden;
}
.progress-head {
  display: flex;
  justify-content: space-between;
  align-items: end;
  padding: 18px 20px;
  border-bottom: 1px solid var(--c-border);
}
.progress-head h2 {
  margin-top: 10px;
}
.progress-count {
  color: var(--c-text-faint);
  font: 700 10px var(--font-mono);
  letter-spacing: 0.1em;
}
.progress-table-wrap {
  overflow-x: auto;
}
.progress-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}
.progress-table th {
  padding: 10px 14px;
  background: var(--c-surface-2);
  color: var(--c-text-faint);
  text-align: left;
  font: 600 10px var(--font-sans);
  letter-spacing: 0.05em;
}
.progress-table td {
  padding: 13px 14px;
  border-top: 1px solid var(--c-border);
  color: var(--c-text-muted);
}
.progress-table td:first-child strong {
  display: block;
  color: var(--c-text);
}
.progress-table td:first-child small {
  display: block;
  margin-top: 3px;
  color: var(--c-text-faint);
}
.status-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  white-space: nowrap;
}
.status-pill i {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--c-warn);
}
.status-online i {
  background: var(--c-online);
  box-shadow: 0 0 8px rgba(34, 197, 94, 0.6);
}
.status-expired i,
.status-revoked i {
  background: var(--c-danger);
}
.status-enrolled i {
  background: var(--c-accent);
}
.asset-link {
  color: var(--c-accent);
}
.progress-empty {
  padding: 34px;
  text-align: center;
  color: var(--c-text-faint);
}
.progress-error {
  margin: 16px;
}
@media (max-width: 900px) {
  .installer-grid {
    grid-template-columns: 1fr;
  }
  .trust-rail {
    overflow-x: auto;
  }
  .rail-step {
    min-width: 135px;
  }
}
@media (max-width: 560px) {
  .field-pair {
    grid-template-columns: 1fr;
    gap: 0;
  }
  .panel-heading {
    display: block;
  }
  .secure-chip {
    display: inline-block;
    margin-top: 10px;
  }
  .trust-rail {
    padding: 12px;
  }
  .rail-step small {
    display: none;
  }
  .rail-step {
    min-width: 98px;
  }
  .rail-line {
    margin: 0 8px;
  }
  .issuance-panel,
  .instruction-panel {
    padding: 18px;
  }
}
</style>
