<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import {
  enqueueAgentConfig,
  listAgentConfigJobs,
  listAgentConfigs,
  registerAgentConfig,
  type Agent,
  type AgentConfigBundle,
  type AgentConfigJob,
  type AgentConfigStatus,
} from '@/api'
import { toMessage } from '@/composables/useAsync'
import { formatDateTime } from '@/utils/format'
import {
  AGENT_CATALOG_MAX_PAGES,
  AGENT_CATALOG_PAGE_SIZE,
  loadActiveAgentCatalog,
} from '@/utils/agentCatalog'

const configs = ref<AgentConfigBundle[]>([])
const jobs = ref<AgentConfigJob[]>([])
const agents = ref<Agent[]>([])
const agentsTruncated = ref(false)
const agentWindow = AGENT_CATALOG_MAX_PAGES * AGENT_CATALOG_PAGE_SIZE
const loading = ref(true)
const busy = ref(false)
const error = ref<string | null>(null)
const notice = ref<string | null>(null)
const manifestText = ref('')
const selectedAgent = ref('')
const selectedConfig = ref('')
const confirmed = ref(false)
let refreshTimer: number | undefined

const activeCount = computed(
  () =>
    jobs.value.filter((item) => ['pending', 'delivered', 'staged'].includes(item.status)).length,
)
const chosenAgent = computed(() => agents.value.find((item) => item.id === selectedAgent.value))
const chosenConfig = computed(() =>
  configs.value.find((item) => item.config_id === selectedConfig.value),
)
const canDeploy = computed(
  () => selectedAgent.value && selectedConfig.value && confirmed.value && !busy.value,
)

const statusMeta: Record<AgentConfigStatus, { label: string; detail: string; tone: string }> = {
  pending: { label: '等待领取', detail: '任务已入队，等待目标探针心跳。', tone: 'amber' },
  delivered: {
    label: '正在验证',
    detail: '探针正通过固定 mTLS 摘要端点下载并验签。',
    tone: 'cyan',
  },
  staged: { label: '启动确认', detail: '候选配置已落盘；重启后等待 systemd READY。', tone: 'cyan' },
  succeeded: {
    label: '配置生效',
    detail: '新配置完成启动证明并提交为已知良好版本。',
    tone: 'mint',
  },
  failed: {
    label: '下发失败',
    detail: '签名、摘要、严格 YAML 或本机 CAS 验证未通过。',
    tone: 'rose',
  },
  rolled_back: {
    label: '已自动回滚',
    detail: '新配置未能 READY，已恢复上一份本机配置。',
    tone: 'rose',
  },
}

async function load(initial = false): Promise<void> {
  if (initial) loading.value = true
  try {
    const [configPage, jobPage, agentCatalog] = await Promise.all([
      listAgentConfigs(),
      listAgentConfigJobs(),
      loadActiveAgentCatalog(),
    ])
    configs.value = configPage.items
    jobs.value = jobPage.items
    agents.value = agentCatalog.items
    agentsTruncated.value = agentCatalog.truncated
    // A target that disappeared (revoked, or beyond the bounded window) must not stay
    // selected behind an empty option.
    if (selectedAgent.value && !agents.value.some((item) => item.id === selectedAgent.value))
      selectedAgent.value = ''
    if (!selectedConfig.value && configs.value[0]) selectedConfig.value = configs.value[0].config_id
  } catch (e) {
    error.value = toMessage(e)
  } finally {
    loading.value = false
  }
}

async function chooseManifest(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  if (file.size > 16 * 1024) {
    error.value = '配置清单超过 16 KiB，已拒绝读取。'
    input.value = ''
    return
  }
  manifestText.value = await file.text()
  input.value = ''
}

function parseManifest(): AgentConfigBundle {
  const value = JSON.parse(manifestText.value) as Record<string, unknown>
  const bundle: AgentConfigBundle = {
    config_id: String(value.config_id || ''),
    revision: Number(value.revision),
    sha256: String(value.sha256 || ''),
    size: Number(value.size),
    signature: String(value.signature || ''),
  }
  if (
    !bundle.config_id ||
    bundle.config_id.length > 64 ||
    !Number.isSafeInteger(bundle.revision) ||
    bundle.revision < 1 ||
    !/^[0-9a-f]{64}$/.test(bundle.sha256) ||
    !Number.isSafeInteger(bundle.size) ||
    bundle.size < 1 ||
    bundle.size > 256 * 1024 ||
    !bundle.signature
  )
    throw new Error('清单字段不完整或格式无效')
  return bundle
}

async function register(): Promise<void> {
  busy.value = true
  error.value = null
  notice.value = null
  try {
    const registered = await registerAgentConfig(parseManifest())
    notice.value = `配置 ${registered.config_id} / r${registered.revision} 已通过 Center 二次验签。`
    manifestText.value = ''
    await load()
    selectedConfig.value = registered.config_id
  } catch (e) {
    error.value = toMessage(e)
  } finally {
    busy.value = false
  }
}

async function deploy(): Promise<void> {
  if (!canDeploy.value) return
  busy.value = true
  error.value = null
  notice.value = null
  try {
    const job = await enqueueAgentConfig(selectedAgent.value, selectedConfig.value)
    jobs.value = [job, ...jobs.value.filter((item) => item.id !== job.id)]
    notice.value = '单探针配置任务已提交；ACK 送达后才会重启并进入 READY/回滚事务。'
    confirmed.value = false
  } catch (e) {
    error.value = toMessage(e)
  } finally {
    busy.value = false
  }
}

const shortID = (value: string) =>
  value.length <= 18 ? value : `${value.slice(0, 8)}…${value.slice(-6)}`

onMounted(() => {
  void load(true)
  refreshTimer = window.setInterval(() => {
    if (!busy.value) void load()
  }, 8000)
})
onBeforeUnmount(() => window.clearInterval(refreshTimer))
</script>

<template>
  <main class="config-page">
    <header class="config-hero">
      <div class="hero-copy">
        <p class="eyebrow">SIGNED POLICY CONTROL / OWNER ONLY</p>
        <h1>探针配置</h1>
        <p>把检测策略送到一台 Agent；传输身份、证书、磁盘路径和凭据引用始终留在本机。</p>
      </div>
      <div class="revision-dial" aria-label="配置通道状态">
        <span>CONTROL RAIL</span>
        <strong>{{ activeCount === 0 ? 'READY' : `${activeCount} ACTIVE` }}</strong>
        <small>ED25519 · SHA-256 · READY/ROLLBACK</small>
      </div>
    </header>

    <div v-if="error" class="banner error" role="alert">{{ error }}</div>
    <div v-if="notice" class="banner notice" role="status">{{ notice }}</div>

    <section class="boundary-map" aria-label="配置安全边界">
      <div><b>可管理</b><span>日志级别、采集器、检测与响应策略</span></div>
      <div><b>本机所有</b><span>Center / mTLS / Buffer / Data / Baseline</span></div>
      <div><b>永不下发</b><span>凭据文件、URL、路径参数、脚本、信任材料</span></div>
      <div><b>失败语义</b><span>未完成 READY 自动恢复上一配置</span></div>
    </section>

    <section class="console-grid">
      <article class="catalog-pane">
        <div class="section-head">
          <div>
            <span>01 / REGISTER</span>
            <h2>登记离线签名清单</h2>
          </div>
          <strong>{{ configs.length }} BUNDLES</strong>
        </div>
        <p class="instruction">
          先运行 <code>.\New-AgentConfig.ps1 -Revision 2</code>，再上传生成的 JSON 清单。YAML
          正文只从 Center 固定只读目录按摘要读取。
        </p>
        <label class="manifest-drop">
          <input type="file" accept="application/json,.json" @change="chooseManifest" />
          <span>选择 manifest.json</span><small>或在下方粘贴；浏览器不会读取 YAML 正文</small>
        </label>
        <textarea
          v-model="manifestText"
          rows="6"
          spellcheck="false"
          placeholder='{"config_id":"prod-r2","revision":2,...}'
        />
        <button class="primary" :disabled="busy || !manifestText.trim()" @click="register">
          Center 二次验签并登记
        </button>
      </article>

      <article class="deploy-pane">
        <div class="section-head">
          <div>
            <span>02 / DEPLOY</span>
            <h2>单机配置事务</h2>
          </div>
          <strong>ONE AGENT</strong>
        </div>
        <label
          ><span>目标探针</span
          ><select v-model="selectedAgent">
            <option value="">请选择</option>
            <option v-for="agent in agents" :key="agent.id" :value="agent.id">
              {{ agent.hostname }} · {{ agent.status }}
            </option>
          </select></label
        >
        <p v-if="agentsTruncated" class="agent-window-note" role="status">
          仅载入最近入册的前 {{ agentWindow }} 个未吊销探针，列表可能不完整；请到探针页确认目标。
        </p>
        <label
          ><span>签名配置</span
          ><select v-model="selectedConfig">
            <option value="">请选择</option>
            <option v-for="item in configs" :key="item.config_id" :value="item.config_id">
              r{{ item.revision }} · {{ item.config_id }}
            </option>
          </select></label
        >
        <div class="selection-proof">
          <div>
            <span>AGENT</span><strong>{{ chosenAgent?.hostname || '—' }}</strong>
          </div>
          <i>→</i>
          <div>
            <span>REVISION</span
            ><strong>{{ chosenConfig ? `r${chosenConfig.revision}` : '—' }}</strong>
          </div>
        </div>
        <label class="confirm-line"
          ><input v-model="confirmed" type="checkbox" /><span
            >我确认这是单 Agent 重启事务，并已保留本机配置与 systemd 回滚能力。</span
          ></label
        >
        <button class="deploy-action" :disabled="!canDeploy" @click="deploy">下发签名配置</button>
      </article>
    </section>

    <section class="ledger">
      <div class="section-head">
        <div>
          <span>03 / TRANSACTION LEDGER</span>
          <h2>配置交付记录</h2>
        </div>
        <strong>{{ loading ? 'SYNCING' : `${jobs.length} JOBS` }}</strong>
      </div>
      <div v-if="!loading && jobs.length === 0" class="empty">尚无配置下发记录。</div>
      <ol v-else class="job-list">
        <li v-for="job in jobs" :key="job.id" :data-tone="statusMeta[job.status].tone">
          <span class="job-marker" />
          <div>
            <div class="job-title">
              <strong>r{{ job.config.revision }}</strong
              ><span>{{ statusMeta[job.status].label }}</span
              ><code>{{ shortID(job.id) }}</code>
            </div>
            <p>{{ statusMeta[job.status].detail }}</p>
            <div class="job-meta">
              <span>探针 {{ shortID(job.agent_id) }}</span
              ><span>r{{ job.from_revision }} → r{{ job.config.revision }}</span
              ><span>{{ job.config.config_id }}</span
              ><time>{{ formatDateTime(job.created_at) }}</time>
            </div>
          </div>
        </li>
      </ol>
    </section>
  </main>
</template>

<style scoped>
.config-page {
  --mint: #73efb5;
  --cyan: #5ed9ff;
  --amber: #ffca6b;
  --rose: #ff718a;
  display: grid;
  gap: 20px;
  padding: 28px;
  color: var(--text-primary);
}
.config-hero {
  position: relative;
  overflow: hidden;
  display: flex;
  justify-content: space-between;
  gap: 28px;
  padding: 31px 32px;
  border: 1px solid rgba(115, 239, 181, 0.26);
  background: linear-gradient(118deg, rgba(8, 30, 28, 0.98), rgba(9, 18, 25, 0.94));
}
.config-hero::before {
  content: '';
  position: absolute;
  inset: 0;
  pointer-events: none;
  background:
    repeating-linear-gradient(90deg, transparent 0 47px, rgba(115, 239, 181, 0.035) 48px),
    linear-gradient(135deg, transparent 70%, rgba(94, 217, 255, 0.06));
}
.hero-copy,
.revision-dial {
  position: relative;
  z-index: 1;
}
.eyebrow,
.section-head span {
  margin: 0 0 8px;
  color: var(--mint);
  font:
    700 11px/1.2 ui-monospace,
    SFMono-Regular,
    Consolas,
    monospace;
  letter-spacing: 0.16em;
}
h1,
h2,
p {
  margin-top: 0;
}
h1 {
  margin-bottom: 9px;
  font-size: clamp(30px, 4vw, 48px);
  letter-spacing: -0.045em;
}
h2 {
  margin-bottom: 0;
  font-size: 20px;
}
.hero-copy > p:last-child {
  max-width: 690px;
  margin: 0;
  color: var(--text-secondary);
  line-height: 1.7;
}
.revision-dial {
  min-width: 270px;
  align-self: center;
  padding: 17px 20px;
  border-left: 2px solid var(--mint);
  background: rgba(2, 13, 15, 0.72);
}
.revision-dial span,
.revision-dial strong,
.revision-dial small {
  display: block;
  font-family: ui-monospace, Consolas, monospace;
}
.revision-dial span {
  color: var(--text-muted);
  font-size: 10px;
  letter-spacing: 0.14em;
}
.revision-dial strong {
  margin: 6px 0;
  color: var(--mint);
  font-size: 23px;
}
.revision-dial small {
  color: var(--text-muted);
}
.banner {
  padding: 13px 16px;
  border-left: 3px solid;
  background: rgba(12, 21, 27, 0.96);
}
.banner.error {
  border-color: var(--rose);
  color: #ffc0ca;
}
.banner.notice {
  border-color: var(--mint);
  color: #c1ffe2;
}
.boundary-map {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  border: 1px solid var(--border);
  background: rgba(8, 17, 23, 0.74);
}
.boundary-map div {
  padding: 15px 17px;
  border-right: 1px solid var(--border);
}
.boundary-map div:last-child {
  border: 0;
}
.boundary-map b,
.boundary-map span {
  display: block;
}
.boundary-map b {
  margin-bottom: 5px;
  color: var(--cyan);
  font:
    700 11px ui-monospace,
    monospace;
}
.boundary-map span {
  color: var(--text-secondary);
  font-size: 12px;
  line-height: 1.5;
}
.console-grid {
  display: grid;
  grid-template-columns: minmax(0, 1.08fr) minmax(330px, 0.92fr);
  gap: 20px;
}
.catalog-pane,
.deploy-pane,
.ledger {
  padding: 22px;
  border: 1px solid var(--border);
  background: linear-gradient(145deg, rgba(16, 29, 35, 0.97), rgba(8, 17, 22, 0.99));
}
.section-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 18px;
  margin-bottom: 19px;
}
.section-head strong {
  color: var(--text-muted);
  font:
    700 11px ui-monospace,
    monospace;
  letter-spacing: 0.08em;
}
.instruction {
  color: var(--text-secondary);
  font-size: 13px;
  line-height: 1.65;
}
.instruction code {
  color: var(--amber);
}
.manifest-drop {
  display: block;
  padding: 17px;
  border: 1px dashed rgba(115, 239, 181, 0.44);
  background: rgba(115, 239, 181, 0.035);
  cursor: pointer;
}
.manifest-drop input {
  position: absolute;
  opacity: 0;
  pointer-events: none;
}
.manifest-drop span,
.manifest-drop small {
  display: block;
}
.manifest-drop span {
  color: var(--mint);
  font-weight: 800;
}
.manifest-drop small {
  margin-top: 5px;
  color: var(--text-muted);
}
textarea,
select {
  width: 100%;
  box-sizing: border-box;
  border: 1px solid var(--border);
  color: var(--text-primary);
  background: #071317;
  outline: none;
}
textarea {
  min-height: 126px;
  margin: 12px 0;
  padding: 12px;
  resize: vertical;
  font:
    12px/1.55 ui-monospace,
    Consolas,
    monospace;
}
select {
  height: 42px;
  padding: 0 11px;
}
.deploy-pane > label:not(.confirm-line) {
  display: block;
  margin-bottom: 14px;
}
.deploy-pane > label > span {
  display: block;
  margin-bottom: 7px;
  color: var(--text-secondary);
  font-size: 12px;
}
button {
  padding: 9px 14px;
  border: 1px solid var(--border);
  color: var(--text-primary);
  background: #101e22;
  cursor: pointer;
}
button:hover:not(:disabled) {
  border-color: var(--mint);
  color: var(--mint);
}
button:disabled {
  opacity: 0.43;
  cursor: not-allowed;
}
.primary {
  border-color: rgba(115, 239, 181, 0.5);
  color: var(--mint);
}
.selection-proof {
  display: grid;
  grid-template-columns: 1fr auto 1fr;
  gap: 13px;
  align-items: center;
  padding: 13px 0 17px;
}
.selection-proof div {
  padding: 11px;
  border-bottom: 1px solid var(--border);
}
.selection-proof span,
.selection-proof strong {
  display: block;
}
.selection-proof span {
  color: var(--text-muted);
  font:
    10px ui-monospace,
    monospace;
}
.selection-proof strong {
  margin-top: 5px;
  color: var(--cyan);
}
.selection-proof i {
  color: var(--amber);
  font-style: normal;
}
.confirm-line {
  display: grid !important;
  grid-template-columns: auto 1fr;
  gap: 9px;
  align-items: start;
  margin: 4px 0 16px;
}
.confirm-line input {
  margin-top: 3px;
}
.confirm-line span {
  margin: 0 !important;
  line-height: 1.5;
}
.deploy-action {
  width: 100%;
  border-color: rgba(255, 202, 107, 0.56);
  color: var(--amber);
  font-weight: 800;
  letter-spacing: 0.04em;
}
.ledger {
  padding-bottom: 10px;
}
.job-list {
  list-style: none;
  margin: 0;
  padding: 0;
}
.job-list li {
  --tone: var(--cyan);
  display: grid;
  grid-template-columns: 14px 1fr;
  gap: 12px;
  padding: 17px 2px;
  border-top: 1px solid var(--border);
}
.job-list li[data-tone='mint'] {
  --tone: var(--mint);
}
.job-list li[data-tone='amber'] {
  --tone: var(--amber);
}
.job-list li[data-tone='rose'] {
  --tone: var(--rose);
}
.job-marker {
  width: 8px;
  height: 8px;
  margin-top: 7px;
  border: 2px solid var(--tone);
  box-shadow: 0 0 12px color-mix(in srgb, var(--tone) 45%, transparent);
}
.job-title {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}
.job-title strong {
  font-size: 17px;
}
.job-title span {
  color: var(--tone);
  font-weight: 700;
}
.job-title code {
  margin-left: auto;
  color: var(--text-muted);
}
.job-list p {
  margin: 6px 0 10px;
  color: var(--text-secondary);
  font-size: 13px;
}
.job-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 18px;
  color: var(--text-muted);
  font:
    11px ui-monospace,
    monospace;
}
.empty {
  padding: 34px 10px;
  text-align: center;
  color: var(--text-muted);
}
@media (max-width: 980px) {
  .console-grid {
    grid-template-columns: 1fr;
  }
  .boundary-map {
    grid-template-columns: 1fr 1fr;
  }
  .boundary-map div:nth-child(2) {
    border-right: 0;
  }
}
@media (max-width: 680px) {
  .config-page {
    padding: 16px;
  }
  .config-hero {
    display: block;
    padding: 24px;
  }
  .revision-dial {
    margin-top: 22px;
  }
  .boundary-map {
    grid-template-columns: 1fr;
  }
  .boundary-map div {
    border-right: 0;
    border-bottom: 1px solid var(--border);
  }
  .section-head {
    display: block;
  }
  .section-head strong {
    display: block;
    margin-top: 8px;
  }
  .job-title code {
    width: 100%;
    margin-left: 0;
  }
}
.agent-window-note {
  margin: 6px 0 0;
  color: var(--amber, var(--c-warn));
  font-size: 13px;
  line-height: 1.6;
}
</style>
