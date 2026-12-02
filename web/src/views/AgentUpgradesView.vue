<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import {
  enqueueAgentUpgrade,
  listAgentReleases,
  listAgentUpgrades,
  registerAgentRelease,
  type Agent,
  type AgentRelease,
  type AgentUpgradeJob,
  type AgentUpgradeStatus,
} from '@/api'
import { toMessage } from '@/composables/useAsync'
import { formatDateTime } from '@/utils/format'
import {
  AGENT_CATALOG_MAX_PAGES,
  AGENT_CATALOG_PAGE_SIZE,
  loadActiveAgentCatalog,
} from '@/utils/agentCatalog'

const releases = ref<AgentRelease[]>([])
const jobs = ref<AgentUpgradeJob[]>([])
const agents = ref<Agent[]>([])
const agentsTruncated = ref(false)
const agentWindow = AGENT_CATALOG_MAX_PAGES * AGENT_CATALOG_PAGE_SIZE
const loading = ref(true)
const refreshing = ref(false)
const registering = ref(false)
const enqueueing = ref(false)
const error = ref<string | null>(null)
const notice = ref<string | null>(null)
const manifestText = ref('')
const selectedAgent = ref('')
const selectedRelease = ref('')
const confirmed = ref(false)
let refreshTimer: number | undefined

const activeJobs = computed(() =>
  jobs.value.filter((job) =>
    ['pending', 'delivered', 'staged', 'reconcile_required', 'execution_unknown'].includes(
      job.status,
    ),
  ),
)
const selectedAgentRecord = computed(() =>
  agents.value.find((item) => item.id === selectedAgent.value),
)
const selectedReleaseRecord = computed(() =>
  releases.value.find((item) => item.release_id === selectedRelease.value),
)
const canEnqueue = computed(
  () => selectedAgent.value && selectedRelease.value && confirmed.value && !enqueueing.value,
)

const statusMeta: Record<AgentUpgradeStatus, { label: string; detail: string; tone: string }> = {
  pending: { label: '等待领取', detail: '任务已提交，等待目标探针心跳。', tone: 'amber' },
  delivered: {
    label: '正在下载',
    detail: '探针已领取签名清单，正在固定 mTLS 通道取件。',
    tone: 'cyan',
  },
  staged: { label: '等待重启', detail: '候选版本验证完成，等待 systemd 启动确认。', tone: 'cyan' },
  reconcile_required: {
    label: '待只读取证',
    detail: '任务仍占用控制槽；必须先完成固定路径只读取证，系统不会自动重发或猜测终态。',
    tone: 'rose',
  },
  execution_unknown: {
    label: '执行结果未知',
    detail: '换位结果无法证明，控制槽保持阻断；需要按证据协议人工收敛。',
    tone: 'rose',
  },
  cancelled_before_switch: {
    label: '换位前取消',
    detail: '证据证明未进入二进制换位，任务已按围栏代际安全取消。',
    tone: 'amber',
  },
  succeeded: { label: '升级成功', detail: '新进程已发送 READY=1，已提交切换。', tone: 'mint' },
  failed: { label: '升级失败', detail: '候选版本未进入切换或无法完成验证。', tone: 'rose' },
  rolled_back: {
    label: '已自动回滚',
    detail: '新版本未能启动，已恢复已知良好版本。',
    tone: 'rose',
  },
}

async function load(initial = false): Promise<void> {
  if (initial) loading.value = true
  else refreshing.value = true
  try {
    const [releasePage, jobPage, agentCatalog] = await Promise.all([
      listAgentReleases(),
      listAgentUpgrades(),
      loadActiveAgentCatalog(),
    ])
    releases.value = releasePage.items
    jobs.value = jobPage.items
    agents.value = agentCatalog.items
    agentsTruncated.value = agentCatalog.truncated
    // A target that disappeared (revoked, or beyond the bounded window) must not stay
    // selected behind an empty option.
    if (selectedAgent.value && !agents.value.some((item) => item.id === selectedAgent.value))
      selectedAgent.value = ''
    if (!selectedRelease.value && releases.value[0])
      selectedRelease.value = releases.value[0].release_id
  } catch (e) {
    error.value = toMessage(e)
  } finally {
    loading.value = false
    refreshing.value = false
  }
}

async function chooseManifest(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  if (file.size > 16 * 1024) {
    error.value = '发行清单超过 16 KiB，已拒绝读取。'
    input.value = ''
    return
  }
  manifestText.value = await file.text()
  input.value = ''
}

function parseManifest(): AgentRelease {
  const value = JSON.parse(manifestText.value) as Record<string, unknown>
  const release: AgentRelease = {
    release_id: String(value.release_id || ''),
    target_version: String(value.target_version || ''),
    architecture: value.architecture === 'arm64' ? 'arm64' : 'amd64',
    sha256: String(value.sha256 || ''),
    size: Number(value.size),
    signature: String(value.signature || ''),
  }
  if (
    !release.release_id ||
    !release.target_version ||
    (value.architecture !== 'amd64' && value.architecture !== 'arm64') ||
    !/^[0-9a-f]{64}$/.test(release.sha256) ||
    !Number.isSafeInteger(release.size) ||
    release.size < 1 ||
    !release.signature
  ) {
    throw new Error('清单字段不完整或格式无效')
  }
  return release
}

async function registerRelease(): Promise<void> {
  error.value = null
  notice.value = null
  registering.value = true
  try {
    const registered = await registerAgentRelease(parseManifest())
    notice.value = `发行 ${registered.release_id} 已通过 Center 二次验证并登记。`
    manifestText.value = ''
    await load()
    selectedRelease.value = registered.release_id
  } catch (e) {
    error.value = toMessage(e)
  } finally {
    registering.value = false
  }
}

async function enqueue(): Promise<void> {
  if (!canEnqueue.value) return
  error.value = null
  notice.value = null
  enqueueing.value = true
  try {
    const job = await enqueueAgentUpgrade(selectedAgent.value, selectedRelease.value)
    jobs.value = [job, ...jobs.value.filter((item) => item.id !== job.id)]
    notice.value = '单探针升级任务已提交；页面会自动跟踪领取、暂存、启动确认和回滚状态。'
    confirmed.value = false
  } catch (e) {
    error.value = toMessage(e)
  } finally {
    enqueueing.value = false
  }
}

function shortID(value: string): string {
  return value.length <= 18 ? value : `${value.slice(0, 8)}…${value.slice(-6)}`
}

function bytes(value: number): string {
  return value >= 1024 * 1024
    ? `${(value / 1024 / 1024).toFixed(1)} MiB`
    : `${Math.ceil(value / 1024)} KiB`
}

onMounted(() => {
  void load(true)
  refreshTimer = window.setInterval(() => {
    if (!registering.value && !enqueueing.value) void load()
  }, 8000)
})
onBeforeUnmount(() => window.clearInterval(refreshTimer))
</script>

<template>
  <main class="upgrade-page">
    <header class="upgrade-hero">
      <div>
        <p class="eyebrow">SIGNED RELEASE RAIL / OWNER CONTROL</p>
        <h1>探针升级</h1>
        <p class="hero-copy">离线签名、固定目录登记、单机确认。失败时恢复唯一已知良好版本。</p>
      </div>
      <div class="rail-health" aria-label="升级通道状态">
        <span class="pulse"></span>
        <div>
          <strong>RELEASE RAIL ARMED</strong><small>{{ activeJobs.length }} 个活动任务</small>
        </div>
        <button :disabled="refreshing" @click="load()">
          {{ refreshing ? '同步中' : '同步状态' }}
        </button>
      </div>
    </header>

    <div v-if="error" class="banner error" role="alert">{{ error }}</div>
    <div v-if="notice" class="banner notice" role="status">{{ notice }}</div>

    <section class="safety-strip" aria-label="升级安全边界">
      <div><b>01</b><span>离线 Ed25519 签名</span></div>
      <div><b>02</b><span>Center 二次核验 ELF</span></div>
      <div><b>03</b><span>mTLS 摘要取件</span></div>
      <div><b>04</b><span>READY 后提交，否则回滚</span></div>
    </section>

    <section class="workbench">
      <article class="release-bay">
        <div class="section-head">
          <div>
            <span>RELEASE INTAKE</span>
            <h2>登记离线发行</h2>
          </div>
          <strong>{{ releases.length }} RELEASES</strong>
        </div>
        <p class="instruction">
          先在 Center 主机运行 <code>.\New-AgentRelease.ps1 -Version 版本号</code>。它会把二进制和
          JSON 清单放入固定只读目录；此处只选择清单，不上传二进制。
        </p>
        <label class="manifest-drop">
          <input type="file" accept="application/json,.json" @change="chooseManifest" />
          <span>选择签名清单</span><small>仅 JSON · 最大 16 KiB · 不接受 URL 或路径</small>
        </label>
        <textarea
          v-model="manifestText"
          rows="7"
          spellcheck="false"
          placeholder="也可粘贴 New-AgentRelease.ps1 生成的 manifest JSON"
        ></textarea>
        <button
          class="primary"
          :disabled="registering || !manifestText.trim()"
          @click="registerRelease"
        >
          {{ registering ? '正在四重核验…' : '验证并登记发行' }}
        </button>
      </article>

      <article class="launch-bay">
        <div class="section-head">
          <div>
            <span>SINGLE HOST DEPLOYMENT</span>
            <h2>发起单机升级</h2>
          </div>
          <strong>OWNER ONLY</strong>
        </div>
        <label
          ><span>目标探针</span
          ><select v-model="selectedAgent">
            <option value="">选择一个未吊销探针</option>
            <option v-for="agent in agents" :key="agent.id" :value="agent.id">
              {{ agent.hostname || shortID(agent.id) }} · {{ agent.version || 'unknown' }} ·
              {{ agent.status }}
            </option>
          </select></label
        >
        <p v-if="agentsTruncated" class="agent-window-note" role="status">
          仅载入最近入册的前 {{ agentWindow }} 个未吊销探针，列表可能不完整；请到探针页确认目标。
        </p>
        <label
          ><span>签名发行</span
          ><select v-model="selectedRelease">
            <option value="">选择已登记发行</option>
            <option
              v-for="release in releases"
              :key="release.release_id"
              :value="release.release_id"
            >
              {{ release.target_version }} · {{ release.architecture }} · {{ release.release_id }}
            </option>
          </select></label
        >
        <div class="selection-proof">
          <div>
            <span>FROM</span><strong>{{ selectedAgentRecord?.version || '—' }}</strong>
          </div>
          <i>→</i>
          <div>
            <span>TO</span><strong>{{ selectedReleaseRecord?.target_version || '—' }}</strong>
          </div>
        </div>
        <label class="confirm-line"
          ><input v-model="confirmed" type="checkbox" /><span
            >我确认只升级这一台探针，并接受启动失败时自动恢复旧版本。</span
          ></label
        >
        <button class="danger-action" :disabled="!canEnqueue" @click="enqueue">
          {{ enqueueing ? '正在提交…' : '提交单机升级' }}
        </button>
        <p class="architecture-note">架构由探针本机再次核对；不匹配的候选不会切换。</p>
      </article>
    </section>

    <section class="ledger">
      <div class="section-head">
        <div>
          <span>LIVE UPGRADE LEDGER</span>
          <h2>升级任务账本</h2>
        </div>
        <strong>8 秒自动同步</strong>
      </div>
      <div v-if="loading" class="empty">正在读取升级通道…</div>
      <div v-else-if="!jobs.length" class="empty">尚无升级任务。先登记一个离线签名发行。</div>
      <ol v-else class="job-list">
        <li v-for="job in jobs" :key="job.id" :data-tone="statusMeta[job.status].tone">
          <div class="job-marker"></div>
          <div class="job-main">
            <div class="job-title">
              <strong>{{ job.release.target_version }}</strong
              ><span>{{ statusMeta[job.status].label }}</span
              ><code>{{ shortID(job.id) }}</code>
            </div>
            <p>{{ statusMeta[job.status].detail }}</p>
            <div class="job-meta">
              <span>探针 {{ shortID(job.agent_id) }}</span
              ><span>{{ job.from_version }} → {{ job.release.target_version }}</span
              ><span>{{ job.release.architecture }}</span
              ><span>{{ bytes(job.release.size) }}</span
              ><time>{{ formatDateTime(job.created_at) }}</time>
            </div>
          </div>
        </li>
      </ol>
    </section>
  </main>
</template>

<style scoped>
.upgrade-page {
  --mint: #76f0bc;
  --cyan: #58d7ff;
  --amber: #ffc766;
  --rose: #ff718a;
  display: grid;
  gap: 22px;
  padding: 28px;
  color: var(--text-primary);
}
.upgrade-hero {
  position: relative;
  overflow: hidden;
  display: flex;
  justify-content: space-between;
  gap: 28px;
  padding: 30px 32px;
  border: 1px solid rgba(88, 215, 255, 0.24);
  background:
    linear-gradient(115deg, rgba(12, 29, 38, 0.98), rgba(10, 18, 26, 0.9)),
    repeating-linear-gradient(90deg, transparent 0 39px, rgba(88, 215, 255, 0.04) 40px);
}
.upgrade-hero::after {
  content: '';
  position: absolute;
  right: -80px;
  top: -130px;
  width: 340px;
  height: 340px;
  border: 1px solid rgba(88, 215, 255, 0.16);
  border-radius: 50%;
  box-shadow:
    0 0 0 45px rgba(88, 215, 255, 0.025),
    0 0 0 90px rgba(88, 215, 255, 0.018);
}
.eyebrow,
.section-head span {
  margin: 0 0 8px;
  color: var(--cyan);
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
  margin-bottom: 8px;
  font-size: clamp(30px, 4vw, 48px);
  letter-spacing: -0.04em;
}
h2 {
  margin-bottom: 0;
  font-size: 20px;
}
.hero-copy {
  max-width: 640px;
  margin-bottom: 0;
  color: var(--text-secondary);
}
.rail-health {
  z-index: 1;
  min-width: 250px;
  display: grid;
  grid-template-columns: auto 1fr;
  align-items: center;
  gap: 7px 12px;
  padding: 16px 18px;
  border-left: 2px solid var(--mint);
  background: rgba(3, 12, 17, 0.7);
}
.rail-health .pulse {
  grid-row: span 2;
  width: 10px;
  height: 10px;
  border-radius: 50%;
  background: var(--mint);
  box-shadow: 0 0 18px var(--mint);
  animation: pulse 1.8s infinite;
}
.rail-health strong,
.rail-health small {
  display: block;
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
}
.rail-health small {
  margin-top: 4px;
  color: var(--text-muted);
}
.rail-health button {
  grid-column: 2;
  justify-self: start;
}
button {
  border: 1px solid var(--border);
  color: var(--text-primary);
  background: #101d25;
  padding: 9px 14px;
  cursor: pointer;
}
button:hover:not(:disabled) {
  border-color: var(--cyan);
  color: var(--cyan);
}
button:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}
.banner {
  padding: 13px 16px;
  border-left: 3px solid;
  background: rgba(12, 21, 27, 0.94);
}
.banner.error {
  border-color: var(--rose);
  color: #ffc0ca;
}
.banner.notice {
  border-color: var(--mint);
  color: #b9ffdf;
}
.safety-strip {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  border: 1px solid var(--border);
  background: rgba(8, 17, 23, 0.72);
}
.safety-strip div {
  display: flex;
  align-items: center;
  gap: 11px;
  padding: 14px 17px;
  border-right: 1px solid var(--border);
}
.safety-strip div:last-child {
  border: 0;
}
.safety-strip b {
  color: var(--cyan);
  font:
    700 12px ui-monospace,
    monospace;
}
.safety-strip span {
  font-size: 13px;
  color: var(--text-secondary);
}
.workbench {
  display: grid;
  grid-template-columns: minmax(0, 1.08fr) minmax(320px, 0.92fr);
  gap: 20px;
}
.release-bay,
.launch-bay,
.ledger {
  padding: 22px;
  border: 1px solid var(--border);
  background: linear-gradient(145deg, rgba(17, 29, 37, 0.96), rgba(9, 17, 23, 0.98));
}
.section-head {
  display: flex;
  justify-content: space-between;
  gap: 18px;
  align-items: flex-start;
  margin-bottom: 20px;
}
.section-head strong {
  color: var(--text-muted);
  font:
    700 11px ui-monospace,
    monospace;
  letter-spacing: 0.08em;
}
.instruction,
.architecture-note {
  color: var(--text-secondary);
  font-size: 13px;
  line-height: 1.65;
}
.instruction code {
  color: var(--amber);
}
.manifest-drop {
  display: block;
  padding: 18px;
  border: 1px dashed rgba(88, 215, 255, 0.45);
  background: rgba(88, 215, 255, 0.035);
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
  color: var(--cyan);
  font-weight: 700;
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
  background: #081218;
  color: var(--text-primary);
  outline: none;
}
textarea {
  resize: vertical;
  min-height: 128px;
  margin: 12px 0;
  padding: 12px;
  font:
    12px/1.55 ui-monospace,
    SFMono-Regular,
    Consolas,
    monospace;
}
select {
  height: 42px;
  padding: 0 11px;
}
.launch-bay > label:not(.confirm-line) {
  display: block;
  margin-bottom: 14px;
}
.launch-bay > label > span {
  display: block;
  margin-bottom: 7px;
  color: var(--text-secondary);
  font-size: 12px;
}
.primary {
  border-color: rgba(88, 215, 255, 0.5);
  color: var(--cyan);
}
.danger-action {
  width: 100%;
  border-color: rgba(255, 199, 102, 0.58);
  color: var(--amber);
  font-weight: 800;
  letter-spacing: 0.04em;
}
.selection-proof {
  display: grid;
  grid-template-columns: 1fr auto 1fr;
  gap: 13px;
  align-items: center;
  padding: 14px 0 18px;
}
.selection-proof div {
  padding: 12px;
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
.architecture-note {
  margin: 11px 0 0;
  text-align: center;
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
.job-title > strong {
  font-size: 17px;
}
.job-title > span {
  color: var(--tone);
  font-weight: 700;
}
.job-title code {
  margin-left: auto;
  color: var(--text-muted);
}
.job-main p {
  margin: 6px 0 10px;
  color: var(--text-secondary);
  font-size: 13px;
}
.job-meta {
  display: flex;
  gap: 8px 18px;
  flex-wrap: wrap;
  color: var(--text-muted);
  font:
    11px ui-monospace,
    monospace;
}
.empty {
  padding: 35px 10px;
  text-align: center;
  color: var(--text-muted);
}
@keyframes pulse {
  50% {
    opacity: 0.42;
    transform: scale(0.72);
  }
}
@media (max-width: 980px) {
  .workbench {
    grid-template-columns: 1fr;
  }
  .safety-strip {
    grid-template-columns: 1fr 1fr;
  }
  .safety-strip div:nth-child(2) {
    border-right: 0;
  }
  .safety-strip div:nth-child(-n + 2) {
    border-bottom: 1px solid var(--border);
  }
}
@media (max-width: 680px) {
  .upgrade-page {
    padding: 16px;
  }
  .upgrade-hero {
    display: block;
    padding: 24px;
  }
  .rail-health {
    margin-top: 22px;
  }
  .safety-strip {
    grid-template-columns: 1fr;
  }
  .safety-strip div {
    border-right: 0;
    border-bottom: 1px solid var(--border);
  }
  .section-head {
    display: block;
  }
  .section-head > strong {
    display: block;
    margin-top: 8px;
  }
  .job-title code {
    width: 100%;
    margin-left: 0;
  }
}
@media (prefers-reduced-motion: reduce) {
  .pulse {
    animation: none;
  }
}
.agent-window-note {
  margin: 6px 0 0;
  color: var(--amber, var(--c-warn));
  font-size: 13px;
  line-height: 1.6;
}
</style>
