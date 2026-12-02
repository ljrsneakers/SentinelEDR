<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import {
  enqueueMaintenanceUpgrade,
  listMaintenanceReleases,
  listMaintenanceUpgrades,
  registerMaintenanceRelease,
  type Agent,
  type MaintenanceRelease,
  type MaintenanceReleaseManifest,
  type MaintenanceUpgradeJob,
  type MaintenanceUpgradeStatus,
} from '@/api'
import { toMessage } from '@/composables/useAsync'
import { formatDateTime } from '@/utils/format'
import {
  AGENT_CATALOG_MAX_PAGES,
  AGENT_CATALOG_PAGE_SIZE,
  loadActiveAgentCatalog,
} from '@/utils/agentCatalog'

const releases = ref<MaintenanceRelease[]>([])
const jobs = ref<MaintenanceUpgradeJob[]>([])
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
    ['pending', 'delivered', 'staged', 'activated', 'execution_unknown'].includes(job.status),
  ),
)
const canEnqueue = computed(
  () => selectedAgent.value && selectedRelease.value && confirmed.value && !enqueueing.value,
)

const statusMeta: Record<
  MaintenanceUpgradeStatus,
  { label: string; detail: string; tone: string }
> = {
  pending: { label: '等待领取', detail: '任务已提交，等待目标探针心跳。', tone: 'warning' },
  delivered: {
    label: '正在取件',
    detail: '探针已领取任务，正通过固定 mTLS 摘要地址取件。',
    tone: 'info',
  },
  staged: { label: '已暂存', detail: '签名与 ELF 已复核，候选工具尚未切换。', tone: 'info' },
  activated: {
    label: '已激活，待自检',
    detail: '新 CLI 已换位，但只有固定自检成功并提交后才算完成。',
    tone: 'warning',
  },
  succeeded: {
    label: '升级成功',
    detail: '新 CLI 自检成功，旧副本已按事务提交。',
    tone: 'success',
  },
  failed: {
    label: '升级失败',
    detail: '候选在激活前失败；没有把未知结果当作成功。',
    tone: 'danger',
  },
  rolled_back: {
    label: '已回滚',
    detail: '新 CLI 未通过确认，已恢复已知良好版本。',
    tone: 'danger',
  },
  execution_unknown: {
    label: '执行结果未知',
    detail: '主机状态无法证明；该 Agent 的全部控制轨道保持阻断，必须人工现场核查。',
    tone: 'blocked',
  },
}

async function load(initial = false): Promise<void> {
  if (initial) loading.value = true
  else refreshing.value = true
  try {
    const [releasePage, jobPage, agentCatalog] = await Promise.all([
      listMaintenanceReleases(),
      listMaintenanceUpgrades(),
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
    if (!selectedRelease.value && releases.value[0]) {
      selectedRelease.value = releases.value[0].release_id
    }
    error.value = null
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
    error.value = '维护发行清单超过 16 KiB，已拒绝读取。'
    input.value = ''
    return
  }
  manifestText.value = await file.text()
  input.value = ''
}

function parseManifest(): MaintenanceReleaseManifest {
  const value = JSON.parse(manifestText.value) as Record<string, unknown>
  const manifest: MaintenanceReleaseManifest = {
    release_id: String(value.release_id || ''),
    target_version: String(value.target_version || ''),
    tool: 'quarantinekeyctl',
    architecture: value.architecture === 'arm64' ? 'arm64' : 'amd64',
    sha256: String(value.sha256 || ''),
    size: Number(value.size),
    signature: String(value.signature || ''),
  }
  if (
    value.tool !== 'quarantinekeyctl' ||
    !manifest.release_id ||
    !manifest.target_version ||
    (value.architecture !== 'amd64' && value.architecture !== 'arm64') ||
    !/^[0-9a-f]{64}$/.test(manifest.sha256) ||
    !Number.isSafeInteger(manifest.size) ||
    manifest.size < 1 ||
    !manifest.signature
  ) {
    throw new Error('清单必须是固定 quarantinekeyctl 签名发行')
  }
  return manifest
}

async function registerRelease(): Promise<void> {
  error.value = null
  notice.value = null
  registering.value = true
  try {
    const release = await registerMaintenanceRelease(parseManifest())
    notice.value = `维护发行 ${release.release_id} 已由 Center 复核并登记。`
    manifestText.value = ''
    await load()
    selectedRelease.value = release.release_id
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
    const job = await enqueueMaintenanceUpgrade(selectedAgent.value, selectedRelease.value)
    jobs.value = [job, ...jobs.value.filter((item) => item.id !== job.id)]
    confirmed.value = false
    notice.value = '单机维护工具升级已提交；激活不等于成功，页面会继续跟踪固定自检结果。'
  } catch (e) {
    error.value = toMessage(e)
  } finally {
    enqueueing.value = false
  }
}

function shortID(value: string): string {
  return value.length <= 18 ? value : `${value.slice(0, 8)}…${value.slice(-6)}`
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
  <main class="maintenance-page">
    <header class="maintenance-hero">
      <div>
        <p class="eyebrow">FIXED TOOL RAIL / OWNER CONTROL</p>
        <h1>维护工具升级</h1>
        <p>仅升级 <code>quarantinekeyctl</code>。固定工具、固定目标、单机确认、三阶段证明。</p>
      </div>
      <div class="rail-state">
        <span aria-hidden="true"></span>
        <strong>{{ activeJobs.length }} 个阻断或活动任务</strong>
        <button :disabled="refreshing" @click="load()">
          {{ refreshing ? '同步中' : '同步账本' }}
        </button>
      </div>
    </header>

    <div v-if="error" class="banner error" role="alert">{{ error }}</div>
    <div v-if="notice" class="banner notice" role="status">{{ notice }}</div>

    <section class="boundary" aria-label="维护升级安全边界">
      <div><b>01</b><span>离线签名清单</span></div>
      <div><b>02</b><span>固定 quarantinekeyctl</span></div>
      <div><b>03</b><span>激活后独立自检</span></div>
      <div><b>04</b><span>结果未知则永久阻断</span></div>
    </section>

    <section class="workbench">
      <article>
        <div class="section-head">
          <div>
            <small>RELEASE INTAKE</small>
            <h2>登记签名发行</h2>
          </div>
          <b>{{ releases.length }}</b>
        </div>
        <p class="instruction">
          使用 <code>release-tool sign-maintenance</code> 离线生成清单，并把对应 ELF 放入 Center
          固定只读发行目录。浏览器不上传二进制，也不提交路径或 URL。
        </p>
        <label class="manifest-drop">
          <input type="file" accept="application/json,.json" @change="chooseManifest" />
          <strong>选择维护发行清单</strong><span>JSON · 最大 16 KiB · 工具身份不可更改</span>
        </label>
        <textarea
          v-model="manifestText"
          rows="7"
          spellcheck="false"
          placeholder="粘贴 sign-maintenance 生成的 JSON"
        ></textarea>
        <button
          class="primary"
          :disabled="registering || !manifestText.trim()"
          @click="registerRelease"
        >
          {{ registering ? '正在验证…' : '验证并登记' }}
        </button>
      </article>

      <article>
        <div class="section-head">
          <div>
            <small>SINGLE AGENT</small>
            <h2>提交单机任务</h2>
          </div>
          <b>OWNER</b>
        </div>
        <label
          ><span>目标探针</span
          ><select v-model="selectedAgent">
            <option value="">选择一个未吊销探针</option>
            <option v-for="agent in agents" :key="agent.id" :value="agent.id">
              {{ agent.hostname || shortID(agent.id) }} · {{ agent.version || 'unknown' }}
            </option>
          </select></label
        >
        <p v-if="agentsTruncated" class="agent-window-note" role="status">
          仅载入最近入册的前 {{ agentWindow }} 个未吊销探针，列表可能不完整；请到探针页确认目标。
        </p>
        <label
          ><span>维护发行</span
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
        <div class="tool-lock">
          <span>LOCKED TARGET</span><strong>quarantinekeyctl</strong
          ><small>页面无法选择路径、命令或其它工具</small>
        </div>
        <label class="confirm"
          ><input v-model="confirmed" type="checkbox" /><span
            >我确认只向这一台探针提交维护 CLI 升级，并理解 execution_unknown
            会阻断后续控制任务。</span
          ></label
        >
        <button class="submit" :disabled="!canEnqueue" @click="enqueue">
          {{ enqueueing ? '正在提交…' : '提交维护升级' }}
        </button>
      </article>
    </section>

    <section class="ledger">
      <div class="section-head">
        <div>
          <small>AUTHORITATIVE LEDGER</small>
          <h2>维护升级账本</h2>
        </div>
        <b>8s</b>
      </div>
      <div v-if="loading" class="empty">正在读取维护升级账本…</div>
      <div v-else-if="!jobs.length" class="empty">尚无维护工具升级任务。</div>
      <ol v-else>
        <li v-for="job in jobs" :key="job.id" :data-tone="statusMeta[job.status].tone">
          <i aria-hidden="true"></i>
          <div>
            <header>
              <strong>{{ job.release.target_version }}</strong
              ><span>{{ statusMeta[job.status].label }}</span
              ><code>{{ shortID(job.id) }}</code>
            </header>
            <p>{{ statusMeta[job.status].detail }}</p>
            <footer>
              <span>{{ shortID(job.agent_id) }}</span
              ><span>{{ job.from_version }} → {{ job.release.target_version }}</span
              ><span>{{ job.release.architecture }}</span
              ><time>{{ formatDateTime(job.created_at) }}</time>
            </footer>
          </div>
        </li>
      </ol>
    </section>
  </main>
</template>

<style scoped>
.maintenance-page {
  display: grid;
  gap: 22px;
  padding: 28px;
  color: var(--c-text);
}
.maintenance-hero {
  display: flex;
  justify-content: space-between;
  gap: 24px;
  padding: 30px 32px;
  border: 1px solid var(--c-border);
  background: linear-gradient(120deg, var(--c-surface), var(--c-bg));
}
.eyebrow,
.section-head small {
  color: var(--c-accent);
  font: 700 11px/1.2 var(--font-mono);
  letter-spacing: 0.15em;
}
h1 {
  margin: 5px 0 8px;
  font-size: clamp(30px, 4vw, 46px);
  letter-spacing: -0.04em;
}
h2,
p {
  margin-top: 0;
}
.maintenance-hero p {
  margin-bottom: 0;
  color: var(--c-text-muted);
}
code {
  color: var(--c-warn);
}
.rail-state {
  min-width: 245px;
  display: grid;
  grid-template-columns: auto 1fr;
  gap: 10px;
  align-items: center;
  padding: 16px;
  border-left: 2px solid var(--c-accent);
  background: color-mix(in srgb, var(--c-bg) 82%, transparent);
}
.rail-state > span {
  width: 9px;
  height: 9px;
  background: var(--c-accent);
  box-shadow: 0 0 15px var(--c-accent);
}
.rail-state button {
  grid-column: 2;
  justify-self: start;
}
button {
  padding: 9px 14px;
  border: 1px solid var(--c-border);
  background: var(--c-bg);
  color: var(--c-text);
  cursor: pointer;
}
button:hover:not(:disabled),
button:focus-visible {
  border-color: var(--c-accent);
  outline: none;
}
button:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}
.banner {
  padding: 13px 16px;
  border-left: 3px solid;
  background: var(--c-surface);
}
.banner.error {
  border-color: var(--c-danger);
  color: var(--c-danger);
}
.banner.notice {
  border-color: var(--c-success);
  color: var(--c-success);
}
.boundary {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  border: 1px solid var(--c-border);
}
.boundary div {
  display: flex;
  gap: 10px;
  padding: 14px 16px;
  border-right: 1px solid var(--c-border);
}
.boundary div:last-child {
  border: 0;
}
.boundary b {
  color: var(--c-accent);
  font: 700 12px var(--font-mono);
}
.boundary span {
  color: var(--c-text-muted);
  font-size: 13px;
}
.workbench {
  display: grid;
  grid-template-columns: minmax(0, 1.08fr) minmax(320px, 0.92fr);
  gap: 20px;
}
.workbench article,
.ledger {
  padding: 22px;
  border: 1px solid var(--c-border);
  background: var(--c-surface);
}
.section-head {
  display: flex;
  justify-content: space-between;
  gap: 16px;
  margin-bottom: 18px;
}
.section-head h2 {
  margin: 5px 0 0;
}
.section-head > b {
  color: var(--c-text-muted);
  font: 700 11px var(--font-mono);
}
.instruction {
  color: var(--c-text-muted);
  font-size: 13px;
  line-height: 1.65;
}
.manifest-drop {
  position: relative;
  display: block;
  padding: 18px;
  border: 1px dashed var(--c-accent);
  cursor: pointer;
}
.manifest-drop:focus-within {
  outline: 2px solid var(--c-focus);
  outline-offset: 2px;
}
.manifest-drop input {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  opacity: 0;
  cursor: pointer;
}
.manifest-drop strong,
.manifest-drop span {
  display: block;
}
.manifest-drop strong {
  color: var(--c-accent);
}
.manifest-drop span {
  margin-top: 5px;
  color: var(--c-text-faint);
  font-size: 12px;
}
textarea,
select {
  width: 100%;
  box-sizing: border-box;
  border: 1px solid var(--c-border);
  background: var(--c-bg);
  color: var(--c-text);
}
textarea {
  min-height: 128px;
  margin: 12px 0;
  padding: 12px;
  resize: vertical;
  font: 12px/1.55 var(--font-mono);
}
select {
  height: 42px;
  padding: 0 10px;
}
.workbench article > label:not(.manifest-drop, .confirm) {
  display: block;
  margin-bottom: 14px;
}
.workbench article > label > span {
  display: block;
  margin-bottom: 7px;
  color: var(--c-text-muted);
  font-size: 12px;
}
.primary {
  color: var(--c-accent);
  border-color: var(--c-accent);
}
.tool-lock {
  margin: 18px 0;
  padding: 14px;
  border-left: 2px solid var(--c-warn);
  background: color-mix(in srgb, var(--c-warn) 6%, transparent);
}
.tool-lock span,
.tool-lock strong,
.tool-lock small {
  display: block;
}
.tool-lock span {
  color: var(--c-warn);
  font: 700 10px var(--font-mono);
}
.tool-lock strong {
  margin: 5px 0;
}
.tool-lock small {
  color: var(--c-text-faint);
}
.confirm {
  display: grid;
  grid-template-columns: auto 1fr;
  gap: 9px;
  margin: 0 0 16px;
  line-height: 1.5;
}
.confirm input {
  margin-top: 4px;
}
.confirm span {
  margin: 0 !important;
}
.submit {
  width: 100%;
  color: var(--c-warn);
  border-color: var(--c-warn);
  font-weight: 800;
}
.ledger ol {
  list-style: none;
  margin: 0;
  padding: 0;
}
.ledger li {
  --tone: var(--c-accent);
  display: grid;
  grid-template-columns: 12px 1fr;
  gap: 12px;
  padding: 17px 2px;
  border-top: 1px solid var(--c-border);
}
.ledger li[data-tone='warning'] {
  --tone: var(--c-warn);
}
.ledger li[data-tone='success'] {
  --tone: var(--c-success);
}
.ledger li[data-tone='danger'],
.ledger li[data-tone='blocked'] {
  --tone: var(--c-danger);
}
.ledger li[data-tone='blocked'] {
  background: color-mix(in srgb, var(--c-danger) 5%, transparent);
}
.ledger li > i {
  width: 8px;
  height: 8px;
  margin-top: 7px;
  border: 2px solid var(--tone);
  box-shadow: 0 0 10px var(--tone);
}
.ledger header {
  display: flex;
  gap: 12px;
  align-items: center;
  flex-wrap: wrap;
}
.ledger header span {
  color: var(--tone);
  font-weight: 800;
}
.ledger header code {
  margin-left: auto;
  color: var(--c-text-faint);
}
.ledger li p {
  margin: 6px 0 10px;
  color: var(--c-text-muted);
  font-size: 13px;
}
.ledger footer {
  display: flex;
  gap: 8px 18px;
  flex-wrap: wrap;
  color: var(--c-text-faint);
  font: 11px var(--font-mono);
}
.empty {
  padding: 34px 10px;
  text-align: center;
  color: var(--c-text-faint);
}
@media (max-width: 980px) {
  .workbench {
    grid-template-columns: 1fr;
  }
  .boundary {
    grid-template-columns: 1fr 1fr;
  }
}
@media (max-width: 680px) {
  .maintenance-page {
    padding: 16px;
  }
  .maintenance-hero {
    display: block;
    padding: 24px;
  }
  .rail-state {
    margin-top: 22px;
  }
  .boundary {
    grid-template-columns: 1fr;
  }
  .boundary div {
    border-right: 0;
    border-bottom: 1px solid var(--border);
  }
  .ledger header code {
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
