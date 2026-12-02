<script setup lang="ts">
// 报告详情视图（/reports/:id）。
// 职责：按路由 id 拉取单份 AI 报告（getReport => StoredReport，含正文 content），
// 在页头展示类型 / 格式 / 周期 / 生成时间，并提供源文下载、HTML→PDF 导出和复制；
// 正文以安全方式渲染——HTML 用完全禁用脚本的沙箱 iframe（sandbox=""），Markdown 用 <pre>。
// 数据来源：center 只读接口 GET /api/v1/reports/:id。404 等错误交由 <AsyncState> 呈现。
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError, getReport, getReportPDF } from '@/api'
import { useAsync } from '@/composables/useAsync'
import { formatDateTime, shortId } from '@/utils/format'
import AsyncState from '@/components/AsyncState.vue'

const route = useRoute()
const id = route.params.id as string

const { data, loading, error, reload } = useAsync(() => getReport(id))
onMounted(reload)

// 便捷别名：正常内容分支下必为非空，模板中统一用可选链访问以规避空值告警。
const report = computed(() => data.value)

// 「下载」：把已取回的正文内容打包为 Blob 触发浏览器下载。
// 不走 /raw 原始地址——普通导航带不上 Bearer 头会 401，一律用内存中的 content。
function downloadSource(): void {
  const r = data.value
  if (!r) return
  const ext = r.format === 'html' ? 'html' : 'md'
  const blob = new Blob([r.content], {
    type: r.format === 'html' ? 'text/html' : 'text/markdown',
  })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `report-${shortId(r.id)}.${ext}`
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

const pdfDownloading = ref(false)
const pdfFailed = ref(false)
const pdfError = ref<string | null>(null)
// While Center's Retry-After window is open the export button stays disabled, so a
// busy renderer is not hammered with immediate retries.
const pdfCoolingDown = ref(false)
let pdfTimer: ReturnType<typeof setTimeout> | undefined
let pdfCooldownTimer: ReturnType<typeof setTimeout> | undefined

function startPDFCooldown(seconds: number): void {
  if (pdfCooldownTimer) clearTimeout(pdfCooldownTimer)
  pdfCoolingDown.value = true
  pdfCooldownTimer = setTimeout(() => {
    pdfCoolingDown.value = false
    pdfCooldownTimer = undefined
  }, seconds * 1000)
}

// pdfFailureMessage maps Center's PDF export statuses (reports.go pdfDownload) to
// distinct operator guidance instead of one opaque "failed".
function pdfFailureMessage(e: unknown): string {
  if (!(e instanceof ApiError)) return 'PDF 导出失败，请稍后重试'
  const retry = e.retryAfterSeconds
  switch (e.status) {
    case 0:
      return '无法连接到服务端，PDF 未导出'
    case 404:
      return '报告不存在或已无权访问'
    case 409:
      return '只有 HTML 报告可以导出 PDF'
    case 429:
      return `PDF 渲染器繁忙，请${retry !== undefined ? ` ${retry} 秒后` : '稍后'}重试`
    case 503:
      return retry !== undefined
        ? `PDF 渲染服务暂不可用，请 ${retry} 秒后重试`
        : 'PDF 渲染服务未启用或暂不可用，请联系管理员确认渲染组件'
    default:
      return 'PDF 导出失败，请稍后重试'
  }
}

async function downloadPDF(): Promise<void> {
  const r = data.value
  if (!r || r.format !== 'html' || pdfDownloading.value || pdfCoolingDown.value) return
  pdfDownloading.value = true
  pdfFailed.value = false
  pdfError.value = null
  try {
    const blob = await getReportPDF(r.id)
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `sentineledr-report-${r.id}.pdf`
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  } catch (e) {
    pdfFailed.value = true
    pdfError.value = pdfFailureMessage(e)
    if (e instanceof ApiError && e.retryAfterSeconds !== undefined && e.retryAfterSeconds > 0) {
      startPDFCooldown(e.retryAfterSeconds)
    }
    if (pdfTimer) clearTimeout(pdfTimer)
    pdfTimer = setTimeout(() => {
      pdfFailed.value = false
    }, 2000)
  } finally {
    pdfDownloading.value = false
  }
}

// 「复制」：写入系统剪贴板，成功后短暂显示「已复制」再复位。
const copied = ref(false)
let copyTimer: ReturnType<typeof setTimeout> | undefined

async function copyReport(): Promise<void> {
  const r = data.value
  if (!r) return
  // clipboard 在不安全上下文中可能缺失——用可选链拿到 Promise，缺失则直接放弃。
  const p = navigator.clipboard?.writeText(r.content)
  if (!p) return
  try {
    await p
    copied.value = true
    if (copyTimer) clearTimeout(copyTimer)
    copyTimer = setTimeout(() => {
      copied.value = false
    }, 1600)
  } catch {
    // 剪贴板写入被拒绝时静默忽略，不打断阅读。
  }
}

onUnmounted(() => {
  if (copyTimer) clearTimeout(copyTimer)
  if (pdfTimer) clearTimeout(pdfTimer)
  if (pdfCooldownTimer) clearTimeout(pdfCooldownTimer)
})
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div class="head-main">
        <RouterLink class="back-link" to="/reports">← 返回报告列表</RouterLink>
        <div class="page-title">报告详情</div>
        <div v-if="report" class="report-meta">
          <span class="meta-item">类型：{{ report.kind }}</span>
          <span class="pill fmt">{{ report.format }}</span>
          <span class="meta-item">
            周期：{{ formatDateTime(report?.period_from) }} →
            {{ formatDateTime(report?.period_to) }}
          </span>
          <span class="meta-item">生成于：{{ formatDateTime(report?.created_at) }}</span>
          <span class="meta-item mono faint">{{ shortId(report.id) }}</span>
        </div>
      </div>
      <div v-if="report" class="head-actions">
        <button class="btn btn-sm" type="button" @click="downloadSource">下载源文</button>
        <button
          v-if="report.format === 'html'"
          class="btn btn-sm"
          type="button"
          :disabled="pdfDownloading || pdfCoolingDown"
          @click="downloadPDF"
        >
          {{ pdfDownloading ? '生成中…' : pdfFailed ? '导出失败' : '导出 PDF' }}
        </button>
        <button class="btn btn-sm" type="button" @click="copyReport">
          {{ copied ? '已复制' : '复制' }}
        </button>
      </div>
    </div>
    <p v-if="pdfError" class="pdf-error" role="alert">{{ pdfError }}</p>

    <AsyncState :loading="loading && !data" :error="error" @retry="reload">
      <section v-if="report" class="card report-card">
        <div class="card-header">
          <span class="card-title">报告正文</span>
          <span class="faint">{{ report?.format === 'html' ? 'HTML 预览' : 'Markdown 源文' }}</span>
        </div>
        <!-- HTML：完全禁用脚本/表单/同源的沙箱 iframe，仅渲染 HTML/CSS -->
        <iframe
          v-if="report?.format === 'html'"
          class="report-frame"
          sandbox=""
          :srcdoc="report?.content ?? ''"
          title="报告内容"
        ></iframe>
        <!-- Markdown：等宽、保留换行、可横向滚动 -->
        <pre v-else class="report-md">{{ report?.content }}</pre>
      </section>
    </AsyncState>
  </div>
</template>

<style scoped>
.head-main {
  min-width: 0;
}
.back-link {
  display: inline-block;
  font-size: var(--fs-sm);
  color: var(--c-text-muted);
  margin-bottom: var(--sp-2);
}
.back-link:hover {
  color: var(--c-accent);
}
.report-meta {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--sp-2) var(--sp-4);
  margin-top: var(--sp-2);
  font-size: var(--fs-sm);
  color: var(--c-text-muted);
}
.meta-item {
  white-space: nowrap;
}
/* 通用 .pill 无默认底色，这里给格式标签补一套中性描边样式 */
.pill.fmt {
  background: var(--c-surface-2);
  color: var(--c-text-muted);
  border: 1px solid var(--c-border);
}
.head-actions {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
}
.pdf-error {
  margin: 0 0 var(--sp-4);
  color: var(--c-danger);
  font-size: var(--fs-sm);
}
.report-card {
  overflow: hidden;
}
.report-frame {
  display: block;
  width: 100%;
  min-height: 60vh;
  border: none;
  border-top: 1px solid var(--c-border);
  /* 报告 HTML 通常按浅色排版，给沙箱一个白底以保证可读性（规范允许白色） */
  background: #ffffff;
}
.report-md {
  margin: 0;
  padding: var(--sp-5);
  max-height: 72vh;
  overflow: auto;
  font-family: var(--font-mono);
  font-size: var(--fs-sm);
  line-height: var(--lh-normal);
  color: var(--c-text);
  white-space: pre;
  background: var(--c-surface-2);
  border-top: 1px solid var(--c-border);
}
</style>
