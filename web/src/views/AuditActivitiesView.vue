<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import {
  listAuditActivities,
  type AuditAction,
  type AuditActivity,
  type AuditTargetType,
} from '@/api'
import { toMessage } from '@/composables/useAsync'
import { formatDateTime } from '@/utils/format'

const LIMIT = 50
const items = ref<AuditActivity[]>([])
const loading = ref(false)
const loadingMore = ref(false)
const error = ref<string | null>(null)
const nextBeforeID = ref<string>()
const filters = reactive<{ target_type: '' | AuditTargetType; action: '' | AuditAction }>({
  target_type: '',
  action: '',
})

const actionMeta: Record<
  AuditAction,
  { label: string; family: string; target: AuditTargetType; tone: string }
> = {
  'finding.status_changed': {
    label: '告警处置状态变更',
    family: 'FINDING',
    target: 'finding',
    tone: 'cyan',
  },
  'finding.assignee_changed': {
    label: '告警负责人变更',
    family: 'FINDING',
    target: 'finding',
    tone: 'cyan',
  },
  'user.created': { label: '账号创建', family: 'IDENTITY', target: 'user', tone: 'mint' },
  'user.authorization_changed': {
    label: '账号授权变更',
    family: 'IDENTITY',
    target: 'user',
    tone: 'mint',
  },
  'user.password_reset': {
    label: '管理员重置临时口令',
    family: 'IDENTITY',
    target: 'user',
    tone: 'mint',
  },
  'user.deleted': { label: '账号删除', family: 'IDENTITY', target: 'user', tone: 'rose' },
  'user.restored': { label: '账号恢复', family: 'IDENTITY', target: 'user', tone: 'mint' },
  'user.sessions_revoked': {
    label: '全部会话撤销',
    family: 'SESSION',
    target: 'user',
    tone: 'amber',
  },
  'user.mfa_reset': { label: 'MFA 重置', family: 'MFA', target: 'user', tone: 'amber' },
  'user.mfa_enabled': { label: 'MFA 启用', family: 'MFA', target: 'user', tone: 'mint' },
  'user.mfa_disabled': { label: 'MFA 停用', family: 'MFA', target: 'user', tone: 'amber' },
  'user.mfa_recovery_codes_regenerated': {
    label: 'MFA 恢复码重新生成',
    family: 'MFA',
    target: 'user',
    tone: 'amber',
  },
  'agent.revoked': { label: '探针永久吊销', family: 'AGENT', target: 'agent', tone: 'rose' },
  'command.enqueued': {
    label: '人工处置命令入队',
    family: 'RESPONSE',
    target: 'command',
    tone: 'amber',
  },
  'security_rule.created': {
    label: '安全规则创建',
    family: 'RULE',
    target: 'security_rule',
    tone: 'mint',
  },
  'security_rule.updated': {
    label: '安全规则更新',
    family: 'RULE',
    target: 'security_rule',
    tone: 'cyan',
  },
  'alert_policy.created': {
    label: '告警策略创建',
    family: 'ALERT ROUTE',
    target: 'alert_channel',
    tone: 'mint',
  },
  'alert_policy.updated': {
    label: '告警策略更新',
    family: 'ALERT ROUTE',
    target: 'alert_channel',
    tone: 'cyan',
  },
  'ai_setting.created': {
    label: 'AI 设置创建',
    family: 'AI CONTROL',
    target: 'ai_setting',
    tone: 'mint',
  },
  'ai_setting.updated': {
    label: 'AI 设置更新',
    family: 'AI CONTROL',
    target: 'ai_setting',
    tone: 'cyan',
  },
  'report.generated': {
    label: '安全报告生成',
    family: 'REPORT',
    target: 'report',
    tone: 'cyan',
  },
  'agent_upgrade.requested': {
    label: '探针升级已请求',
    family: 'AGENT UPGRADE',
    target: 'agent_upgrade',
    tone: 'amber',
  },
  'agent_upgrade.succeeded': {
    label: '探针升级成功',
    family: 'AGENT UPGRADE',
    target: 'agent_upgrade',
    tone: 'mint',
  },
  'agent_upgrade.failed': {
    label: '探针升级失败',
    family: 'AGENT UPGRADE',
    target: 'agent_upgrade',
    tone: 'rose',
  },
  'agent_upgrade.rolled_back': {
    label: '探针升级已回滚',
    family: 'AGENT UPGRADE',
    target: 'agent_upgrade',
    tone: 'rose',
  },
  'agent_config.requested': {
    label: '探针配置已请求',
    family: 'AGENT CONFIG',
    target: 'agent_config',
    tone: 'amber',
  },
  'agent_config.succeeded': {
    label: '探针配置成功',
    family: 'AGENT CONFIG',
    target: 'agent_config',
    tone: 'mint',
  },
  'agent_config.failed': {
    label: '探针配置失败',
    family: 'AGENT CONFIG',
    target: 'agent_config',
    tone: 'rose',
  },
  'agent_config.rolled_back': {
    label: '探针配置已回滚',
    family: 'AGENT CONFIG',
    target: 'agent_config',
    tone: 'rose',
  },
}

const targetLabels: Record<AuditTargetType, string> = {
  finding: '告警处置',
  user: '账号与认证',
  agent: '探针生命周期',
  command: '人工处置命令',
  security_rule: '租户安全规则',
  alert_channel: '租户告警策略',
  ai_setting: '组织 AI 设置',
  report: '安全报告',
  agent_upgrade: '探针升级',
  agent_config: '探针配置',
}
const statusLabels: Record<string, string> = {
  open: '待处理',
  investigating: '调查中',
  contained: '已遏制',
  resolved: '已解决',
  false_positive: '误报',
}
const roleLabels: Record<string, string> = {
  owner: '组织所有者',
  admin: '管理员',
  analyst: '分析师',
  viewer: '只读',
}
const severityLabels: Record<string, string> = {
  info: '提示',
  low: '低危',
  medium: '中危',
  high: '高危',
  critical: '严重',
}
const providerLabels: Record<string, string> = {
  none: '关闭',
  deepseek: 'DeepSeek',
  anthropic: 'Anthropic',
  local: '本地模型',
}

const actionOptions = computed(() =>
  (Object.entries(actionMeta) as Array<[AuditAction, (typeof actionMeta)[AuditAction]]>).filter(
    ([, meta]) => !filters.target_type || meta.target === filters.target_type,
  ),
)
const loadedFamilies = computed(
  () => new Set(items.value.map((item) => actionMeta[item.action].family)).size,
)

function requestParams(beforeID?: string) {
  return {
    limit: LIMIT,
    before_id: beforeID,
    target_type: filters.target_type || undefined,
    action: filters.action || undefined,
  }
}

async function load(reset = true): Promise<void> {
  if (reset) loading.value = true
  else loadingMore.value = true
  error.value = null
  try {
    const page = await listAuditActivities(requestParams(reset ? undefined : nextBeforeID.value))
    items.value = reset ? page.items : items.value.concat(page.items)
    nextBeforeID.value = page.next_before_id
  } catch (e) {
    error.value = toMessage(e)
  } finally {
    loading.value = false
    loadingMore.value = false
  }
}

function changeTargetType(): void {
  if (filters.action && actionMeta[filters.action].target !== filters.target_type)
    filters.action = ''
}

function shortID(value: string): string {
  return value.length <= 15 ? value : `${value.slice(0, 8)}…${value.slice(-4)}`
}

function actorLabel(item: AuditActivity): string {
  return item.actor_kind === 'system'
    ? item.action === 'report.generated'
      ? '定时报告调度器'
      : item.action.startsWith('agent_upgrade.')
        ? '探针升级控制器'
        : item.action.startsWith('agent_config.')
          ? '探针配置控制器'
          : '带外灾备工具'
    : item.actor_username || shortID(item.actor_user_id || '')
}

function targetLabel(item: AuditActivity): string {
  if (item.target_label) return item.target_label
  return `${targetLabels[item.target_type]} · ${shortID(item.target_id)}`
}

function targetLink(item: AuditActivity): string | undefined {
  if (item.target_type === 'finding') return `/findings/${encodeURIComponent(item.target_id)}`
  if (item.target_type === 'agent') return `/agents/${encodeURIComponent(item.target_id)}`
  if (item.target_type === 'command' && item.agent_id)
    return `/agents/${encodeURIComponent(item.agent_id)}`
  if (item.target_type === 'security_rule') return '/rules'
  if (item.target_type === 'alert_channel') return '/alert-settings'
  if (item.target_type === 'ai_setting') return '/settings#ai'
  if (item.target_type === 'report') return `/reports/${encodeURIComponent(item.target_id)}`
  if (item.target_type === 'agent_upgrade') return '/agent-upgrades'
  if (item.target_type === 'agent_config') return '/agent-configs'
  return undefined
}

function transition(item: AuditActivity): string {
  if (item.action === 'finding.status_changed') {
    return `${statusLabels[item.from_status || ''] || item.from_status} → ${statusLabels[item.to_status || ''] || item.to_status}`
  }
  if (item.action === 'finding.assignee_changed') {
    return `${item.from_assignee_user_id ? shortID(item.from_assignee_user_id) : '未分配'} → ${item.to_assignee_user_id ? shortID(item.to_assignee_user_id) : '未分配'}`
  }
  if (item.action === 'user.authorization_changed') {
    const role = `${roleLabels[item.from_role || ''] || item.from_role} → ${roleLabels[item.to_role || ''] || item.to_role}`
    const active =
      item.from_active === item.to_active ? '' : item.to_active ? ' · 已启用' : ' · 已停用'
    return role + active
  }
  if (
    item.action === 'user.created' ||
    item.action === 'user.deleted' ||
    item.action === 'user.restored'
  ) {
    return roleLabels[item.to_role || ''] || item.to_role || '固定生命周期事实'
  }
  if (item.action === 'user.mfa_reset' && item.method === 'adminctl_disaster_recovery')
    return '带外灾备复位'
  if (item.action.startsWith('user.mfa_'))
    return item.method === 'recovery' ? '恢复码确认' : 'TOTP 确认'
  if (item.action === 'agent.revoked' && item.server_id)
    return `父服务器 ${shortID(item.server_id)}`
  if (item.action === 'command.enqueued')
    return item.command_action === 'block_ip' ? '封禁 IP → 等待探针执行' : '解除封禁 → 等待探针执行'
  if (item.action === 'security_rule.created' || item.action === 'security_rule.updated') {
    const version =
      item.action === 'security_rule.updated'
        ? `v${item.from_rule_version} → v${item.result_rule_version}`
        : `v${item.result_rule_version}`
    const state = item.rule_enabled ? '已启用' : '已停用'
    return `${version} · ${severityLabels[item.rule_severity || ''] || item.rule_severity} · ${item.rule_score} 分 · ${state}`
  }
  if (item.action === 'alert_policy.created' || item.action === 'alert_policy.updated') {
    const version =
      item.action === 'alert_policy.updated'
        ? `v${item.from_alert_version} → v${item.result_alert_version}`
        : `v${item.result_alert_version}`
    const state = item.result_alert_enabled ? '已启用' : '已停用'
    const current =
      severityLabels[item.result_alert_min_severity || ''] || item.result_alert_min_severity
    if (item.action === 'alert_policy.updated') {
      const previous =
        severityLabels[item.from_alert_min_severity || ''] || item.from_alert_min_severity
      return `${version} · ${previous} → ${current} · ${state}`
    }
    return `${version} · ${current} · ${state}`
  }
  if (item.action === 'ai_setting.created' || item.action === 'ai_setting.updated') {
    const version =
      item.action === 'ai_setting.updated'
        ? `v${item.from_ai_version} → v${item.result_ai_version}`
        : `v${item.result_ai_version}`
    const state = item.result_ai_enabled ? '已启用' : '已停用'
    const key = item.result_ai_has_api_key ? '密钥已保存' : '无持久密钥'
    const current = providerLabels[item.result_ai_provider || ''] || item.result_ai_provider
    if (item.action === 'ai_setting.updated') {
      const previous = providerLabels[item.from_ai_provider || ''] || item.from_ai_provider
      return `${version} · ${previous} → ${current} · ${state} · ${key}`
    }
    return `${version} · ${current} · ${state} · ${key}`
  }
  if (item.action.startsWith('agent_upgrade.')) {
    const state = item.upgrade_status
      ? {
          requested: '等待探针领取',
          succeeded: 'READY 已确认',
          failed: '升级失败',
          rolled_back: '已恢复已知良好版本',
        }[item.upgrade_status]
      : ''
    return `${item.from_agent_version || 'unknown'} → ${item.target_agent_version || 'unknown'} · ${state}`
  }
  if (item.action.startsWith('agent_config.')) {
    const state = item.config_status
      ? {
          requested: '等待探针领取',
          succeeded: 'READY 已确认',
          failed: '配置失败',
          rolled_back: '已恢复上一配置',
        }[item.config_status]
      : ''
    return `r${item.from_config_revision ?? 0} → r${item.target_config_revision ?? 0} · ${state}`
  }
  if (item.action === 'report.generated') {
    const source = item.method === 'scheduled' ? '系统定时生成' : '管理员手动生成'
    const scope = item.server_id ? `服务器 ${shortID(item.server_id)}` : '组织范围'
    return `${source} · ${scope}`
  }
  return '固定事务审计事实'
}

onMounted(() => void load())
</script>

<template>
  <section class="audit-page">
    <header class="audit-hero">
      <div>
        <div class="eyebrow">COMMITTED MANAGEMENT ACTIVITY / FIXED UNION</div>
        <h1>已提交管理活动</h1>
        <p>只展示与业务变更一同持久提交的固定审计事实；原始 detail、请求 IP 与秘密保持封存。</p>
      </div>
      <button class="refresh-button" :disabled="loading" @click="load()">
        {{ loading ? '同步中…' : '刷新账本' }}
      </button>
    </header>

    <section class="coverage-ledger" aria-label="当前审计覆盖账本">
      <div class="coverage-stat primary">
        <span>FIXED ACTIONS</span>
        <strong>29</strong>
        <small>当前版本白名单</small>
      </div>
      <div class="coverage-stat">
        <span>LOADED</span>
        <strong>{{ items.length }}</strong>
        <small>当前已加载活动</small>
      </div>
      <div class="coverage-stat">
        <span>FAMILIES</span>
        <strong>{{ loadedFamilies }}</strong>
        <small>当前页动作族</small>
      </div>
      <div class="coverage-boundary">
        <span class="boundary-kicker">COVERAGE BOUNDARY</span>
        <strong>这不是“所有操作”审计</strong>
        <p>
          当前覆盖 Finding 状态/负责人、账号生命周期、MFA/会话、Agent 永久吊销、新建人工处置命令，
          以及租户安全规则、告警策略、AI
          设置创建/更新、成功生成的安全报告，以及签名探针升级和签名探针配置的请求与终态。登录历史有独立记录；本人改密、
          重复/自动命令、命令执行结果、规则条件/匹配值、告警通道凭据、AI 模型/Endpoint/密钥；
          报告正文、AI 调用细节以及报告下载尚未汇入本目录。
        </p>
      </div>
    </section>

    <form class="audit-filter" aria-label="审计活动过滤器" @submit.prevent="load()">
      <label>
        <span>目标域</span>
        <select v-model="filters.target_type" @change="changeTargetType">
          <option value="">全部目标域</option>
          <option value="finding">告警处置</option>
          <option value="user">账号与认证</option>
          <option value="agent">探针生命周期</option>
          <option value="command">人工处置命令</option>
          <option value="security_rule">租户安全规则</option>
          <option value="alert_channel">租户告警策略</option>
          <option value="ai_setting">组织 AI 设置</option>
          <option value="report">安全报告</option>
          <option value="agent_upgrade">探针升级</option>
          <option value="agent_config">探针配置</option>
        </select>
      </label>
      <label class="action-filter">
        <span>固定动作</span>
        <select v-model="filters.action">
          <option value="">全部已覆盖动作</option>
          <option v-for="[value, meta] in actionOptions" :key="value" :value="value">
            {{ meta.label }}
          </option>
        </select>
      </label>
      <button type="submit" :disabled="loading">应用过滤</button>
    </form>

    <div v-if="error" class="state-panel error" role="alert">
      <strong>活动账本读取失败</strong>
      <span>{{ error }}</span>
      <button @click="load()">重试</button>
    </div>
    <div v-else-if="loading" class="state-panel loading" aria-live="polite">
      <span class="pulse" aria-hidden="true"></span>
      正在验证安全投影与活动顺序…
    </div>
    <div v-else-if="items.length === 0" class="state-panel empty">
      <strong>当前过滤范围没有已提交活动</strong>
      <span>空结果只代表本目录的固定覆盖范围，不证明其它操作没有发生。</span>
    </div>

    <ol v-else class="activity-spine" aria-label="已提交管理活动时间线">
      <li
        v-for="item in items"
        :key="item.audit_id"
        class="activity-row"
        :class="actionMeta[item.action].tone"
      >
        <div class="time-rail">
          <time :datetime="item.created_at">{{ formatDateTime(item.created_at) }}</time>
          <code>#{{ item.audit_id }}</code>
        </div>
        <article>
          <div class="activity-head">
            <span class="family">{{ actionMeta[item.action].family }}</span>
            <span class="actor" :class="{ system: item.actor_kind === 'system' }">
              {{ actorLabel(item) }}
            </span>
          </div>
          <h2>{{ actionMeta[item.action].label }}</h2>
          <p class="transition">{{ transition(item) }}</p>
          <div class="target-line">
            <span>TARGET</span>
            <RouterLink v-if="targetLink(item)" :to="targetLink(item) || '/'">{{
              targetLabel(item)
            }}</RouterLink>
            <strong v-else>{{ targetLabel(item) }}</strong>
            <code>{{ shortID(item.target_id) }}</code>
          </div>
        </article>
      </li>
    </ol>

    <button
      v-if="nextBeforeID && !loading"
      class="load-more"
      :disabled="loadingMore"
      @click="load(false)"
    >
      {{ loadingMore ? '验证下一页…' : '加载更早活动' }}
    </button>
  </section>
</template>

<style scoped>
.audit-page {
  --audit-mint: #75f2bd;
  --audit-cyan: #53d5ff;
  --audit-amber: #ffcb66;
  --audit-rose: #ff7b91;
  display: grid;
  gap: 22px;
  max-width: 1320px;
  margin: 0 auto;
}

.audit-hero {
  position: relative;
  display: flex;
  align-items: end;
  justify-content: space-between;
  gap: 32px;
  padding: 22px 0 8px;
}

.audit-hero::after {
  position: absolute;
  right: 0;
  bottom: 0;
  left: 0;
  height: 1px;
  content: '';
  background: linear-gradient(90deg, var(--audit-cyan), rgba(83, 213, 255, 0.08) 58%, transparent);
}

.eyebrow,
.coverage-stat span,
.boundary-kicker,
.audit-filter label > span,
.family,
.target-line > span {
  font-family: var(--font-mono);
  font-size: 10px;
  letter-spacing: 0.16em;
  text-transform: uppercase;
}

.eyebrow {
  color: var(--audit-cyan);
}
.audit-hero h1 {
  margin: 8px 0 4px;
  font-size: clamp(28px, 4vw, 46px);
  letter-spacing: -0.04em;
}
.audit-hero p {
  max-width: 760px;
  margin: 0;
  color: var(--c-text-muted);
}

.refresh-button,
.audit-filter button,
.state-panel button,
.load-more {
  border: 1px solid var(--c-border-strong);
  border-radius: var(--r-sm);
  background: var(--c-surface-2);
  color: var(--c-text);
  cursor: pointer;
  transition:
    border-color var(--t-fast),
    color var(--t-fast),
    transform var(--t-fast);
}

.refresh-button {
  padding: 10px 15px;
  white-space: nowrap;
}
.refresh-button:hover,
.audit-filter button:hover,
.state-panel button:hover,
.load-more:hover {
  border-color: var(--audit-cyan);
  color: var(--audit-cyan);
  transform: translateY(-1px);
}
button:disabled {
  cursor: wait;
  opacity: 0.55;
  transform: none;
}

.coverage-ledger {
  display: grid;
  grid-template-columns: repeat(3, minmax(120px, 0.7fr)) minmax(320px, 2fr);
  border: 1px solid var(--c-border);
  background:
    linear-gradient(rgba(83, 213, 255, 0.025) 1px, transparent 1px),
    linear-gradient(90deg, rgba(83, 213, 255, 0.025) 1px, transparent 1px), var(--c-surface);
  background-size: 24px 24px;
}

.coverage-stat,
.coverage-boundary {
  min-width: 0;
  padding: 20px;
}
.coverage-stat {
  display: grid;
  align-content: center;
  border-right: 1px solid var(--c-border);
}
.coverage-stat span {
  color: var(--c-text-faint);
}
.coverage-stat strong {
  margin: 6px 0 2px;
  color: var(--audit-mint);
  font: 600 32px/1 var(--font-mono);
}
.coverage-stat small {
  color: var(--c-text-muted);
}
.coverage-stat.primary {
  box-shadow: inset 3px 0 var(--audit-mint);
}
.coverage-boundary {
  background: linear-gradient(135deg, rgba(255, 203, 102, 0.08), transparent 70%);
}
.boundary-kicker {
  color: var(--audit-amber);
}
.coverage-boundary strong {
  display: block;
  margin: 6px 0;
  font-size: 16px;
}
.coverage-boundary p {
  margin: 0;
  color: var(--c-text-muted);
  font-size: 12px;
  line-height: 1.7;
}

.audit-filter {
  display: grid;
  grid-template-columns: minmax(160px, 0.65fr) minmax(260px, 1.35fr) auto;
  gap: 12px;
  align-items: end;
  padding: 14px;
  border: 1px solid var(--c-border);
  background: rgba(17, 23, 34, 0.74);
}
.audit-filter label {
  display: grid;
  gap: 7px;
}
.audit-filter label > span {
  color: var(--c-text-faint);
}
.audit-filter select {
  width: 100%;
  min-height: 40px;
  padding: 0 12px;
  border: 1px solid var(--c-border-strong);
  border-radius: var(--r-sm);
  background: var(--c-bg);
  color: var(--c-text);
}
.audit-filter button {
  min-height: 40px;
  padding: 0 18px;
}

.state-panel {
  display: flex;
  align-items: center;
  gap: 12px;
  min-height: 112px;
  padding: 24px;
  border: 1px dashed var(--c-border-strong);
  color: var(--c-text-muted);
}
.state-panel strong {
  color: var(--c-text);
}
.state-panel.error {
  border-color: rgba(255, 123, 145, 0.55);
}
.state-panel button {
  margin-left: auto;
  padding: 8px 12px;
}
.pulse {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  background: var(--audit-cyan);
  animation: audit-pulse 1s ease-in-out infinite;
}

.activity-spine {
  position: relative;
  display: grid;
  gap: 0;
  margin: 0;
  padding: 0;
  list-style: none;
}
.activity-spine::before {
  position: absolute;
  top: 0;
  bottom: 0;
  left: 178px;
  width: 1px;
  content: '';
  background: var(--c-border-strong);
}
.activity-row {
  --tone: var(--audit-cyan);
  position: relative;
  display: grid;
  grid-template-columns: 156px 1fr;
  gap: 44px;
  min-width: 0;
  padding: 0 0 18px;
}
.activity-row.mint {
  --tone: var(--audit-mint);
}
.activity-row.amber {
  --tone: var(--audit-amber);
}
.activity-row.rose {
  --tone: var(--audit-rose);
}
.activity-row::before {
  position: absolute;
  top: 24px;
  left: 172px;
  z-index: 1;
  width: 13px;
  height: 13px;
  border: 3px solid var(--c-bg);
  border-radius: 50%;
  content: '';
  background: var(--tone);
  box-shadow:
    0 0 0 1px var(--tone),
    0 0 18px color-mix(in srgb, var(--tone) 35%, transparent);
}
.time-rail {
  display: grid;
  align-content: start;
  justify-items: end;
  gap: 5px;
  padding-top: 20px;
  color: var(--c-text-muted);
  font-size: 12px;
}
.time-rail code {
  color: var(--c-text-faint);
  font-family: var(--font-mono);
}
.activity-row article {
  min-width: 0;
  padding: 18px 20px;
  border: 1px solid var(--c-border);
  border-left: 3px solid var(--tone);
  background: linear-gradient(
    110deg,
    color-mix(in srgb, var(--tone) 6%, var(--c-surface)),
    var(--c-surface) 44%
  );
  transition:
    border-color var(--t-fast),
    transform var(--t-fast);
}
.activity-row article:hover {
  border-color: color-mix(in srgb, var(--tone) 55%, var(--c-border));
  transform: translateX(2px);
}
.activity-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.family {
  color: var(--tone);
}
.actor {
  max-width: 45%;
  overflow: hidden;
  color: var(--c-text-muted);
  font-size: 12px;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.actor::before {
  display: inline-block;
  width: 6px;
  height: 6px;
  margin-right: 7px;
  border-radius: 50%;
  content: '';
  background: var(--audit-mint);
}
.actor.system::before {
  background: var(--audit-amber);
}
.activity-row h2 {
  margin: 8px 0 2px;
  font-size: 18px;
}
.transition {
  margin: 0 0 14px;
  color: var(--c-text-muted);
  font-family: var(--font-mono);
  font-size: 12px;
}
.target-line {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
  padding-top: 12px;
  border-top: 1px solid var(--c-border);
}
.target-line > span {
  color: var(--c-text-faint);
}
.target-line a,
.target-line strong {
  min-width: 0;
  overflow: hidden;
  color: var(--c-text);
  font-size: 12px;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.target-line a:hover {
  color: var(--tone);
}
.target-line code {
  margin-left: auto;
  color: var(--c-text-faint);
  font-family: var(--font-mono);
  font-size: 10px;
}
.load-more {
  justify-self: center;
  padding: 10px 22px;
}

@keyframes audit-pulse {
  50% {
    opacity: 0.3;
    transform: scale(0.75);
  }
}

@media (prefers-reduced-motion: reduce) {
  .pulse {
    animation: none;
  }
  .activity-row article,
  button {
    transition: none;
  }
}

@media (max-width: 900px) {
  .coverage-ledger {
    grid-template-columns: repeat(3, 1fr);
  }
  .coverage-stat:nth-child(3) {
    border-right: 0;
  }
  .coverage-boundary {
    grid-column: 1 / -1;
    border-top: 1px solid var(--c-border);
  }
}

@media (max-width: 680px) {
  .audit-page {
    gap: 16px;
  }
  .audit-hero {
    align-items: start;
    flex-direction: column;
    gap: 14px;
  }
  .refresh-button {
    width: 100%;
  }
  .coverage-ledger {
    grid-template-columns: 1fr 1fr;
  }
  .coverage-stat {
    border-bottom: 1px solid var(--c-border);
  }
  .coverage-stat:nth-child(2) {
    border-right: 0;
  }
  .coverage-stat:nth-child(3) {
    grid-column: 1 / -1;
    border-right: 0;
  }
  .audit-filter {
    grid-template-columns: 1fr;
  }
  .activity-spine::before {
    left: 7px;
  }
  .activity-row {
    grid-template-columns: 1fr;
    gap: 8px;
    padding-left: 24px;
  }
  .activity-row::before {
    top: 22px;
    left: 1px;
  }
  .time-rail {
    display: flex;
    justify-content: flex-start;
    padding-top: 0;
  }
  .activity-head {
    align-items: start;
    flex-direction: column;
    gap: 6px;
  }
  .activity-row article:hover {
    transform: none;
  }
  .actor {
    max-width: 100%;
  }
  .target-line {
    align-items: start;
    flex-wrap: wrap;
  }
  .target-line code {
    width: 100%;
    margin-left: 0;
  }
}
</style>
