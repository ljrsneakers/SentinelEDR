<script setup lang="ts">
// 租户增量事件规则：页面只编辑 Center event-v1 的确定性 AND 条件。规则只能新建或
// 抬升 finding，Agent 内置规则不在此处展示或覆盖。
import { computed, onMounted, reactive, ref } from 'vue'
import {
  ApiError,
  createSecurityRule,
  listSecurityRules,
  updateSecurityRule,
  type SecurityRule,
  type SecurityRuleCategory,
  type SecurityRuleInput,
  type Severity,
} from '@/api'
import AsyncState from '@/components/AsyncState.vue'
import Pagination from '@/components/Pagination.vue'
import SeverityBadge from '@/components/SeverityBadge.vue'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()
const canEdit = computed(() => auth.role === 'owner' || auth.role === 'admin')
const rules = ref<SecurityRule[]>([])
const selected = ref<SecurityRule | null>(null)
const creating = ref(false)
const loading = ref(true)
const saving = ref(false)
const loadError = ref('')
const saveError = ref('')
const saved = ref(false)
const limit = 25
const offset = ref(0)
const pageCount = ref(0)
const hasNext = computed(() => pageCount.value === limit)

const categories: { value: SecurityRuleCategory; label: string }[] = [
  { value: 'ssh', label: 'SSH 登录' },
  { value: 'process', label: '进程行为' },
  { value: 'network', label: '网络连接' },
  { value: 'weblog', label: 'Web 访问' },
  { value: 'webshell', label: 'WebShell' },
  { value: 'fim', label: '文件变更' },
  { value: 'integrity', label: '完整性' },
  { value: 'honeypot', label: '蜜罐' },
  { value: 'vuln', label: '漏洞/基线' },
  { value: 'other', label: '其它' },
]
const severities: Severity[] = ['info', 'low', 'medium', 'high', 'critical']
const entityKeys = [
  { value: 'ip', label: 'IP' },
  { value: 'file', label: '文件' },
  { value: 'user', label: '用户' },
  { value: 'pid', label: 'PID' },
  { value: 'url', label: 'URL' },
  { value: 'session', label: '会话' },
]

const form = reactive({
  name: '',
  category: 'ssh' as SecurityRuleCategory,
  minSourceScore: 60,
  sourceSeverities: [] as Severity[],
  requiredEntityKeys: ['ip'] as string[],
  dataEquals: {} as Record<string, string>,
  attackType: '',
  score: 75,
  severity: 'high' as Severity,
  enabled: true,
})

const enabledCount = computed(() => rules.value.filter((rule) => rule.enabled).length)
const selectedCategoryLabel = computed(
  () => categories.find((item) => item.value === form.category)?.label ?? form.category,
)

function resetForm(): void {
  Object.assign(form, {
    name: '',
    category: 'ssh',
    minSourceScore: 60,
    sourceSeverities: [],
    requiredEntityKeys: ['ip'],
    dataEquals: {},
    attackType: '',
    score: 75,
    severity: 'high',
    enabled: true,
  })
}

function selectRule(rule: SecurityRule): void {
  selected.value = rule
  creating.value = false
  saved.value = false
  saveError.value = ''
  const dataEquals = { ...(rule.conditions.data_equals ?? {}) }
  Object.assign(form, {
    name: rule.name,
    category: rule.category,
    minSourceScore: rule.conditions.min_source_score,
    sourceSeverities: [...(rule.conditions.source_severities ?? [])],
    requiredEntityKeys: [...(rule.conditions.required_entity_keys ?? [])],
    dataEquals,
    attackType: dataEquals.attack_type ?? '',
    score: rule.score,
    severity: rule.severity,
    enabled: rule.enabled,
  })
}

function startCreate(): void {
  selected.value = null
  creating.value = true
  saved.value = false
  saveError.value = ''
  resetForm()
}

async function load(preferredID = ''): Promise<void> {
  loading.value = true
  loadError.value = ''
  try {
    const result = await listSecurityRules({ limit, offset: offset.value })
    rules.value = result.items
    pageCount.value = result.count
    const preferred = result.items.find((rule) => rule.id === preferredID)
    if (preferred) selectRule(preferred)
    else if (result.items.length > 0) selectRule(result.items[0])
    else startCreate()
  } catch (error) {
    loadError.value = error instanceof Error ? error.message : '读取规则失败'
  } finally {
    loading.value = false
  }
}

async function changeOffset(next: number): Promise<void> {
  offset.value = next
  await load()
}

function payload(): SecurityRuleInput {
  const dataEquals = { ...form.dataEquals }
  const attackType = form.attackType.trim()
  if (attackType) dataEquals.attack_type = attackType
  else delete dataEquals.attack_type
  return {
    name: form.name.trim(),
    category: form.category,
    conditions: {
      min_source_score: form.minSourceScore,
      source_severities: [...form.sourceSeverities],
      required_entity_keys: [...form.requiredEntityKeys],
      data_equals: dataEquals,
    },
    score: form.score,
    severity: form.severity,
    enabled: form.enabled,
    ...(selected.value ? { version: selected.value.version } : {}),
  }
}

// Center answers 409 for three distinct facts (security_rules.go writeStoreError);
// each needs a different operator action, so they must not share one message.
const ruleConflictMessages = new Map<string, string>([
  ['enabled rule capacity reached', '已达到 1,024 条启用规则上限；请先停用一条规则。'],
  ['a rule with this name already exists', '当前组织已存在同名规则；请修改规则名称后再保存。'],
  [
    'rule was changed or no longer exists; reload and retry',
    '规则已被其他管理员修改或已不存在，请重新加载后再保存。',
  ],
])

function saveErrorMessage(error: unknown): string {
  if (error instanceof ApiError && error.status === 409) {
    return (
      ruleConflictMessages.get(error.message) ??
      '规则保存发生冲突，请重新加载后确认名称与版本再保存。'
    )
  }
  if (error instanceof ApiError && error.status === 0) return '无法连接到服务端'
  return error instanceof Error ? error.message : '保存规则失败'
}

async function save(): Promise<void> {
  if (!canEdit.value || saving.value) return
  saved.value = false
  saveError.value = ''
  if (!form.name.trim()) {
    saveError.value = '规则名称不能为空。'
    return
  }
  saving.value = true
  try {
    const next = selected.value
      ? await updateSecurityRule(selected.value.id, payload())
      : await createSecurityRule(payload())
    offset.value = 0
    await load(next.id)
    saved.value = true
  } catch (error) {
    saveError.value = saveErrorMessage(error)
  } finally {
    saving.value = false
  }
}

onMounted(load)
</script>

<template>
  <div class="page rules-page">
    <header class="page-head rules-head">
      <div>
        <div class="eyebrow mono">DETECTION CONTROL / ADDITIVE RULES</div>
        <div class="page-title">检测规则</div>
        <div class="page-subtitle">为当前组织增加确定性事件匹配，不覆盖探针内置检测</div>
      </div>
      <button v-if="canEdit" class="btn btn-primary" type="button" @click="startCreate">
        ＋ 新建规则
      </button>
    </header>

    <div class="safety-strip" role="note">
      <span class="mono">MONOTONIC POLICY</span>
      <p>
        租户规则只能生成或抬升告警；不能放行、降级、关闭 Agent 内置规则。Worker 最迟约 30 秒热加载。
      </p>
    </div>

    <AsyncState :loading="loading" :error="loadError" loading-text="读取检测规则…" @retry="load">
      <div class="rules-shell">
        <aside class="rule-index" aria-label="规则列表">
          <div class="index-head">
            <div>
              <strong>{{ rules.length }}</strong>
              <span>条本页规则</span>
            </div>
            <span class="active-count mono">{{ enabledCount }} ACTIVE</span>
          </div>

          <button
            v-for="rule in rules"
            :key="rule.id"
            class="rule-row"
            :class="{ selected: selected?.id === rule.id && !creating }"
            type="button"
            @click="selectRule(rule)"
          >
            <span class="rule-led" :data-enabled="rule.enabled"></span>
            <span class="rule-copy">
              <strong>{{ rule.name }}</strong>
              <small class="mono"
                >{{ rule.category }} · SCORE ≥ {{ rule.conditions.min_source_score }}</small
              >
            </span>
            <SeverityBadge :severity="rule.severity" />
          </button>

          <button v-if="creating" class="rule-row selected draft" type="button" aria-current="page">
            <span class="rule-led" data-enabled="true"></span>
            <span class="rule-copy"
              ><strong>未保存规则</strong><small class="mono">DRAFT</small></span
            >
          </button>

          <div v-if="rules.length === 0 && !creating" class="empty-index">尚无租户规则</div>

          <Pagination
            :offset="offset"
            :limit="limit"
            :count="pageCount"
            :has-next="hasNext"
            @update:offset="changeOffset"
          />
        </aside>

        <form class="rule-editor card" @submit.prevent="save">
          <div class="editor-head">
            <div>
              <span class="mono">{{
                creating ? 'NEW RULE' : `REV ${selected?.version ?? 0}`
              }}</span>
              <h2>{{ form.name || '命名这条规则' }}</h2>
            </div>
            <label class="inline-toggle">
              <input v-model="form.enabled" type="checkbox" :disabled="!canEdit || saving" />
              <span>{{ form.enabled ? '启用' : '停用' }}</span>
            </label>
          </div>

          <div class="editor-grid">
            <label class="field span-2">
              <span class="label">规则名称</span>
              <input
                v-model="form.name"
                class="input"
                maxlength="80"
                :disabled="!canEdit || saving"
              />
            </label>

            <label class="field">
              <span class="label">事件类别</span>
              <select v-model="form.category" class="select" :disabled="!canEdit || saving">
                <option v-for="item in categories" :key="item.value" :value="item.value">
                  {{ item.label }}
                </option>
              </select>
            </label>
            <label class="field">
              <span class="label">来源最低分</span>
              <input
                v-model.number="form.minSourceScore"
                class="input mono"
                type="number"
                min="0"
                max="100"
                :disabled="!canEdit || saving"
              />
            </label>

            <fieldset class="choice-field span-2" :disabled="!canEdit || saving">
              <legend class="label">限定来源严重度 <em>不选表示全部</em></legend>
              <div class="choice-row">
                <label v-for="severity in severities" :key="severity" class="choice-chip">
                  <input v-model="form.sourceSeverities" type="checkbox" :value="severity" />
                  <span>{{ severity }}</span>
                </label>
              </div>
            </fieldset>

            <fieldset class="choice-field span-2" :disabled="!canEdit || saving">
              <legend class="label">必须存在的实体 <em>AND 条件</em></legend>
              <div class="choice-row">
                <label v-for="entity in entityKeys" :key="entity.value" class="choice-chip">
                  <input v-model="form.requiredEntityKeys" type="checkbox" :value="entity.value" />
                  <span>{{ entity.label }}</span>
                </label>
              </div>
            </fieldset>

            <label class="field span-2">
              <span class="label">攻击类型精确值 <em>可选，匹配 data.attack_type</em></span>
              <input
                v-model="form.attackType"
                class="input mono"
                maxlength="128"
                placeholder="例如 ssh_bruteforce"
                :disabled="!canEdit || saving"
              />
            </label>
          </div>

          <section class="outcome-panel" aria-labelledby="outcome-title">
            <div>
              <span class="mono">ON MATCH</span>
              <h3 id="outcome-title">命中结果</h3>
              <p>若现有结论更高，保留现有值；以下值只参与抬升。</p>
            </div>
            <label>
              <span>目标分数</span>
              <input
                v-model.number="form.score"
                class="input mono"
                type="number"
                min="0"
                max="100"
                :disabled="!canEdit || saving"
              />
            </label>
            <label>
              <span>目标严重度</span>
              <select v-model="form.severity" class="select" :disabled="!canEdit || saving">
                <option v-for="severity in severities" :key="severity" :value="severity">
                  {{ severity }}
                </option>
              </select>
            </label>
          </section>

          <div v-if="!canEdit" class="notice">
            当前角色为只读，仅组织所有者或管理员可以修改规则。
          </div>
          <div v-if="saveError" class="notice error" role="alert">{{ saveError }}</div>
          <div v-if="saved" class="notice success" role="status">
            规则已保存，将在缓存过期后自动生效。
          </div>

          <footer class="editor-actions">
            <span class="faint mono">{{
              selected ? `ID ${selected.id.slice(0, 8)} / ${selectedCategoryLabel}` : 'TENANT SCOPE'
            }}</span>
            <button class="btn btn-primary" type="submit" :disabled="!canEdit || saving">
              {{ saving ? '保存中…' : creating ? '创建规则' : '保存修订' }}
            </button>
          </footer>
        </form>
      </div>
    </AsyncState>
  </div>
</template>

<style scoped>
.rules-page {
  max-width: 1240px;
}
.rules-head {
  align-items: center;
}
.eyebrow {
  color: var(--c-accent);
  font-size: var(--fs-xs);
  letter-spacing: 0.12em;
  margin-bottom: var(--sp-2);
}
.safety-strip {
  display: flex;
  gap: var(--sp-4);
  align-items: center;
  margin-bottom: var(--sp-5);
  padding: var(--sp-3) var(--sp-4);
  border: 1px solid color-mix(in srgb, var(--c-accent) 35%, var(--c-border));
  background: linear-gradient(90deg, var(--c-accent-soft), transparent);
}
.safety-strip span {
  color: var(--c-accent);
  font-size: var(--fs-xs);
  white-space: nowrap;
}
.safety-strip p {
  margin: 0;
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
}
.rules-shell {
  display: grid;
  grid-template-columns: minmax(280px, 0.72fr) minmax(560px, 1.55fr);
  gap: var(--sp-5);
  align-items: start;
}
.rule-index {
  overflow: hidden;
  border: 1px solid var(--c-border);
  border-radius: var(--r-lg);
  background: var(--c-surface);
}
.index-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: var(--sp-4);
  border-bottom: 1px solid var(--c-border);
}
.index-head strong {
  margin-right: var(--sp-2);
  font-size: var(--fs-xl);
}
.index-head span {
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
}
.active-count {
  color: var(--c-online) !important;
  font-size: var(--fs-xs) !important;
}
.rule-row {
  width: 100%;
  display: grid;
  grid-template-columns: 10px minmax(0, 1fr) auto;
  align-items: center;
  gap: var(--sp-3);
  padding: var(--sp-4);
  border: 0;
  border-bottom: 1px solid var(--c-border);
  color: var(--c-text);
  background: transparent;
  text-align: left;
  cursor: pointer;
}
.rule-row:hover {
  background: var(--c-surface-2);
}
.rule-row.selected {
  box-shadow: inset 3px 0 var(--c-accent);
  background: var(--c-accent-soft);
}
.rule-led {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--c-offline);
}
.rule-led[data-enabled='true'] {
  background: var(--c-online);
  box-shadow: 0 0 8px var(--c-online);
}
.rule-copy {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.rule-copy strong,
.rule-copy small {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.rule-copy small {
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
}
.draft {
  border-style: dashed;
}
.empty-index {
  padding: var(--sp-6);
  color: var(--c-text-faint);
  text-align: center;
}
.rule-editor {
  overflow: hidden;
}
.editor-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  background: linear-gradient(135deg, var(--c-surface-2), var(--c-surface));
}
.editor-head span {
  color: var(--c-accent);
  font-size: var(--fs-xs);
  letter-spacing: 0.08em;
}
.editor-head h2 {
  margin-top: var(--sp-1);
  font-size: var(--fs-xl);
}
.inline-toggle {
  display: flex;
  gap: var(--sp-2);
  align-items: center;
  color: var(--c-text-muted);
}
.editor-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: var(--sp-4);
  padding: var(--sp-5);
}
.field {
  display: flex;
  flex-direction: column;
  gap: var(--sp-2);
}
.span-2 {
  grid-column: 1 / -1;
}
.label em {
  color: var(--c-text-faint);
  font-style: normal;
  font-weight: 400;
}
.choice-field {
  margin: 0;
  padding: 0;
  border: 0;
}
.choice-row {
  display: flex;
  flex-wrap: wrap;
  gap: var(--sp-2);
  margin-top: var(--sp-2);
}
.choice-chip input {
  position: absolute;
  opacity: 0;
}
.choice-chip span {
  display: block;
  padding: 6px 10px;
  border: 1px solid var(--c-border-strong);
  border-radius: var(--r-full);
  color: var(--c-text-muted);
  font-family: var(--font-mono);
  font-size: var(--fs-xs);
  cursor: pointer;
}
.choice-chip input:checked + span {
  border-color: var(--c-accent);
  color: var(--c-accent);
  background: var(--c-accent-soft);
}
.choice-chip input:focus-visible + span {
  outline: 2px solid var(--c-focus);
  outline-offset: 2px;
}
.outcome-panel {
  display: grid;
  grid-template-columns: minmax(220px, 1fr) 130px 170px;
  gap: var(--sp-4);
  align-items: end;
  margin: 0 var(--sp-5) var(--sp-5);
  padding: var(--sp-4);
  border-left: 2px solid var(--c-high);
  background: var(--c-surface-2);
}
.outcome-panel > div > span {
  color: var(--c-high);
  font-size: var(--fs-xs);
}
.outcome-panel h3 {
  margin: 3px 0;
}
.outcome-panel p {
  margin: 0;
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
}
.outcome-panel label {
  display: flex;
  flex-direction: column;
  gap: var(--sp-2);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
}
.notice {
  margin: 0 var(--sp-5) var(--sp-4);
  padding: var(--sp-3);
  border: 1px solid var(--c-border);
  color: var(--c-text-muted);
}
.notice.error {
  border-color: var(--c-danger);
  color: var(--c-danger);
}
.notice.success {
  border-color: var(--c-success);
  color: var(--c-success);
}
.editor-actions {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: var(--sp-4) var(--sp-5);
  border-top: 1px solid var(--c-border);
}
@media (max-width: 980px) {
  .rules-shell {
    grid-template-columns: 1fr;
  }
  .rule-index {
    max-height: 330px;
    overflow: auto;
  }
}
@media (max-width: 680px) {
  .rules-head,
  .safety-strip {
    align-items: flex-start;
    flex-direction: column;
  }
  .editor-grid {
    grid-template-columns: 1fr;
  }
  .span-2 {
    grid-column: auto;
  }
  .outcome-panel {
    grid-template-columns: 1fr;
  }
  .editor-actions {
    gap: var(--sp-3);
    align-items: flex-start;
    flex-direction: column;
  }
}
</style>
