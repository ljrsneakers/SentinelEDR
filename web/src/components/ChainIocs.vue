<script setup lang="ts">
// Deduped, categorized IOC (indicator-of-compromise) panel for an attack chain.
// The timeline card shows per-event entity snapshots; this distills the whole
// chain into a single copy-ready indicator list for incident-response handoff
// (ticket, firewall, threat-intel platform). The pure extraction lives in
// extractIocs(); this component only renders the report and offers a clipboard
// copy. Every indicator string is rendered via {{ }} (never v-html) — chain
// entities are attacker-influenced. Read-only: no disposal, no writes, no
// network; the only side effect is an optional clipboard write on explicit click.
// Each provenance step chip emits `jump(seq)` on click so the parent can scroll
// its timeline to the exact event that produced the indicator (timeline↔IOC).
import { computed } from 'vue'
import type { ChainEvent } from '@/api'
import { extractIocs } from '@/utils/iocs'
import { defangedCopyText } from '@/utils/defang'
import { iocProvenance, iocKey, type IocProvenance } from '@/utils/iocprov'
import { useCopy } from '@/composables/useCopy'

const props = defineProps<{ srcIp?: string; events: ChainEvent[] }>()
// jump(seq): the analyst clicked a step chip; the parent locates and highlights
// that timeline event. Emitting a plain seq keeps this component scroll-agnostic.
const emit = defineEmits<{ jump: [seq: number] }>()

const report = computed(() => extractIocs({ src_ip: props.srcIp, timeline: props.events ?? [] }))

// Per-indicator provenance: which timeline steps produced each value and whether
// it seeds from the source IP. Joined to report items by the shared dedupe key so
// the analyst can trace an indicator back to the exact steps (timeline↔IOC).
const provenance = computed(() =>
  iocProvenance({ src_ip: props.srcIp, timeline: props.events ?? [] }),
)
const EMPTY_PROV: IocProvenance = { seqs: [], fromSource: false }
function provOf(category: string, value: string): IocProvenance {
  return provenance.value.get(iocKey(category, value)) ?? EMPTY_PROV
}
function hasProv(category: string, value: string): boolean {
  const p = provOf(category, value)
  return p.fromSource || p.seqs.length > 0
}

// Two copy modes share one guarded flow (useCopy): 'raw' emits the report
// verbatim; 'defanged' neutralizes network locators (IPs/domains/URLs → bracketed)
// so the analyst can paste the block into a ticket/chat without live, clickable
// links. copiedKey drives a transient "已复制" label scoped to whichever button
// was pressed; the composable owns the reset timer and its unmount cleanup.
type CopyKind = 'raw' | 'defanged'
const { copiedKey, copy } = useCopy()

function copyReport(kind: CopyKind): void {
  const text = kind === 'defanged' ? defangedCopyText(report.value) : report.value.copyText
  void copy(text, kind)
}
</script>

<template>
  <div v-if="!report.total" class="ioc-empty muted">该攻击链暂无可提取的指标</div>
  <div v-else class="ioc">
    <div class="ioc-head">
      <span class="ioc-count faint">共 {{ report.total }} 个去重指标</span>
      <div class="ioc-actions">
        <button class="btn btn-sm" type="button" @click="copyReport('raw')">
          {{ copiedKey === 'raw' ? '已复制' : '复制全部' }}
        </button>
        <button
          class="btn btn-sm"
          type="button"
          title="复制去毒化指标：IP/域名/URL 会被括号失活，便于粘贴到工单或聊天而不误点"
          @click="copyReport('defanged')"
        >
          {{ copiedKey === 'defanged' ? '已复制' : '复制去毒化' }}
        </button>
      </div>
    </div>
    <div class="ioc-groups">
      <div v-for="g in report.groups" :key="g.category" class="ioc-group" :data-cat="g.category">
        <div class="ioc-group-head">
          <span class="ioc-label">{{ g.label }}</span>
          <span class="ioc-n faint">{{ g.items.length }}</span>
        </div>
        <ul class="ioc-list">
          <li v-for="it in g.items" :key="it.value" class="ioc-item">
            <div class="ioc-item-main">
              <span class="ioc-kind mono faint">{{ it.kind }}</span>
              <span class="ioc-val mono">{{ it.value }}</span>
            </div>
            <div v-if="hasProv(g.category, it.value)" class="ioc-prov">
              <span v-if="provOf(g.category, it.value).fromSource" class="prov-chip prov-source"
                >来源</span
              >
              <button
                v-for="s in provOf(g.category, it.value).seqs"
                :key="s"
                type="button"
                class="prov-chip prov-step"
                :aria-label="`跳转到时间线第 ${s} 步`"
                @click="emit('jump', s)"
              >
                #{{ s }}
              </button>
            </div>
          </li>
        </ul>
      </div>
    </div>
  </div>
</template>

<style scoped>
.ioc-empty {
  padding: var(--sp-5);
  text-align: center;
  font-size: var(--fs-md);
}

.ioc-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  margin-bottom: var(--sp-4);
  flex-wrap: wrap;
}
.ioc-count {
  font-size: var(--fs-sm);
}
/* Raw + defanged copy buttons sit together, wrapping under the count on narrow cards. */
.ioc-actions {
  display: flex;
  gap: var(--sp-2);
  flex-wrap: wrap;
}

/* One column per category, wrapping into a responsive grid. */
.ioc-groups {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(240px, 1fr));
  gap: var(--sp-4);
}
.ioc-group {
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
  background: var(--c-surface-2);
  padding: var(--sp-3);
}
.ioc-group-head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: var(--sp-2);
  margin-bottom: var(--sp-2);
}
.ioc-label {
  font-size: var(--fs-sm);
  font-weight: 600;
  color: var(--c-text);
}
.ioc-n {
  font-size: var(--fs-xs);
  font-variant-numeric: tabular-nums;
}
/* Accent the highest-signal category (source IPs) to guide the eye. */
.ioc-group[data-cat='ip'] {
  border-color: var(--c-accent);
}

.ioc-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: var(--sp-1);
}
.ioc-item {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}
.ioc-item-main {
  display: flex;
  align-items: baseline;
  gap: var(--sp-2);
  min-width: 0;
}
.ioc-kind {
  flex: none;
  font-size: var(--fs-xs);
}
.ioc-val {
  font-size: var(--fs-sm);
  color: var(--c-text);
  word-break: break-all;
}
/* Provenance chips: source-IP seed (accent, static) + each producing step
   (#seq, a button that emits jump so the parent scrolls its timeline). */
.ioc-prov {
  display: flex;
  flex-wrap: wrap;
  gap: var(--sp-1);
  padding-left: var(--sp-1);
}
.prov-chip {
  font-size: var(--fs-xs);
  line-height: 1.5;
  padding: 0 var(--sp-1);
  border-radius: var(--r-sm);
  font-variant-numeric: tabular-nums;
}
.prov-source {
  color: var(--c-accent);
  background: var(--c-accent-soft);
}
/* Step chips are buttons — reset the UA chrome, keep the chip look, add affordance. */
.prov-step {
  color: var(--c-text-faint);
  background: var(--c-surface-3);
  border: 0;
  font-family: inherit;
  cursor: pointer;
  transition:
    color 0.12s ease,
    background 0.12s ease;
}
.prov-step:hover,
.prov-step:focus-visible {
  color: var(--c-accent);
  background: var(--c-accent-soft);
}
</style>
