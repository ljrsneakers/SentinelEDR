<script setup lang="ts">
// One-click batch block for every candidate source IP of a chain/server — the
// fan-out sibling of ResponseActionBar. When an attack surfaces MORE THAN ONE
// attacker IP, an analyst+ operator can block them ALL at once instead of
// confirming each row individually. This is purely a frontend fan-out over the
// existing blockIp() binding (M2.6b POST /api/v1/commands): one enqueue per IP,
// results aggregated — no new API, no new command path. A two-step confirm gates
// the destructive batch: the first click only arms; an explicit 确认 fires it.
// The center is the real authority (re-validates each IP, refuses reserved
// targets, enforces the analyst role) and dedups idempotently, so re-issuing an
// already-queued block returns "duplicate" — a harmless no-op that also makes a
// retry safe. This component owns only the local interaction state.
import { ref } from 'vue'
import { blockIp } from '@/api'
import { toMessage } from '@/composables/useAsync'

// The host renders this only when there is more than one candidate; `ips` is the
// non-empty, deduped list it passes down.
const props = defineProps<{ agentId: string; ips: string[] }>()
// `done` fires ONLY on a fully-successful batch (no failures). Emitting an event
// the parent ignores is harmless; commands are delivered async on heartbeat, so
// we deliberately do NOT force a parent reload here.
const emit = defineEmits<{ done: [summary: { queued: number; duplicate: number }] }>()

type Phase = 'idle' | 'confirm' | 'busy' | 'done' | 'error'

const phase = ref<Phase>('idle')
const message = ref('') // success/duplicate note (zh-CN)
const errorMsg = ref('') // failure note (zh-CN, from the server via toMessage)

// Aggregate tallies + first failure message for the summary. Recomputed from
// scratch at the start of every run() so a retry recounts cleanly.
let queued = 0
let duplicate = 0
let failed = 0
let firstError = ''

// arm moves to the confirm step — no network yet.
function arm() {
  message.value = ''
  errorMsg.value = ''
  phase.value = 'confirm'
}

// cancel abandons the confirm step without side effects.
function cancel() {
  phase.value = 'idle'
}

// reset clears a terminal state (and its tallies) back to idle so the operator
// can act again.
function reset() {
  message.value = ''
  errorMsg.value = ''
  queued = 0
  duplicate = 0
  failed = 0
  firstError = ''
  phase.value = 'idle'
}

// run fans the block out across every candidate IP. One enqueue per IP via
// Promise.allSettled so a single failure never aborts the rest; the outcomes are
// tallied into queued / duplicate / failed. Fully successful → 'done' with a
// short note + emit; any failure → 'error' surfacing the first server message,
// with a retry offered. Re-invoking (retry) re-blocks the FULL batch; the center
// returns "duplicate" for anything already queued, so this is idempotent.
async function run() {
  phase.value = 'busy'
  message.value = ''
  errorMsg.value = ''
  queued = 0
  duplicate = 0
  failed = 0
  firstError = ''

  const results = await Promise.allSettled(props.ips.map((ip) => blockIp(props.agentId, ip)))
  for (const r of results) {
    // Mind the two `status` fields: the settled r.status is 'fulfilled'/'rejected',
    // while the enqueue result value.status is 'queued'/'duplicate'.
    if (r.status === 'fulfilled') {
      if (r.value.status === 'duplicate') duplicate++
      else queued++
    } else {
      failed++
      if (!firstError) firstError = toMessage(r.reason)
    }
  }

  if (failed === 0) {
    message.value =
      duplicate === 0
        ? `已下发 ${queued} 条封禁指令`
        : queued === 0
          ? `${duplicate} 条封禁指令已在队列中`
          : `已下发 ${queued} 条，${duplicate} 条已在队列中`
    phase.value = 'done'
    emit('done', { queued, duplicate })
  } else {
    const ok = queued + duplicate
    errorMsg.value =
      ok === 0
        ? `全部 ${failed} 条封禁失败：${firstError}`
        : `${ok} 条已下发/入队，${failed} 条失败：${firstError}`
    phase.value = 'error'
  }
}
</script>

<template>
  <div class="brb" :data-phase="phase">
    <!-- idle: the single entry action -->
    <template v-if="phase === 'idle'">
      <button class="btn btn-sm btn-danger" type="button" data-act="block-all" @click="arm()">
        封禁全部
      </button>
    </template>

    <!-- confirm: explicit second step before any write -->
    <template v-else-if="phase === 'confirm'">
      <span class="confirm-q">
        确认封禁全部 <span class="mono">{{ ips.length }}</span> 个来源 IP？
      </span>
      <button class="btn btn-sm btn-danger" type="button" data-act="confirm" @click="run">
        确认封禁
      </button>
      <button class="btn btn-sm btn-ghost" type="button" data-act="cancel" @click="cancel">
        取消
      </button>
    </template>

    <!-- busy: batch in flight -->
    <template v-else-if="phase === 'busy'">
      <span class="busy muted">批量下发中…</span>
    </template>

    <!-- done: success/duplicate note, revertible -->
    <template v-else-if="phase === 'done'">
      <span class="ok">✓ {{ message }}</span>
      <button class="btn btn-sm btn-ghost" type="button" data-act="reset" @click="reset">
        继续
      </button>
    </template>

    <!-- error: first server message + retry (re-blocks the full batch) -->
    <template v-else-if="phase === 'error'">
      <span class="err" role="alert">{{ errorMsg }}</span>
      <button class="btn btn-sm" type="button" data-act="retry" @click="run">重试</button>
      <button class="btn btn-sm btn-ghost" type="button" data-act="cancel" @click="reset">
        取消
      </button>
    </template>
  </div>
</template>

<style scoped>
.brb {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
  flex-wrap: wrap;
}

.confirm-q {
  font-size: var(--fs-sm);
  color: var(--c-text);
}
.busy {
  font-size: var(--fs-sm);
}
.ok {
  font-size: var(--fs-sm);
  color: var(--c-success);
}
.err {
  font-size: var(--fs-sm);
  color: var(--c-danger);
}

/* Destructive action styling — base.css has no .btn-danger; scope it here. The
   [data-v] attribute Vue adds raises specificity above the global .btn rules. */
.btn-danger {
  background: var(--c-danger);
  border-color: var(--c-danger);
  color: #fff;
  font-weight: 600;
}
.btn-danger:hover {
  background: #dc2626;
  border-color: #dc2626;
}
</style>
