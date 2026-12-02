<script setup lang="ts">
// Inline block/unblock control for a single (agent, IP) pair — the console's first
// firewall-mutating write. A two-step confirm gates the destructive enqueue: the
// first click only arms a pending action; an explicit 确认 fires it. The center is
// the real authority (re-validates the IP, refuses reserved targets, enforces the
// analyst role); this component owns only the local interaction state and surfaces
// whatever the server returns.
import { computed, ref } from 'vue'
import { blockIp, unblockIp } from '@/api'
import type { CommandAction } from '@/api'
import { toMessage } from '@/composables/useAsync'

const props = defineProps<{ agentId: string; ip: string }>()
// `done` lets a parent react to a successful enqueue (e.g. log/refresh). Emitting an
// event the parent ignores is harmless; commands are delivered async on heartbeat,
// so we deliberately do NOT force a parent reload here.
const emit = defineEmits<{ done: [action: CommandAction] }>()

type Phase = 'idle' | 'confirm' | 'busy' | 'done' | 'error'

const phase = ref<Phase>('idle')
const pending = ref<CommandAction | null>(null)
const message = ref('') // success/duplicate note (zh-CN)
const errorMsg = ref('') // failure note (zh-CN, from the server via toMessage)

const actionLabels: Record<CommandAction, string> = {
  block_ip: '封禁',
  unblock_ip: '解封',
}
const pendingLabel = computed(() => (pending.value ? actionLabels[pending.value] : ''))

// arm moves to the confirm step for the chosen action — no network yet.
function arm(action: CommandAction) {
  pending.value = action
  message.value = ''
  errorMsg.value = ''
  phase.value = 'confirm'
}

// cancel abandons the confirm/error step without side effects.
function cancel() {
  pending.value = null
  phase.value = 'idle'
}

// confirm fires the armed action. Success → 'done' with a short note; failure →
// 'error' surfacing the server message, with the action still armed for a retry.
async function confirm() {
  const action = pending.value
  if (!action) return
  phase.value = 'busy'
  errorMsg.value = ''
  try {
    const res =
      action === 'block_ip'
        ? await blockIp(props.agentId, props.ip)
        : await unblockIp(props.agentId, props.ip)
    message.value =
      res.status === 'duplicate'
        ? `${actionLabels[action]}指令已在队列中`
        : `${actionLabels[action]}指令已下发`
    phase.value = 'done'
    emit('done', action)
  } catch (e) {
    errorMsg.value = toMessage(e)
    phase.value = 'error'
  }
}

// reset clears a terminal state back to idle so the operator can act again.
function reset() {
  pending.value = null
  message.value = ''
  errorMsg.value = ''
  phase.value = 'idle'
}
</script>

<template>
  <div class="rab" :data-phase="phase">
    <!-- idle: the two entry actions -->
    <template v-if="phase === 'idle'">
      <button class="btn btn-sm btn-danger" type="button" data-act="block" @click="arm('block_ip')">
        封禁
      </button>
      <button class="btn btn-sm" type="button" data-act="unblock" @click="arm('unblock_ip')">
        解封
      </button>
    </template>

    <!-- confirm: explicit second step before any write -->
    <template v-else-if="phase === 'confirm'">
      <span class="confirm-q">
        确认{{ pendingLabel }} <span class="mono">{{ ip }}</span
        >？
      </span>
      <button
        class="btn btn-sm"
        :class="pending === 'block_ip' ? 'btn-danger' : 'btn-primary'"
        type="button"
        data-act="confirm"
        @click="confirm"
      >
        确认{{ pendingLabel }}
      </button>
      <button class="btn btn-sm btn-ghost" type="button" data-act="cancel" @click="cancel">
        取消
      </button>
    </template>

    <!-- busy: request in flight -->
    <template v-else-if="phase === 'busy'">
      <span class="busy muted">下发中…</span>
    </template>

    <!-- done: success/duplicate note, revertible -->
    <template v-else-if="phase === 'done'">
      <span class="ok">✓ {{ message }}</span>
      <button class="btn btn-sm btn-ghost" type="button" data-act="reset" @click="reset">
        继续
      </button>
    </template>

    <!-- error: server message + retry -->
    <template v-else-if="phase === 'error'">
      <span class="err" role="alert">{{ errorMsg }}</span>
      <button class="btn btn-sm" type="button" data-act="retry" @click="confirm">重试</button>
      <button class="btn btn-sm btn-ghost" type="button" data-act="cancel" @click="reset">
        取消
      </button>
    </template>
  </div>
</template>

<style scoped>
.rab {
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
