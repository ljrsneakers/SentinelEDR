// Human-facing zh-CN labels for the enum values that arrive over the wire, plus
// a stable ordering for severity. Keeping these in one map means a label change
// touches a single place and every badge/filter stays consistent.

import type {
  AgentStatus,
  ChainStatus,
  CommandAction,
  CommandStatus,
  FindingStatus,
  RecordingEventKind,
  SessionKind,
  Severity,
} from '@/api'

export const severityLabels: Record<Severity, string> = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
  info: '信息',
}

// Descending severity order for sorting/summary rows (most severe first).
export const severityOrder: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

export const findingStatusLabels: Record<FindingStatus, string> = {
  open: '待处理',
  investigating: '研判中',
  contained: '已遏制',
  resolved: '已处置',
  false_positive: '误报',
}

// Chains reuse the finding status enum.
export const chainStatusLabels: Record<ChainStatus, string> = findingStatusLabels

export const agentStatusLabels: Record<AgentStatus, string> = {
  online: '在线',
  offline: '离线',
  degraded: '降级',
  enrolling: '注册中',
  revoked: '已吊销',
}

// 处置动作（防火墙指令）中文标签。
export const commandActionLabels: Record<CommandAction, string> = {
  block_ip: '封禁 IP',
  unblock_ip: '解封 IP',
}

// 处置指令生命周期状态中文标签（pending/delivered/acked/failed）。
export const commandStatusLabels: Record<CommandStatus, string> = {
  pending: '待下发',
  delivered: '已下发',
  acked: '已执行',
  failed: '失败',
}

export const sessionKindLabels: Record<SessionKind, string> = {
  ssh_pty: 'SSH 会话',
  webshell: 'WebShell',
  reverse_shell: '反弹 Shell',
  other: '其它',
}

export const recordingEventKindLabels: Record<RecordingEventKind, string> = {
  exec: '命令执行',
  file: '文件操作',
  net: '网络连接',
  other: '其它',
}

// Generic lookup that never throws on an unknown wire value — falls back to the
// raw string so a new server-side enum value degrades gracefully.
export function labelOf<T extends string>(map: Record<T, string>, key: string): string {
  return (map as Record<string, string>)[key] ?? key
}
