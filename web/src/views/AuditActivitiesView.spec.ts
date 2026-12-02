import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, RouterLinkStub } from '@vue/test-utils'
import AuditActivitiesView from './AuditActivitiesView.vue'
import { listAuditActivities, type AuditActivity } from '@/api'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, listAuditActivities: vi.fn() }
})

const activities: AuditActivity[] = [
  {
    audit_id: '108',
    actor_kind: 'system',
    action: 'report.generated',
    target_type: 'report',
    target_id: '81000000-0000-4000-8000-000000000001',
    target_label: '安全报告',
    method: 'scheduled',
    created_at: '2026-08-24T11:20:00Z',
  },
  {
    audit_id: '107',
    actor_kind: 'user',
    actor_user_id: '20000000-0000-4000-8000-000000000001',
    actor_username: 'admin',
    action: 'report.generated',
    target_type: 'report',
    target_id: '80000000-0000-4000-8000-000000000001',
    target_label: '安全报告',
    method: 'manual',
    server_id: '30000000-0000-4000-8000-000000000001',
    created_at: '2026-08-24T11:10:00Z',
  },
  {
    audit_id: '106',
    actor_kind: 'user',
    actor_user_id: '20000000-0000-4000-8000-000000000001',
    actor_username: 'admin',
    action: 'ai_setting.updated',
    target_type: 'ai_setting',
    target_id: '10000000-0000-4000-8000-000000000001',
    target_label: 'AI 设置',
    from_ai_enabled: true,
    result_ai_enabled: false,
    from_ai_provider: 'deepseek',
    result_ai_provider: 'none',
    from_ai_has_api_key: true,
    result_ai_has_api_key: false,
    from_ai_version: 1,
    result_ai_version: 2,
    created_at: '2026-08-24T11:00:00Z',
  },
  {
    audit_id: '105',
    actor_kind: 'user',
    actor_user_id: '20000000-0000-4000-8000-000000000001',
    actor_username: 'admin',
    action: 'alert_policy.updated',
    target_type: 'alert_channel',
    target_id: '70000000-0000-4000-8000-000000000001',
    target_label: 'Telegram 值班',
    alert_channel_kind: 'telegram',
    from_alert_enabled: true,
    result_alert_enabled: false,
    from_alert_min_severity: 'high',
    result_alert_min_severity: 'critical',
    from_alert_version: 1,
    result_alert_version: 2,
    created_at: '2026-08-24T10:50:00Z',
  },
  {
    audit_id: '104',
    actor_kind: 'user',
    actor_user_id: '20000000-0000-4000-8000-000000000001',
    actor_username: 'admin',
    action: 'security_rule.updated',
    target_type: 'security_rule',
    target_id: '60000000-0000-4000-8000-000000000001',
    target_label: 'SSH escalation',
    rule_enabled: false,
    rule_severity: 'medium',
    rule_score: 65,
    from_rule_version: 1,
    result_rule_version: 2,
    created_at: '2026-08-24T10:40:00Z',
  },
  {
    audit_id: '103',
    actor_kind: 'user',
    actor_user_id: '20000000-0000-4000-8000-000000000001',
    actor_username: 'admin',
    action: 'command.enqueued',
    target_type: 'command',
    target_id: '50000000-0000-4000-8000-000000000001',
    target_label: 'web-prod-1',
    command_action: 'block_ip',
    agent_id: '30000000-0000-4000-8000-000000000001',
    created_at: '2026-08-24T10:30:00Z',
  },
  {
    audit_id: '102',
    actor_kind: 'user',
    actor_user_id: '20000000-0000-4000-8000-000000000001',
    actor_username: 'admin',
    action: 'finding.status_changed',
    target_type: 'finding',
    target_id: '40000000-0000-4000-8000-000000000001',
    target_label: 'SSH 暴力破解',
    from_status: 'open',
    to_status: 'investigating',
    created_at: '2026-08-24T10:20:00Z',
  },
  {
    audit_id: '101',
    actor_kind: 'system',
    action: 'user.mfa_reset',
    target_type: 'user',
    target_id: '20000000-0000-4000-8000-000000000001',
    target_label: 'admin',
    method: 'adminctl_disaster_recovery',
    created_at: '2026-08-24T10:10:00Z',
  },
]

function mountView() {
  return mount(AuditActivitiesView, {
    global: { stubs: { RouterLink: RouterLinkStub } },
  })
}

describe('AuditActivitiesView', () => {
  beforeEach(() => {
    vi.mocked(listAuditActivities).mockReset().mockResolvedValue({
      items: activities,
      count: 8,
      limit: 50,
    })
  })

  it('renders the fixed coverage boundary and credential-free typed facts', async () => {
    const wrapper = mountView()
    await flushPromises()

    expect(wrapper.text()).toContain('这不是“所有操作”审计')
    expect(wrapper.text()).toContain('本人改密')
    expect(wrapper.text()).toContain('重复/自动命令')
    expect(wrapper.text()).toContain('命令执行结果、规则条件/匹配值')
    expect(wrapper.text()).toContain('规则条件/匹配值、告警通道凭据、AI 模型/Endpoint/密钥')
    expect(wrapper.text()).toContain('SSH 暴力破解')
    expect(wrapper.text()).toContain('待处理 → 调查中')
    expect(wrapper.text()).toContain('带外灾备工具')
    expect(wrapper.text()).toContain('带外灾备复位')
    expect(wrapper.text()).toContain('人工处置命令入队')
    expect(wrapper.text()).toContain('封禁 IP → 等待探针执行')
    expect(wrapper.text()).toContain('web-prod-1')
    expect(wrapper.text()).toContain('安全规则更新')
    expect(wrapper.text()).toContain('v1 → v2 · 中危 · 65 分 · 已停用')
    expect(wrapper.text()).toContain('SSH escalation')
    expect(wrapper.text()).toContain('告警策略更新')
    expect(wrapper.text()).toContain('v1 → v2 · 高危 → 严重 · 已停用')
    expect(wrapper.text()).toContain('Telegram 值班')
    expect(wrapper.text()).toContain('AI 设置更新')
    expect(wrapper.text()).toContain('v1 → v2 · DeepSeek → 关闭 · 已停用 · 无持久密钥')
    expect(wrapper.text()).toContain('安全报告生成')
    expect(wrapper.text()).toContain('29')
    expect(wrapper.find('option[value="agent_upgrade"]').exists()).toBe(true)
    expect(wrapper.text()).toContain('管理员手动生成 · 服务器 30000000…0001')
    expect(wrapper.text()).toContain('定时报告调度器')
    expect(wrapper.text()).toContain('系统定时生成 · 组织范围')
    expect(wrapper.text()).not.toContain('org_id')
    expect(wrapper.text()).not.toContain('password')
    expect(wrapper.text()).not.toContain('45.9.148.99')
  })

  it('applies the selected target and action through the bounded list call', async () => {
    const wrapper = mountView()
    await flushPromises()
    vi.mocked(listAuditActivities).mockClear()

    await wrapper.get('select').setValue('finding')
    await wrapper.findAll('select')[1].setValue('finding.status_changed')
    await wrapper.get('form').trigger('submit')
    await flushPromises()

    expect(listAuditActivities).toHaveBeenCalledWith({
      limit: 50,
      before_id: undefined,
      target_type: 'finding',
      action: 'finding.status_changed',
    })
  })

  it('does not overclaim when the fixed union is empty', async () => {
    vi.mocked(listAuditActivities).mockResolvedValue({ items: [], count: 0, limit: 50 })
    const wrapper = mountView()
    await flushPromises()

    expect(wrapper.text()).toContain('当前过滤范围没有已提交活动')
    expect(wrapper.text()).toContain('不证明其它操作没有发生')
  })
})
