// Per-resource API bindings — one typed function per center endpoint.
//
// Each returns the wire type from types.ts. List endpoints take a typed filter
// object; the client drops undefined params, so callers pass only what they
// filter on. Keeping every endpoint here (rather than scattered in views) means
// the REST surface is auditable in one file and mockable in tests.

import { api, postBlob } from './client'
import type {
  Agent,
  AgentRevocation,
  AgentInstallerPage,
  AgentInstallerCreateInput,
  AgentInstallerDownload,
  AgentRelease,
  AgentReleasePage,
  AgentUpgradeJob,
  AgentUpgradePage,
  MaintenanceRelease,
  MaintenanceReleaseManifest,
  MaintenanceReleasePage,
  MaintenanceUpgradeJob,
  MaintenanceUpgradePage,
  AgentConfigBundle,
  AgentConfigPage,
  AgentConfigJob,
  AgentConfigJobPage,
  AgentStatus,
  AccountPasswordInput,
  AccountProfile,
  AccountSessionRevocationInput,
  AccountSessionDisplayNameInput,
  AccountSessionList,
  LoginHistoryPage,
  MFASetupInput,
  MFASetupResponse,
  MFAConfirmInput,
  MFAConfirmResponse,
  MFADisableInput,
  MFARecoveryRegenerationInput,
  ManagedAccount,
  ManagedAccountCreateInput,
  ManagedAccountPage,
  ManagedAccountUpdateInput,
  ManagedAccountPasswordResetInput,
  ManagedAccountDeleteInput,
  ManagedDeletedAccountPage,
  ManagedAccountRestoreInput,
  ManagedAccountSessionRevocationInput,
  ManagedAccountMFAResetInput,
  AuditActivityPage,
  AuditAction,
  AuditTargetType,
  AISettings,
  AISettingsInput,
  AIConnectionTestResult,
  MFAKeyRotationStatus,
  AlertChannelKind,
  AlertChannelPolicy,
  AlertChannelPolicyInput,
  AlertChannelPolicyList,
  AlertChannelCredentialStatus,
  AlertChannelCredentialInput,
  AlertChannelTest,
  AlertChannelTestInput,
  AlertDeliveryHistoryList,
  AlertDeliveryRetry,
  AlertDeliveryStatus,
  AssignableFindingUserList,
  Chain,
  ChainDetail,
  ChainStatus,
  CommandAction,
  CommandEnqueueBody,
  CommandEnqueueResult,
  CommandStatus,
  CommandView,
  HostResponseCandidate,
  HostResponsePrepareInput,
  HostResponseApproveInput,
  HostRestorePrepareInput,
  HostResponseView,
  Finding,
  EventAsset,
  EventType,
  SSHEventEvidence,
  ProcessEventEvidence,
  NetworkEventEvidence,
  FIMEventEvidence,
  HoneypotEventEvidence,
  WebShellEventEvidence,
  WebLogEventEvidence,
  PersistenceEventEvidence,
  SSHResidencyEventEvidence,
  CMSCoreIntegrityEventEvidence,
  CMSDBAuditEventEvidence,
  WordPressIntegrityEventEvidence,
  EyouCMSIntegrityEventEvidence,
  SecurityBaselineEventEvidence,
  SiteIsolationEventEvidence,
  PrivilegeSurfaceEventEvidence,
  InventorySnapshotEventEvidence,
  FindingWorkload,
  FindingAssignment,
  FindingAssignmentBatchItem,
  FindingAssignmentBatchResult,
  FindingComment,
  FindingCommentPage,
  FindingStatus,
  FindingStatusBatchItem,
  FindingStatusBatchResult,
  FindingStatusHistoryPage,
  FindingAssignmentHistoryPage,
  FindingStatusResult,
  KeysetList,
  NotificationItem,
  NotificationPage,
  NotificationReadThroughResult,
  NotificationUnreadCount,
  NotificationPreferences,
  NotificationPreferencesInput,
  LoginRequest,
  LoginResponse,
  OffsetList,
  RecordingEvent,
  RecordingMeta,
  ReportCreateBody,
  ReportMeta,
  Server,
  SiteAsset,
  Severity,
  SecurityRule,
  SecurityRuleInput,
  SecurityRuleList,
  StoredRecording,
  StoredReport,
  ThreatIntel,
} from './types'

// ---- auth ----

export function login(body: LoginRequest): Promise<LoginResponse> {
  return api.post<LoginResponse>('/api/v1/auth/login', body)
}

export function listManagedAccounts(
  params: { limit?: number; before?: string; before_id?: string } = {},
): Promise<ManagedAccountPage> {
  return api.get<ManagedAccountPage>('/api/v1/accounts', { query: params })
}

export function listAuditActivities(
  params: {
    limit?: number
    before_id?: string
    target_type?: AuditTargetType
    action?: AuditAction
    actor?: string
    target_id?: string
  } = {},
): Promise<AuditActivityPage> {
  return api.get<AuditActivityPage>('/api/v1/audit-activities', { query: params })
}

export function createManagedAccount(body: ManagedAccountCreateInput): Promise<ManagedAccount> {
  return api.post<ManagedAccount>('/api/v1/accounts', body)
}

export function updateManagedAccount(
  id: string,
  body: ManagedAccountUpdateInput,
): Promise<ManagedAccount> {
  return api.patch<ManagedAccount>(`/api/v1/accounts/${encodeURIComponent(id)}`, body)
}

export function resetManagedAccountPassword(
  id: string,
  body: ManagedAccountPasswordResetInput,
): Promise<ManagedAccount> {
  return api.put<ManagedAccount>(`/api/v1/accounts/${encodeURIComponent(id)}/password`, body)
}

export function deleteManagedAccount(id: string, body: ManagedAccountDeleteInput): Promise<void> {
  return api.delete<void>(`/api/v1/accounts/${encodeURIComponent(id)}`, body)
}

export function listDeletedManagedAccounts(
  params: { limit?: number; before?: string; before_id?: string } = {},
): Promise<ManagedDeletedAccountPage> {
  return api.get<ManagedDeletedAccountPage>('/api/v1/accounts/deleted', { query: params })
}

export function restoreManagedAccount(
  id: string,
  body: ManagedAccountRestoreInput,
): Promise<ManagedAccount> {
  return api.put<ManagedAccount>(`/api/v1/accounts/${encodeURIComponent(id)}/restore`, body)
}

export function revokeOwnSessions(body: AccountSessionRevocationInput): Promise<void> {
  return api.post<void>('/api/v1/account/sessions/revoke', body)
}

export function listOwnLoginHistory(
  params: { limit?: number; before_generation?: string } = {},
): Promise<LoginHistoryPage> {
  return api.get<LoginHistoryPage>('/api/v1/account/login-history', { query: params })
}

export function listOwnSessions(): Promise<AccountSessionList> {
  return api.get<AccountSessionList>('/api/v1/account/sessions')
}

export function setCurrentSessionDisplayName(body: AccountSessionDisplayNameInput): Promise<void> {
  return api.put<void>('/api/v1/account/sessions/current/name', body)
}

export function revokeOwnSession(id: string): Promise<void> {
  return api.delete<void>(`/api/v1/account/sessions/${encodeURIComponent(id)}`)
}

export function revokeOtherOwnSessions(): Promise<void> {
  return api.post<void>('/api/v1/account/sessions/revoke-others')
}

export function setupMFA(body: MFASetupInput): Promise<MFASetupResponse> {
  return api.post<MFASetupResponse>('/api/v1/account/mfa/totp/setup', body)
}

export function cancelMFASetup(): Promise<void> {
  return api.delete<void>('/api/v1/account/mfa/totp/setup')
}

export function confirmMFA(body: MFAConfirmInput): Promise<MFAConfirmResponse> {
  return api.post<MFAConfirmResponse>('/api/v1/account/mfa/totp/confirm', body)
}

export function disableMFA(body: MFADisableInput): Promise<void> {
  return api.post<void>('/api/v1/account/mfa/disable', body)
}

export function regenerateMFARecoveryCodes(
  body: MFARecoveryRegenerationInput,
): Promise<MFAConfirmResponse> {
  return api.post<MFAConfirmResponse>('/api/v1/account/mfa/recovery-codes/regenerate', body)
}

export function revokeManagedAccountSessions(
  id: string,
  body: ManagedAccountSessionRevocationInput,
): Promise<ManagedAccount> {
  return api.post<ManagedAccount>(
    `/api/v1/accounts/${encodeURIComponent(id)}/sessions/revoke`,
    body,
  )
}

export function resetManagedAccountMFA(
  id: string,
  body: ManagedAccountMFAResetInput,
): Promise<ManagedAccount> {
  return api.put<ManagedAccount>(`/api/v1/accounts/${encodeURIComponent(id)}/mfa/reset`, body)
}

// ---- alert routing policies ----

export function listAlertChannelPolicies(): Promise<AlertChannelPolicyList> {
  return api.get<AlertChannelPolicyList>('/api/v1/alert-channels')
}

export function upsertAlertChannelPolicy(
  kind: AlertChannelKind,
  body: AlertChannelPolicyInput,
): Promise<AlertChannelPolicy> {
  return api.put<AlertChannelPolicy>(`/api/v1/alert-channels/${encodeURIComponent(kind)}`, body)
}

export function getAlertChannelCredentials(
  kind: AlertChannelKind,
): Promise<AlertChannelCredentialStatus> {
  return api.get<AlertChannelCredentialStatus>(
    `/api/v1/alert-channels/${encodeURIComponent(kind)}/credentials`,
  )
}

export function updateAlertChannelCredentials(
  kind: AlertChannelKind,
  body: AlertChannelCredentialInput,
): Promise<AlertChannelCredentialStatus> {
  return api.put<AlertChannelCredentialStatus>(
    `/api/v1/alert-channels/${encodeURIComponent(kind)}/credentials`,
    body,
  )
}

export function createAlertChannelTest(
  kind: AlertChannelKind,
  body: AlertChannelTestInput,
): Promise<AlertChannelTest> {
  return api.post<AlertChannelTest>(`/api/v1/alert-channels/${encodeURIComponent(kind)}/test`, body)
}

export function getAlertChannelTest(
  kind: AlertChannelKind,
  requestID: string,
): Promise<AlertChannelTest> {
  return api.get<AlertChannelTest>(
    `/api/v1/alert-channels/${encodeURIComponent(kind)}/test/${encodeURIComponent(requestID)}`,
  )
}

export interface AlertDeliveryHistoryParams {
  kind?: AlertChannelKind
  status?: AlertDeliveryStatus
  limit?: number
  before?: string
  before_id?: string
}

export function listAlertDeliveryHistory(
  params: AlertDeliveryHistoryParams = {},
): Promise<AlertDeliveryHistoryList> {
  return api.get<AlertDeliveryHistoryList>('/api/v1/alert-deliveries', {
    query: { ...params },
  })
}

export function createAlertDeliveryRetry(
  sourceAttemptID: string,
  requestID: string,
): Promise<AlertDeliveryRetry> {
  return api.post<AlertDeliveryRetry>(
    `/api/v1/alert-deliveries/${encodeURIComponent(sourceAttemptID)}/retry`,
    { request_id: requestID, confirm_duplicate_risk: true },
  )
}

export function getAlertDeliveryRetry(requestID: string): Promise<AlertDeliveryRetry> {
  return api.get<AlertDeliveryRetry>(
    `/api/v1/alert-delivery-retries/${encodeURIComponent(requestID)}`,
  )
}

// ---- tenant additive event rules ----

export interface SecurityRuleListParams {
  limit?: number
  offset?: number
}

export function listSecurityRules(params: SecurityRuleListParams = {}): Promise<SecurityRuleList> {
  return api.get<SecurityRuleList>('/api/v1/rules', { query: { ...params } })
}

export function createSecurityRule(body: SecurityRuleInput): Promise<SecurityRule> {
  return api.post<SecurityRule>('/api/v1/rules', body)
}

export function updateSecurityRule(id: string, body: SecurityRuleInput): Promise<SecurityRule> {
  return api.put<SecurityRule>(`/api/v1/rules/${encodeURIComponent(id)}`, body)
}

// ---- findings (keyset pagination by created_at + id) ----

export interface FindingListParams {
  server_id?: string
  assignee?: string
  severity?: Severity[]
  status?: FindingStatus[]
  limit?: number
  before?: string
  before_id?: string
}

export function listFindings(params: FindingListParams = {}): Promise<KeysetList<Finding>> {
  return api.get<KeysetList<Finding>>('/api/v1/findings', { query: { ...params } })
}

export function getFindingWorkload(): Promise<FindingWorkload> {
  return api.get<FindingWorkload>('/api/v1/findings/workload')
}

export function listNotifications(
  params: { limit?: number; before_id?: string } = {},
): Promise<NotificationPage> {
  return api.get<NotificationPage>('/api/v1/notifications', { query: params })
}

export function getNotificationUnreadCount(): Promise<NotificationUnreadCount> {
  return api.get<NotificationUnreadCount>('/api/v1/notifications/unread-count')
}

export function markNotificationRead(id: string): Promise<NotificationItem> {
  return api.put<NotificationItem>(`/api/v1/notifications/${encodeURIComponent(id)}/read`)
}

export function markNotificationsReadThrough(
  throughID: string,
): Promise<NotificationReadThroughResult> {
  return api.put<NotificationReadThroughResult>('/api/v1/notifications/read-through', {
    through_id: throughID,
  })
}

export function getNotificationPreferences(): Promise<NotificationPreferences> {
  return api.get<NotificationPreferences>('/api/v1/notifications/preferences')
}

export function updateNotificationPreferences(
  body: NotificationPreferencesInput,
): Promise<NotificationPreferences> {
  return api.put<NotificationPreferences>('/api/v1/notifications/preferences', body)
}

export function getFinding(id: string): Promise<Finding> {
  return api.get<Finding>(`/api/v1/findings/${encodeURIComponent(id)}`)
}

export function updateFindingStatus(
  id: string,
  status: FindingStatus,
  expectedVersion: number,
): Promise<FindingStatusResult> {
  return api.patch<FindingStatusResult>(`/api/v1/findings/${encodeURIComponent(id)}/status`, {
    status,
    expected_version: expectedVersion,
  })
}

export function batchUpdateFindingStatus(
  status: FindingStatus,
  items: FindingStatusBatchItem[],
): Promise<FindingStatusBatchResult> {
  return api.patch<FindingStatusBatchResult>('/api/v1/findings/status/batch', { status, items })
}

export function listFindingStatusHistory(
  id: string,
  params: { limit?: number; before_id?: string } = {},
): Promise<FindingStatusHistoryPage> {
  return api.get<FindingStatusHistoryPage>(`/api/v1/findings/${encodeURIComponent(id)}/history`, {
    query: params,
  })
}

export function listFindingAssignmentHistory(
  id: string,
  params: { limit?: number; before_id?: string } = {},
): Promise<FindingAssignmentHistoryPage> {
  return api.get<FindingAssignmentHistoryPage>(
    `/api/v1/findings/${encodeURIComponent(id)}/assignment/history`,
    { query: params },
  )
}

export function getFindingAssignment(id: string): Promise<FindingAssignment> {
  return api.get<FindingAssignment>(`/api/v1/findings/${encodeURIComponent(id)}/assignment`)
}

export function listFindingAssignees(): Promise<AssignableFindingUserList> {
  return api.get<AssignableFindingUserList>('/api/v1/findings/assignees')
}

export function updateFindingAssignment(
  id: string,
  assigneeUserID: string | null,
  expectedAssignmentVersion: number,
): Promise<FindingAssignment> {
  return api.patch<FindingAssignment>(`/api/v1/findings/${encodeURIComponent(id)}/assignment`, {
    assignee_user_id: assigneeUserID,
    expected_assignment_version: expectedAssignmentVersion,
  })
}

export function batchUpdateFindingAssignment(
  assigneeUserID: string | null,
  items: FindingAssignmentBatchItem[],
): Promise<FindingAssignmentBatchResult> {
  return api.patch<FindingAssignmentBatchResult>('/api/v1/findings/assignment/batch', {
    assignee_user_id: assigneeUserID,
    items,
  })
}

export function listFindingComments(
  id: string,
  params: { limit?: number; before_id?: string } = {},
): Promise<FindingCommentPage> {
  return api.get<FindingCommentPage>(`/api/v1/findings/${encodeURIComponent(id)}/comments`, {
    query: params,
  })
}

export function createFindingComment(
  id: string,
  requestID: string,
  body: string,
): Promise<FindingComment> {
  return api.post<FindingComment>(`/api/v1/findings/${encodeURIComponent(id)}/comments`, {
    request_id: requestID,
    body,
  })
}

// ---- servers & agents (stable created_at/id keyset pagination) ----

export interface AssetListParams {
  status?: AgentStatus[]
  // server_id scopes the agents list to one server (agents endpoint only; the
  // servers endpoint ignores it). Without it, callers must fetch a fleet-wide
  // window and filter client-side, which truncates on large fleets.
  server_id?: string
  limit?: number
  before?: string
  before_id?: string
  // Legacy callers may still use offset, but it must not be combined with the cursor pair.
  offset?: number
}

export function listServers(params: AssetListParams = {}): Promise<KeysetList<Server>> {
  return api.get<KeysetList<Server>>('/api/v1/servers', { query: { ...params } })
}

export function getServer(id: string): Promise<Server> {
  return api.get<Server>(`/api/v1/servers/${encodeURIComponent(id)}`)
}

export function listAgents(params: AssetListParams = {}): Promise<KeysetList<Agent>> {
  return api.get<KeysetList<Agent>>('/api/v1/agents', { query: { ...params } })
}

export function getAgent(id: string): Promise<Agent> {
  return api.get<Agent>(`/api/v1/agents/${encodeURIComponent(id)}`)
}

export function revokeAgent(
  id: string,
  expectedLifecycleVersion: number,
): Promise<AgentRevocation> {
  return api.post<AgentRevocation>(`/api/v1/agents/${encodeURIComponent(id)}/revoke`, {
    expected_lifecycle_version: expectedLifecycleVersion,
  })
}

const agentInstallerMediaType = 'application/vnd.sentineledr.agent-installer'

export function listAgentInstallers(): Promise<AgentInstallerPage> {
  return api.get<AgentInstallerPage>('/api/v1/agent-installers')
}

export async function createAgentInstaller(
  input: AgentInstallerCreateInput,
): Promise<AgentInstallerDownload> {
  const response = await postBlob('/api/v1/agent-installers', input, {
    mediaType: agentInstallerMediaType,
    maxBytes: 64 << 20,
  })
  const id = response.headers.get('X-SentinelEDR-Installer-ID') ?? ''
  const sha256 = response.headers.get('X-SentinelEDR-SHA256') ?? ''
  const expiresAt = response.headers.get('X-SentinelEDR-Expires-At') ?? ''
  const filename = `sentineledr-agent-${input.hostname}-linux-${input.architecture}.run`
  if (
    !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(id) ||
    !/^[0-9a-f]{64}$/.test(sha256) ||
    !Number.isFinite(Date.parse(expiresAt))
  ) {
    throw new Error('invalid agent installer receipt')
  }
  return { blob: response.blob, id, filename, sha256, expires_at: expiresAt }
}

export function listAgentReleases(): Promise<AgentReleasePage> {
  return api.get<AgentReleasePage>('/api/v1/agent-releases')
}

export function registerAgentRelease(release: AgentRelease): Promise<AgentRelease> {
  const { created_at: _createdAt, ...manifest } = release
  return api.post<AgentRelease>('/api/v1/agent-releases', manifest)
}

export function listAgentUpgrades(): Promise<AgentUpgradePage> {
  return api.get<AgentUpgradePage>('/api/v1/agent-upgrades')
}

export function enqueueAgentUpgrade(agentID: string, releaseID: string): Promise<AgentUpgradeJob> {
  return api.post<AgentUpgradeJob>('/api/v1/agent-upgrades', {
    agent_id: agentID,
    release_id: releaseID,
  })
}

export function listMaintenanceReleases(): Promise<MaintenanceReleasePage> {
  return api.get<MaintenanceReleasePage>('/api/v1/agent-maintenance-releases')
}

export function registerMaintenanceRelease(
  manifest: MaintenanceReleaseManifest,
): Promise<MaintenanceRelease> {
  return api.post<MaintenanceRelease>('/api/v1/agent-maintenance-releases', manifest)
}

export function listMaintenanceUpgrades(): Promise<MaintenanceUpgradePage> {
  return api.get<MaintenanceUpgradePage>('/api/v1/agent-maintenance-upgrades')
}

export function enqueueMaintenanceUpgrade(
  agentID: string,
  releaseID: string,
): Promise<MaintenanceUpgradeJob> {
  return api.post<MaintenanceUpgradeJob>('/api/v1/agent-maintenance-upgrades', {
    agent_id: agentID,
    release_id: releaseID,
  })
}

export function listAgentConfigs(): Promise<AgentConfigPage> {
  return api.get<AgentConfigPage>('/api/v1/agent-configs')
}

export function registerAgentConfig(config: AgentConfigBundle): Promise<AgentConfigBundle> {
  const { created_at: _createdAt, ...manifest } = config
  return api.post<AgentConfigBundle>('/api/v1/agent-configs', manifest)
}

export function listAgentConfigJobs(): Promise<AgentConfigJobPage> {
  return api.get<AgentConfigJobPage>('/api/v1/agent-config-jobs')
}

export function enqueueAgentConfig(agentID: string, configID: string): Promise<AgentConfigJob> {
  return api.post<AgentConfigJob>('/api/v1/agent-config-jobs', {
    agent_id: agentID,
    config_id: configID,
  })
}

export interface SiteAssetListParams {
  server_id?: string
  limit?: number
  before?: string
  before_id?: string
  offset?: number
}

export function listSites(params: SiteAssetListParams = {}): Promise<KeysetList<SiteAsset>> {
  return api.get<KeysetList<SiteAsset>>('/api/v1/sites', { query: { ...params } })
}

export function getSite(id: string): Promise<SiteAsset> {
  return api.get<SiteAsset>(`/api/v1/sites/${encodeURIComponent(id)}`)
}

export interface EventAssetListParams {
  server_id?: string
  site_id?: string
  type?: EventType
  from?: string
  until?: string
  limit?: number
  before?: string
  before_id?: string
}

export function listEvents(params: EventAssetListParams = {}): Promise<KeysetList<EventAsset>> {
  return api.get<KeysetList<EventAsset>>('/api/v1/events', { query: { ...params } })
}

export function getEvent(id: string, at: string): Promise<EventAsset> {
  return api.get<EventAsset>(`/api/v1/events/${encodeURIComponent(id)}`, { query: { at } })
}

export function getSSHEventEvidence(id: string, at: string): Promise<SSHEventEvidence> {
  return api.get<SSHEventEvidence>(`/api/v1/events/${encodeURIComponent(id)}/ssh`, {
    query: { at },
  })
}

export function getProcessEventEvidence(id: string, at: string): Promise<ProcessEventEvidence> {
  return api.get<ProcessEventEvidence>(`/api/v1/events/${encodeURIComponent(id)}/process`, {
    query: { at },
  })
}

export function getNetworkEventEvidence(id: string, at: string): Promise<NetworkEventEvidence> {
  return api.get<NetworkEventEvidence>(`/api/v1/events/${encodeURIComponent(id)}/network`, {
    query: { at },
  })
}

export function getFIMEventEvidence(id: string, at: string): Promise<FIMEventEvidence> {
  return api.get<FIMEventEvidence>(`/api/v1/events/${encodeURIComponent(id)}/fim`, {
    query: { at },
  })
}

export function getHoneypotEventEvidence(id: string, at: string): Promise<HoneypotEventEvidence> {
  return api.get<HoneypotEventEvidence>(`/api/v1/events/${encodeURIComponent(id)}/honeypot`, {
    query: { at },
  })
}

export function getWebShellEventEvidence(id: string, at: string): Promise<WebShellEventEvidence> {
  return api.get<WebShellEventEvidence>(`/api/v1/events/${encodeURIComponent(id)}/webshell`, {
    query: { at },
  })
}

export function getWebLogEventEvidence(id: string, at: string): Promise<WebLogEventEvidence> {
  return api.get<WebLogEventEvidence>(`/api/v1/events/${encodeURIComponent(id)}/weblog`, {
    query: { at },
  })
}

export function getPersistenceEventEvidence(
  id: string,
  at: string,
): Promise<PersistenceEventEvidence> {
  return api.get<PersistenceEventEvidence>(`/api/v1/events/${encodeURIComponent(id)}/persistence`, {
    query: { at },
  })
}

export function getSSHResidencyEventEvidence(
  id: string,
  at: string,
): Promise<SSHResidencyEventEvidence> {
  return api.get<SSHResidencyEventEvidence>(
    `/api/v1/events/${encodeURIComponent(id)}/ssh-residency`,
    { query: { at } },
  )
}

export function getCMSCoreIntegrityEventEvidence(
  id: string,
  at: string,
): Promise<CMSCoreIntegrityEventEvidence> {
  return api.get<CMSCoreIntegrityEventEvidence>(
    `/api/v1/events/${encodeURIComponent(id)}/cms-core`,
    { query: { at } },
  )
}

export function getCMSDBAuditEventEvidence(
  id: string,
  at: string,
): Promise<CMSDBAuditEventEvidence> {
  return api.get<CMSDBAuditEventEvidence>(`/api/v1/events/${encodeURIComponent(id)}/cms-db-audit`, {
    query: { at },
  })
}

export function getWordPressIntegrityEventEvidence(
  id: string,
  at: string,
): Promise<WordPressIntegrityEventEvidence> {
  return api.get<WordPressIntegrityEventEvidence>(
    `/api/v1/events/${encodeURIComponent(id)}/wordpress-integrity`,
    { query: { at } },
  )
}

export function getEyouCMSIntegrityEventEvidence(
  id: string,
  at: string,
): Promise<EyouCMSIntegrityEventEvidence> {
  return api.get<EyouCMSIntegrityEventEvidence>(
    `/api/v1/events/${encodeURIComponent(id)}/eyoucms-integrity`,
    { query: { at } },
  )
}

export function getSecurityBaselineEventEvidence(
  id: string,
  at: string,
): Promise<SecurityBaselineEventEvidence> {
  return api.get<SecurityBaselineEventEvidence>(
    `/api/v1/events/${encodeURIComponent(id)}/security-baseline`,
    { query: { at } },
  )
}

export function getSiteIsolationEventEvidence(
  id: string,
  at: string,
): Promise<SiteIsolationEventEvidence> {
  return api.get<SiteIsolationEventEvidence>(
    `/api/v1/events/${encodeURIComponent(id)}/site-isolation`,
    { query: { at } },
  )
}

export function getPrivilegeSurfaceEventEvidence(
  id: string,
  at: string,
): Promise<PrivilegeSurfaceEventEvidence> {
  return api.get<PrivilegeSurfaceEventEvidence>(
    `/api/v1/events/${encodeURIComponent(id)}/privilege-surface`,
    { query: { at } },
  )
}

export function getInventorySnapshotEventEvidence(
  id: string,
  at: string,
): Promise<InventorySnapshotEventEvidence> {
  return api.get<InventorySnapshotEventEvidence>(
    `/api/v1/events/${encodeURIComponent(id)}/inventory-snapshot`,
    { query: { at } },
  )
}

// ---- attack chains ----

export interface ChainListParams {
  server_id?: string
  severity?: Severity[]
  status?: ChainStatus[]
  limit?: number
  offset?: number
}

export function listChains(params: ChainListParams = {}): Promise<OffsetList<Chain>> {
  return api.get<OffsetList<Chain>>('/api/v1/chains', { query: { ...params } })
}

export function getChain(id: string): Promise<ChainDetail> {
  return api.get<ChainDetail>(`/api/v1/chains/${encodeURIComponent(id)}`)
}

// ---- reports ----

export interface ReportListParams {
  server_id?: string
  kind?: string
  limit?: number
  before?: string
  before_id?: string
}

export function listReports(params: ReportListParams = {}): Promise<KeysetList<ReportMeta>> {
  return api.get<KeysetList<ReportMeta>>('/api/v1/reports', { query: { ...params } })
}

export function getReport(id: string): Promise<StoredReport> {
  return api.get<StoredReport>(`/api/v1/reports/${encodeURIComponent(id)}`)
}

export function getReportPDF(id: string): Promise<Blob> {
  return api.getBlob(`/api/v1/reports/${encodeURIComponent(id)}/pdf`, {
    mediaType: 'application/pdf',
    maxBytes: 16 << 20,
  })
}

export function createReport(body: ReportCreateBody): Promise<StoredReport> {
  return api.post<StoredReport>('/api/v1/reports', body)
}

// URL for the browser-viewable raw report (HTML/Markdown); used in an <a>/iframe.
export function reportRawPath(id: string): string {
  return `/api/v1/reports/${encodeURIComponent(id)}/raw`
}

// ---- recordings ----

export interface RecordingListParams {
  server_id?: string
  trace_key?: string
  session_kind?: string
  limit?: number
  before?: string
  before_id?: string
  // Legacy callers may still use offset, but it must not be combined with the cursor pair.
  offset?: number
}

export function listRecordings(
  params: RecordingListParams = {},
): Promise<KeysetList<RecordingMeta>> {
  return api.get<KeysetList<RecordingMeta>>('/api/v1/recordings', { query: { ...params } })
}

export function getRecording(id: string): Promise<StoredRecording> {
  return api.get<StoredRecording>(`/api/v1/recordings/${encodeURIComponent(id)}`)
}

export function getRecordingReplay(id: string): Promise<RecordingEvent[]> {
  return api.get<RecordingEvent[]>(`/api/v1/recordings/${encodeURIComponent(id)}/replay`)
}

// ---- threat intel ----

export async function getThreatIntel(ip: string): Promise<ThreatIntel> {
  const ti = await api.get<ThreatIntel>(`/api/v1/threat-intel/${encodeURIComponent(ip)}`)
  // A Go nil slice/map marshals to JSON null; normalize categories/sources to
  // their empty containers so every consumer can trust the declared array/record
  // shape (e.g. a template reading `.categories.length` won't throw on null).
  return { ...ti, categories: ti.categories ?? [], sources: ti.sources ?? {} }
}

// ---- agent commands (manual block/unblock — the console's first write action) ----

// enqueueCommand queues a firewall command (block_ip/unblock_ip) for one agent.
// The center re-validates the IP and, for block_ip, refuses reserved/non-routable
// targets, so callers should surface the returned ApiError message verbatim. The
// route requires >= analyst role (a 403 arrives as an ApiError for viewers).
export function enqueueCommand(body: CommandEnqueueBody): Promise<CommandEnqueueResult> {
  return api.post<CommandEnqueueResult>('/api/v1/commands', body)
}

// blockIp / unblockIp are the two supported verbs as convenience wrappers. Undefined
// reason/ttl are dropped by JSON.stringify, so the center sees them as absent.
export function blockIp(
  agentId: string,
  ip: string,
  opts: { reason?: string; ttlSec?: number } = {},
): Promise<CommandEnqueueResult> {
  return enqueueCommand({
    agent_id: agentId,
    action: 'block_ip',
    ip,
    reason: opts.reason,
    ttl_sec: opts.ttlSec,
  })
}

export function unblockIp(
  agentId: string,
  ip: string,
  opts: { reason?: string } = {},
): Promise<CommandEnqueueResult> {
  return enqueueCommand({ agent_id: agentId, action: 'unblock_ip', ip, reason: opts.reason })
}

// ---- command history (stable created_at/id keyset pagination) ----

export interface CommandListParams {
  agent_id?: string
  action?: CommandAction
  status?: CommandStatus
  limit?: number
  before?: string
  before_id?: string
}

export function listCommands(params: CommandListParams = {}): Promise<KeysetList<CommandView>> {
  return api.get<KeysetList<CommandView>>('/api/v1/commands', { query: { ...params } })
}

// ---- destructive host response (never accepts a path or PID) ----

export function getHostResponseCandidate(eventID: string): Promise<HostResponseCandidate> {
  return api.get<HostResponseCandidate>(
    `/api/v1/events/${encodeURIComponent(eventID)}/host-response-candidate`,
  )
}

export function prepareHostResponse(body: HostResponsePrepareInput): Promise<HostResponseView> {
  return api.post<HostResponseView>('/api/v1/host-responses', body)
}

export function getHostResponse(requestID: string): Promise<HostResponseView> {
  return api.get<HostResponseView>(`/api/v1/host-responses/${encodeURIComponent(requestID)}`)
}

export function approveHostResponse(
  requestID: string,
  body: HostResponseApproveInput,
): Promise<HostResponseView> {
  return api.post<HostResponseView>(
    `/api/v1/host-responses/${encodeURIComponent(requestID)}/approve`,
    body,
  )
}

export function prepareHostRestore(
  quarantineRequestID: string,
  body: HostRestorePrepareInput,
): Promise<HostResponseView> {
  return api.post<HostResponseView>(
    `/api/v1/host-responses/${encodeURIComponent(quarantineRequestID)}/restore`,
    body,
  )
}

// ---- current account and AI settings ----

export function getAccount(): Promise<AccountProfile> {
  return api.get<AccountProfile>('/api/v1/account')
}

export function changeOwnPassword(body: AccountPasswordInput): Promise<void> {
  return api.put<void>('/api/v1/account/password', body)
}

export function getAISettings(): Promise<AISettings> {
  return api.get<AISettings>('/api/v1/settings/ai')
}

export function updateAISettings(body: AISettingsInput): Promise<AISettings> {
  return api.put<AISettings>('/api/v1/settings/ai', body)
}

export function testAIConnection(
  expectedVersion: number,
  signal?: AbortSignal,
): Promise<AIConnectionTestResult> {
  return api.post<AIConnectionTestResult>(
    '/api/v1/settings/ai/test',
    { expected_version: expectedVersion },
    { signal },
  )
}

export function getMFAKeyRotationStatus(): Promise<MFAKeyRotationStatus> {
  return api.get<MFAKeyRotationStatus>('/api/v1/settings/mfa-key-rotation')
}
