// TypeScript mirrors of the center's REST wire types.
//
// These interfaces are a hand-maintained projection of the Go structs in
// `center/internal/storage` (Finding, Server, Agent, Chain, …) and the JSON
// envelopes in `center/internal/api`. Field names, optionality (`omitempty` →
// `?`), and nullable times (`*time.Time` → `string | null`, absent when
// omitempty) are kept in lockstep with the source. Times are RFC3339 strings.
//
// Rule of thumb when the Go side changes:
//   - a Go field with `,omitempty` → optional here (`field?: T`)
//   - a Go `*time.Time` with `,omitempty` → `field?: string`
//   - a Go slice/map always marshalled non-nil → required, may be `[]`/`{}`

// ---- shared enums (mirror the DB enum sets) ----

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical'
export type EventType =
  | 'fim'
  | 'webshell'
  | 'ssh'
  | 'process'
  | 'network'
  | 'weblog'
  | 'honeypot'
  | 'integrity'
  | 'vuln'
  | 'other'

export type FindingStatus = 'open' | 'investigating' | 'contained' | 'resolved' | 'false_positive'

export type AgentStatus = 'online' | 'offline' | 'degraded' | 'enrolling' | 'revoked'

export type ServerStatus = 'online' | 'offline' | 'degraded' | 'enrolling'

export type ChainStatus = FindingStatus
export type SessionKind = 'ssh_pty' | 'webshell' | 'reverse_shell' | 'other'
export type RecordingEventKind = 'exec' | 'file' | 'net' | 'other'
export type ReportFormat = 'html' | 'markdown'
export type ReportLang = 'zh' | 'en'
export type AlertChannelKind = 'telegram' | 'webhook' | 'email'
export type AIProviderKind = 'none' | 'deepseek' | 'anthropic' | 'local'

export interface AccountProfile {
  id: string
  org_id: string
  username: string
  role: string
  must_change_password: boolean
  mfa_enabled: boolean
  mfa_recovery_codes_remaining: number
}

export interface AccountPasswordInput {
  current_password: string
  new_password: string
}

export interface AccountSessionRevocationInput {
  current_password: string
}

export type LoginHistoryMethod = 'password' | 'password_totp' | 'password_recovery'
export type AccountSessionAuthMethod = LoginHistoryMethod | 'unknown'
export type LoginHistorySessionKind = 'full' | 'password_change'

export interface LoginHistoryItem {
  generation: string
  method: LoginHistoryMethod
  session_kind: LoginHistorySessionKind
  occurred_at: string
}

export interface LoginHistoryPage {
  items: LoginHistoryItem[]
  count: number
  limit: number
  next_before_generation?: string
}

export interface AccountSessionItem {
  id: string
  generation: number
  session_kind: LoginHistorySessionKind
  auth_method: AccountSessionAuthMethod
  display_name: string
  created_at: string
  expires_at: string
  current: boolean
}

export interface AccountSessionDisplayNameInput {
  display_name: string
}

export interface AccountSessionList {
  items: AccountSessionItem[]
  count: number
}

export interface MFASetupInput {
  current_password: string
}

export interface MFASetupResponse {
  secret: string
  otpauth_uri: string
}

export interface MFAConfirmInput {
  code: string
}

export interface MFAConfirmResponse {
  recovery_codes: string[]
  auth_version: number
}

export interface MFADisableInput {
  current_password: string
  code: string
}

export interface MFARecoveryRegenerationInput {
  current_password: string
  code: string
}

export type AccountRole = 'owner' | 'admin' | 'analyst' | 'viewer'

export interface ManagedAccount {
  id: string
  username: string
  role: AccountRole
  is_active: boolean
  auth_version: number
  must_change_password: boolean
  mfa_enabled: boolean
  created_at: string
}

export interface ManagedAccountPage {
  items: ManagedAccount[]
  count: number
  limit: number
  next_before?: string
  next_before_id?: string
}

export interface ManagedAccountCreateInput {
  username: string
  password: string
  role: AccountRole
}

export interface ManagedAccountUpdateInput {
  expected_auth_version: number
  role?: AccountRole
  is_active?: boolean
}

export interface ManagedAccountPasswordResetInput {
  expected_auth_version: number
  temporary_password: string
}

export interface ManagedAccountDeleteInput {
  expected_auth_version: number
}

export interface ManagedDeletedAccount {
  id: string
  username: string
  role: AccountRole
  auth_version: number
  created_at: string
  deleted_at: string
}

export interface ManagedDeletedAccountPage {
  items: ManagedDeletedAccount[]
  count: number
  limit: number
  next_before?: string
  next_before_id?: string
}

export interface ManagedAccountRestoreInput {
  expected_auth_version: number
  temporary_password: string
}

export interface ManagedAccountSessionRevocationInput {
  expected_auth_version: number
}

export interface ManagedAccountMFAResetInput {
  expected_auth_version: number
}

export type AuditActorKind = 'user' | 'system'
export type AuditTargetType =
  | 'finding'
  | 'user'
  | 'agent'
  | 'command'
  | 'security_rule'
  | 'alert_channel'
  | 'ai_setting'
  | 'report'
  | 'agent_upgrade'
  | 'agent_config'
export type AuditAction =
  | 'finding.status_changed'
  | 'finding.assignee_changed'
  | 'user.created'
  | 'user.authorization_changed'
  | 'user.password_reset'
  | 'user.deleted'
  | 'user.restored'
  | 'user.sessions_revoked'
  | 'user.mfa_reset'
  | 'user.mfa_enabled'
  | 'user.mfa_disabled'
  | 'user.mfa_recovery_codes_regenerated'
  | 'agent.revoked'
  | 'command.enqueued'
  | 'security_rule.created'
  | 'security_rule.updated'
  | 'alert_policy.created'
  | 'alert_policy.updated'
  | 'ai_setting.created'
  | 'ai_setting.updated'
  | 'report.generated'
  | 'agent_upgrade.requested'
  | 'agent_upgrade.succeeded'
  | 'agent_upgrade.failed'
  | 'agent_upgrade.rolled_back'
  | 'agent_config.requested'
  | 'agent_config.succeeded'
  | 'agent_config.failed'
  | 'agent_config.rolled_back'

export interface AuditActivity {
  audit_id: string
  actor_kind: AuditActorKind
  actor_user_id?: string
  actor_username?: string
  action: AuditAction
  target_type: AuditTargetType
  target_id: string
  target_label?: string
  from_status?: FindingStatus
  to_status?: FindingStatus
  from_role?: AccountRole
  to_role?: AccountRole
  from_active?: boolean
  to_active?: boolean
  from_assignee_user_id?: string
  to_assignee_user_id?: string
  method?:
    'totp' | 'recovery' | 'owner_recovery' | 'adminctl_disaster_recovery' | 'manual' | 'scheduled'
  server_id?: string
  command_action?: 'block_ip' | 'unblock_ip'
  agent_id?: string
  rule_enabled?: boolean
  rule_severity?: Severity
  rule_score?: number
  from_rule_version?: number
  result_rule_version?: number
  alert_channel_kind?: AlertChannelKind
  from_alert_enabled?: boolean
  result_alert_enabled?: boolean
  from_alert_min_severity?: Severity
  result_alert_min_severity?: Severity
  from_alert_version?: number
  result_alert_version?: number
  from_ai_enabled?: boolean
  result_ai_enabled?: boolean
  from_ai_provider?: AIProviderKind
  result_ai_provider?: AIProviderKind
  from_ai_has_api_key?: boolean
  result_ai_has_api_key?: boolean
  from_ai_version?: number
  result_ai_version?: number
  upgrade_status?: 'requested' | 'succeeded' | 'failed' | 'rolled_back'
  from_agent_version?: string
  target_agent_version?: string
  release_id?: string
  config_status?: 'requested' | 'succeeded' | 'failed' | 'rolled_back'
  from_config_revision?: number
  target_config_revision?: number
  config_id?: string
  created_at: string
}

export interface AuditActivityPage {
  items: AuditActivity[]
  count: number
  limit: number
  next_before_id?: string
}

export interface AISettings {
  enabled: boolean
  // Database rows only ever hold an AIProviderKind, but the environment fallback
  // (source=environment) echoes the operator's lowercase provider text verbatim,
  // including runtime aliases such as claude/ollama/vllm/openai-compatible. Callers
  // must narrow before reusing it as AISettingsInput.provider.
  provider: AIProviderKind | (string & {})
  model: string
  endpoint: string
  has_api_key: boolean
  source: 'database' | 'environment'
  version: number
  updated_at?: string
}

export interface AISettingsInput {
  enabled: boolean
  provider: AIProviderKind
  model: string
  endpoint: string
  api_key?: string
  clear_api_key?: boolean
  expected_version: number
}

export interface AIConnectionTestResult {
  status: 'ok'
  tested_version: number
}

export interface MFAKeyRotationStatus {
  scope: 'organization'
  phase: 'single_key' | 'prepared' | 'active_previous'
  automation_enabled: boolean
  previous_totp_remaining: number
  previous_recovery_sets_remaining: number
}
export type SecurityRuleCategory =
  | 'fim'
  | 'webshell'
  | 'ssh'
  | 'process'
  | 'network'
  | 'weblog'
  | 'honeypot'
  | 'integrity'
  | 'vuln'
  | 'other'

// ---- alert routing policies ----

// Mirror of storage.AlertChannelPolicy. Credentials have a separate safe status
// projection and are never returned as plaintext or ciphertext.
export interface AlertChannelPolicy {
  id: string
  name: string
  kind: AlertChannelKind
  min_severity: Severity
  enabled: boolean
  version: number
  created_at: string
  updated_at: string
}

export interface AlertChannelPolicyInput {
  name: string
  min_severity: Severity
  enabled: boolean
  expected_version: number
}

export interface AlertChannelPolicyList {
  items: AlertChannelPolicy[]
  count: number
}

export type AlertCredentialMode = 'environment' | 'database' | 'disabled'

export interface AlertChannelCredentialStatus {
  kind: AlertChannelKind
  mode: AlertCredentialMode
  has_saved_credentials: boolean
  version: number
  updated_at?: string
}

export interface TelegramCredentialInput {
  expected_version: number
  clear: false
  bot_token: string
  chat_id: string
}

export interface WebhookCredentialInput {
  expected_version: number
  clear: false
  url: string
  hmac_secret: string
}

export interface EmailCredentialInput {
  expected_version: number
  clear: false
  smtp_server: string
  smtp_username: string
  smtp_password: string
  from_address: string
  recipients: string
}

export interface ClearAlertCredentialInput {
  expected_version: number
  clear: true
}

export type AlertChannelCredentialInput =
  | TelegramCredentialInput
  | WebhookCredentialInput
  | EmailCredentialInput
  | ClearAlertCredentialInput

export type AlertChannelTestStatus =
  'queued' | 'running' | 'succeeded' | 'unknown' | 'unavailable' | 'stale'

export interface AlertChannelTest {
  request_id: string
  kind: AlertChannelKind
  tested_version: number
  status: AlertChannelTestStatus
  requested_at: string
  claimed_at: string | null
  completed_at: string | null
}

export interface AlertChannelTestInput {
  request_id: string
  expected_version: number
}

export type AlertDeliveryStatus = 'running' | 'accepted' | 'unknown'

// Minimal production-delivery projection. Alert body, provider error/response,
// endpoint and every credential-shaped field are absent by contract.
export interface AlertDeliveryHistoryItem {
  id: string
  finding_id: string
  kind: AlertChannelKind
  status: AlertDeliveryStatus
  attempted_at: string
  completed_at?: string
  retry_of_id?: string
  retry_available: boolean
  retry_payload_until?: string
}

export type AlertDeliveryRetryStatus =
  'queued' | 'materializing' | 'running' | 'accepted' | 'unknown' | 'unavailable'

export interface AlertDeliveryRetry {
  request_id: string
  source_attempt_id: string
  attempt_id: string
  kind: AlertChannelKind
  status: AlertDeliveryRetryStatus
  requested_at: string
  claimed_at?: string
  completed_at?: string
}

export interface AlertDeliveryHistoryList {
  items: AlertDeliveryHistoryItem[]
  count: number
  limit: number
  contract: {
    accepted_evidence: 'upstream_acceptance'
    delivery_receipt: 'unsupported'
    unknown_retry: 'manual_confirmation_only'
  }
  next_before?: string
  next_before_id?: string
}

// ---- tenant additive event rules ----

export interface SecurityRuleConditions {
  schema: 'event-v1'
  min_source_score: number
  source_severities?: Severity[]
  required_entity_keys?: string[]
  data_equals?: Record<string, string>
}

export interface SecurityRule {
  id: string
  name: string
  category: SecurityRuleCategory
  conditions: SecurityRuleConditions
  score: number
  severity: Severity
  enabled: boolean
  version: number
  created_at: string
  updated_at: string
}

export interface SecurityRuleInput {
  name: string
  category: SecurityRuleCategory
  conditions: Omit<SecurityRuleConditions, 'schema'>
  score: number
  severity: Severity
  enabled: boolean
  version?: number
}

export interface SecurityRuleList {
  items: SecurityRule[]
  count: number
  limit: number
  offset: number
}

// ---- findings ----

// Mirror of storage.Finding.
export interface Finding {
  id: string
  server_id: string
  rule_id?: string
  type: string
  title: string
  description?: string
  score: number
  confidence: number
  severity: Severity
  status: FindingStatus
  entities?: Record<string, string>
  ai_summary?: string
  version: number
  assignee_user_id?: string
  assignee_username?: string
  assignee_active: boolean
  assignment_version: number
  created_at: string
}

// Exact active workload counters from the JWT-scoped Dashboard endpoint.
export interface FindingWorkload {
  my_active: number
  unassigned_active: number
}

export interface NotificationItem {
  id: string
  kind: 'assigned' | 'status_changed' | 'comment_added'
  finding_id: string
  created_at: string
  read_at?: string
}

export interface NotificationPage {
  items: NotificationItem[]
  count: number
  limit: number
  next_before_id?: string
}

export interface NotificationUnreadCount {
  unread: number
}

export interface NotificationReadThroughResult {
  through_id: string
  marked: string
}

export interface NotificationPreferences {
  assigned: true
  status_changed: boolean
  comment_added: boolean
  version: number
}

export interface NotificationPreferencesInput {
  status_changed: boolean
  comment_added: boolean
  expected_version: number
}

export interface FindingStatusResult {
  id: string
  status: FindingStatus
  version: number
}

export interface FindingStatusBatchItem {
  id: string
  expected_version: number
}

export interface FindingStatusBatchResult {
  items: FindingStatusResult[]
  count: number
}

export interface FindingAssignment {
  finding_id: string
  assignee_user_id?: string
  assignee_username?: string
  assignee_active: boolean
  assignment_version: number
}

export interface FindingAssignmentBatchItem {
  id: string
  expected_assignment_version: number
}

export interface FindingAssignmentBatchResult {
  items: FindingAssignment[]
  count: number
}

export interface AssignableFindingUser {
  id: string
  username: string
  role: 'owner' | 'admin' | 'analyst' | 'viewer'
}

export interface AssignableFindingUserList {
  items: AssignableFindingUser[]
  count: number
}

export interface FindingComment {
  comment_id: string
  request_id: string
  finding_id: string
  actor_user_id: string
  actor_username: string
  body: string
  created_at: string
}

export interface FindingCommentPage {
  items: FindingComment[]
  count: number
  limit: number
  next_before_id?: string
}

export interface FindingStatusHistoryEntry {
  audit_id: string
  actor_user_id: string
  actor_username?: string
  from_status: FindingStatus
  to_status: FindingStatus
  from_version: number
  to_version: number
  created_at: string
}

export interface FindingStatusHistoryPage {
  items: FindingStatusHistoryEntry[]
  count: number
  limit: number
  next_before_id?: string
}

export interface FindingAssignmentHistoryEntry {
  audit_id: string
  actor_user_id: string
  actor_username?: string
  from_assignee_user_id?: string
  from_assignee_username?: string
  from_assignee_active: boolean
  to_assignee_user_id?: string
  to_assignee_username?: string
  to_assignee_active: boolean
  from_assignment_version: number
  to_assignment_version: number
  created_at: string
}

export interface FindingAssignmentHistoryPage {
  items: FindingAssignmentHistoryEntry[]
  count: number
  limit: number
  next_before_id?: string
}

// ---- assets: servers, agents & sites ----

// Mirror of storage.Server.
export interface Server {
  id: string
  hostname: string
  primary_ip?: string
  os?: string
  os_version?: string
  panel?: string
  risk_score: number
  status: ServerStatus
  agent_count: number
  last_seen_at?: string
  created_at: string
}

// Mirror of storage.Agent.
export interface Agent {
  id: string
  server_id: string
  hostname?: string
  version?: string
  status: AgentStatus
  lifecycle_version: number
  last_heartbeat?: string
  enrolled_at?: string
  revoked_at?: string
  created_at: string
}

export interface AgentRevocation {
  id: string
  server_id: string
  status: 'revoked'
  lifecycle_version: number
  revoked_at: string
}

export type AgentInstallerStatus =
  'waiting_for_install' | 'expired' | 'enrolled' | 'online' | 'revoked'

export interface AgentInstallerProgress {
  id: string
  server_id: string
  agent_id?: string
  hostname: string
  architecture: 'amd64' | 'arm64'
  status: AgentInstallerStatus
  issued_at: string
  expires_at: string
  last_heartbeat?: string
  enrolled_at?: string
}

export interface AgentInstallerPage {
  items: AgentInstallerProgress[]
  count: number
  endpoint: string
}

export interface AgentInstallerCreateInput {
  hostname: string
  architecture: 'amd64' | 'arm64'
  ttl_hours: number
}

export interface AgentInstallerDownload {
  blob: Blob
  id: string
  filename: string
  sha256: string
  expires_at: string
}

export interface AgentRelease {
  release_id: string
  target_version: string
  architecture: 'amd64' | 'arm64'
  sha256: string
  size: number
  signature: string
  created_at?: string
}

export interface AgentReleasePage {
  items: AgentRelease[]
  count: number
}

export type AgentUpgradeStatus =
  | 'pending'
  | 'delivered'
  | 'staged'
  | 'reconcile_required'
  | 'execution_unknown'
  | 'cancelled_before_switch'
  | 'succeeded'
  | 'failed'
  | 'rolled_back'

export interface AgentUpgradeJob {
  id: string
  agent_id: string
  release: AgentRelease
  from_version: string
  status: AgentUpgradeStatus
  claim_epoch: number
  created_at: string
  delivered_at?: string
  staged_at?: string
  reconcile_required_at?: string
  completed_at?: string
}

export interface AgentUpgradePage {
  items: AgentUpgradeJob[]
  count: number
}

export interface MaintenanceReleaseManifest {
  release_id: string
  target_version: string
  tool: 'quarantinekeyctl'
  architecture: 'amd64' | 'arm64'
  sha256: string
  size: number
  signature: string
}

export interface MaintenanceRelease {
  release_id: string
  target_version: string
  tool: 'quarantinekeyctl'
  architecture: 'amd64' | 'arm64'
  size: number
  created_at?: string
}

export interface MaintenanceReleasePage {
  items: MaintenanceRelease[]
  count: number
}

export type MaintenanceUpgradeStatus =
  | 'pending'
  | 'delivered'
  | 'staged'
  | 'activated'
  | 'succeeded'
  | 'failed'
  | 'rolled_back'
  | 'execution_unknown'

export interface MaintenanceUpgradeJob {
  id: string
  agent_id: string
  release: MaintenanceRelease
  from_version: string
  status: MaintenanceUpgradeStatus
  created_at: string
  delivered_at?: string
  staged_at?: string
  activated_at?: string
  completed_at?: string
}

export interface MaintenanceUpgradePage {
  items: MaintenanceUpgradeJob[]
  count: number
}

export type AgentConfigStatus =
  | 'pending'
  | 'delivered'
  | 'staged'
  | 'succeeded'
  | 'failed'
  | 'rolled_back'

export interface AgentConfigBundle {
  config_id: string
  revision: number
  sha256: string
  size: number
  signature: string
  created_at?: string
}

export interface AgentConfigJob {
  id: string
  agent_id: string
  config: AgentConfigBundle
  from_revision: number
  status: AgentConfigStatus
  claim_epoch: number
  created_at: string
  delivered_at?: string
  staged_at?: string
  completed_at?: string
}

export interface AgentConfigPage {
  items: AgentConfigBundle[]
  count: number
}

export interface AgentConfigJobPage {
  items: AgentConfigJob[]
  count: number
}

// Read-only site census projection. labels remain an internal Worker field and
// are deliberately absent from this browser contract.
export interface SiteAsset {
  id: string
  server_id: string
  hostname: string
  domain: string
  doc_root: string
  system_user?: string
  cms?: string
  php_version?: string
  created_at: string
}

// Safe raw-event index. Arbitrary data/detail, trace_key, agent_seq and org_id
// are deliberately absent; typed evidence presenters are separate contracts.
export interface EventAsset {
  id: string
  server_id: string
  hostname: string
  site_id?: string
  site_domain?: string
  type: EventType
  severity: Severity
  score: number
  title: string
  created_at: string
}

interface SSHEventEvidenceBase {
  event_id: string
  created_at: string
  source_ip: string
}

// Accepted SSH authentication method. keyboard-interactive may carry one
// lowercase sshd submethod (^keyboard-interactive/[a-z][a-z0-9_-]{0,31}$, at
// most 53 bytes total); the console re-validates that grammar before display.
export type SSHAuthMethod =
  'password' | 'publickey' | 'keyboard-interactive' | `keyboard-interactive/${string}`

export interface SSHAcceptedLoginEvidence extends SSHEventEvidenceBase {
  kind: 'accepted_login'
  method: SSHAuthMethod
  source_port: number
}

export interface SSHBruteForceEvidence extends SSHEventEvidenceBase {
  kind: 'brute_force'
  fail_count: number
  window_seconds: number
  invalid_user: boolean
  recommendation: 'block_ip'
}

// Discriminated SSH evidence union. Username, raw auth.log/message, generic
// entities/detail, trace_key and agent_seq are absent by contract.
export type SSHEventEvidence = SSHAcceptedLoginEvidence | SSHBruteForceEvidence

export type ProcessEventRule =
  | 'reverse_shell'
  | 'miner'
  | 'webserver_spawns_shell'
  | 'masquerade'
  | 'suspicious_download'
  | 'tmp_exec'
  | 'deleted_binary'

export type ProcessEventAttackType =
  | 'reverse_shell'
  | 'cryptominer'
  | 'web_rce'
  | 'masquerade'
  | 'suspicious_download'
  | 'tmp_exec'
  | 'fileless'

// Typed process snapshot. Cmdline/argv, environment, raw evidence,
// recording_v1, generic entities/detail and trace data are absent by contract.
export interface ProcessEventEvidence {
  event_id: string
  created_at: string
  rule: ProcessEventRule
  attack_type: ProcessEventAttackType
  process_name?: string
  pid: number
  ppid: number
  parent_process_name?: string
  uid: number
  executable_path?: string
  state: 'R' | 'S' | 'D' | 'Z' | 'T' | 't' | 'X' | 'x' | 'K' | 'W' | 'P' | 'I'
  has_cmdline: boolean
  executable_deleted: boolean
  rss_kb?: string
  evidence: string
}

export type NetworkEventRule =
  'c2_port' | 'miner_pool' | 'reverse_shell_conn' | 'webserver_outbound' | 'backdoor_listener'

export type NetworkEventAttackType = 'c2' | 'cryptominer' | 'reverse_shell' | 'web_rce' | 'backdoor'

interface NetworkEventEvidenceBase {
  event_id: string
  created_at: string
  rule: NetworkEventRule
  attack_type: NetworkEventAttackType
  protocol: 'tcp' | 'tcp6'
  local_ip: string
  local_port: number
  state: 'ESTABLISHED' | 'SYN_SENT' | 'LISTEN'
  uid: number
  pid?: number
  process_name?: string
  executable_path?: string
  evidence: string
}

export interface NetworkOutboundEventEvidence extends NetworkEventEvidenceBase {
  kind: 'outbound_connection'
  remote_ip: string
  remote_port: number
}

export interface NetworkListenerEventEvidence extends NetworkEventEvidenceBase {
  kind: 'listening_socket'
  remote_ip?: never
  remote_port?: never
}

// Typed 30-second polling snapshot. Packet/PCAP/payload, counters, DNS/SNI,
// cmdline, generic event JSON and response actions are absent by contract.
export type NetworkEventEvidence = NetworkOutboundEventEvidence | NetworkListenerEventEvidence

export interface FIMBaselineEventEvidence {
  event_id: string
  created_at: string
  kind: 'baseline'
  file_count: number
}

interface FIMChangeEventEvidenceBase {
  event_id: string
  created_at: string
  kind: 'change'
  file_path: string
  hash: string
  hash_skipped: boolean
  sensitive: boolean
  size_bytes: number
  mode: number
  uid: number
  gid: number
  inode: string
  mtime_unix: number
}

export interface FIMModifiedEventEvidence extends FIMChangeEventEvidenceBase {
  operation: 'modified'
  previous_hash: string
}

export type FIMChangeOperation = 'added' | 'modified' | 'deleted' | 'attributes'

// Shapes without previous_hash. 'attributes' is a content-unchanged permission
// or ownership change: mode/uid/gid are post-change values and no previous
// mode/owner is projected. A gained setuid/setgid bit is not a field; Center
// expresses it only through the fixed event title.
export interface FIMAddedDeletedEventEvidence extends FIMChangeEventEvidenceBase {
  operation: 'added' | 'deleted' | 'attributes'
  previous_hash?: never
}

// Typed authoritative-scan evidence. Monitored roots, file content, generic
// event JSON, inotify notices and file response actions are absent by contract.
export type FIMEventEvidence =
  FIMBaselineEventEvidence | FIMModifiedEventEvidence | FIMAddedDeletedEventEvidence

export type HoneypotDecoyKind = 'credentials' | 'backup' | 'config' | 'db_dump'

export interface HoneypotBaselineEventEvidence {
  event_id: string
  created_at: string
  kind: 'baseline'
  decoy_count: number
}

export interface HoneypotVisibilityEventEvidence {
  event_id: string
  created_at: string
  kind: 'visibility_degraded'
  unreadable_directory_count: number
  carried_forward: number
}

// Operational notice that warm-scan discovery hit a configured budget before
// finishing a root; not an attack verdict. Both values are caps, not counts.
export interface HoneypotCapacityEventEvidence {
  event_id: string
  created_at: string
  kind: 'capacity_exceeded'
  max_entries: number
  max_decoys: number
}

interface HoneypotTripwireEventEvidenceBase {
  event_id: string
  created_at: string
  rule: string
  attack_type: string
  decoy_kind: HoneypotDecoyKind
  file_path: string
}

export interface HoneypotReadEventEvidence extends HoneypotTripwireEventEvidenceBase {
  kind: 'read'
  rule: 'hp_decoy_read'
  attack_type: 'honeypot_read'
  old_atime_unix: number
  new_atime_unix: number
}

export interface HoneypotModifiedEventEvidence extends HoneypotTripwireEventEvidenceBase {
  kind: 'modified'
  rule: 'hp_decoy_modified'
  attack_type: 'honeypot_write'
  old_size_bytes: number
  new_size_bytes: number
  old_mtime_unix: number
  new_mtime_unix: number
  old_ctime_unix: number
  new_ctime_unix: number
  old_mode: number
  new_mode: number
  inode_changed: boolean
}

export interface HoneypotDeletedEventEvidence extends HoneypotTripwireEventEvidenceBase {
  kind: 'deleted'
  rule: 'hp_decoy_deleted'
  attack_type: 'honeypot_delete'
  last_size_bytes: number
  last_mtime_unix: number
}

export interface HoneypotIntruderEventEvidence extends HoneypotTripwireEventEvidenceBase {
  kind: 'intruder'
  rule: 'hp_dir_intruder'
  attack_type: 'honeypot_new'
  new_size_bytes: number
  new_mtime_unix: number
}

// Typed stat-only decoy evidence. Decoy bodies, configured roots, generic JSON,
// synthesized messages/evidence and every file/deployment action are absent.
export type HoneypotEventEvidence =
  | HoneypotBaselineEventEvidence
  | HoneypotVisibilityEventEvidence
  | HoneypotCapacityEventEvidence
  | HoneypotReadEventEvidence
  | HoneypotModifiedEventEvidence
  | HoneypotDeletedEventEvidence
  | HoneypotIntruderEventEvidence

export type WebShellRuleID =
  | 'eval_user_input'
  | 'cmd_exec_user_input'
  | 'china_chopper'
  | 'dynamic_call_user_input'
  | 'include_user_input'
  | 'encoded_payload_exec'
  | 'preg_replace_eval'
  | 'known_shell_marker'
  | 'packed_payload'
  | 'eval_call'
  | 'cmd_exec_call'
  | 'backtick_exec'
  | 'create_function'
  | 'drop_php_file'
  | 'char_obfuscated_call'
  | 'varvar_call'
  | 'variable_injection'
  | 'raw_input_read'
  | 'permissive_chmod'
  | 'silenced_errors'
  | WebShellASTRuleID

// PHP syntax-tree taint rules sharing the deduplicated 24-entry catalog with the
// 20 signature rules (rule_ids/match_count at most 24).
export type WebShellASTRuleID =
  'ast_tainted_eval' | 'ast_tainted_command' | 'ast_tainted_include' | 'ast_user_callable'

interface WebShellEventEvidenceBase {
  event_id: string
  created_at: string
  attack_type: 'php_webshell'
  file_path: string
  obfuscated: boolean
  decoded_layers: number
  scanned_bytes: number
}

export interface WebShellSignatureEventEvidence extends WebShellEventEvidenceBase {
  kind: 'signature'
  rule_ids: WebShellRuleID[]
  match_count: number
}

export interface WebShellObfuscationEventEvidence extends WebShellEventEvidenceBase {
  kind: 'obfuscation_only'
  rule_ids: []
  obfuscated: true
  match_count: 0
}

// Static classifier metadata for bounded leading bytes only. PHP content,
// matched evidence, generic event JSON and every file action are absent.
export type WebShellEventEvidence =
  WebShellSignatureEventEvidence | WebShellObfuscationEventEvidence

export type WebLogAttackType = 'rce' | 'lfi' | 'sqli' | 'upload' | 'xss' | 'scan'

export interface WebLogEventEvidence {
  event_id: string
  created_at: string
  attack_type: WebLogAttackType
  matched: WebLogAttackType[]
  // Canonical IP text, or '' when the logged client is not a canonical IP
  // (unix: socket peer, hostname, forwarded list); never rendered as an IP.
  source_ip: string
  method: string
  status: number
  response_bytes: number
  log_time?: string
}

export type PersistenceCategory = 'account' | 'preload' | 'schedule' | 'startup'
export type PersistenceRule =
  | 'rogue_uid0'
  | 'empty_password'
  | 'ld_so_preload'
  | 'ld_preload_env'
  | 'cron_command'
  | 'cron_script_command'
  | 'systemd_exec'
  | 'rc_local_command'
  | 'shell_init_command'

export type PersistenceAttackType =
  | 'rogue_account'
  | 'empty_password_account'
  | 'ld_preload'
  | 'cron_persistence'
  | 'systemd_persistence'
  | 'boot_persistence'
  | 'profile_persistence'

export interface PersistenceEventEvidence {
  event_id: string
  created_at: string
  category: PersistenceCategory
  rule: PersistenceRule
  attack_type: PersistenceAttackType
  file_path: string
  account?: string
  line_number?: number
  signal?: string
  library_count?: number
}

export type SSHResidencyCategory = 'sshkey' | 'pam'
export type SSHResidencyRule =
  | 'ssh_authkeys_system_account'
  | 'ssh_authkeys_writable'
  | 'ssh_sshdir_writable'
  | 'ssh_forced_command_shell'
  | 'ssh_root_key_unrestricted'
  | 'pam_exec_module'
  | 'pam_module_untrusted_path'
  | 'pam_unknown_module'

export type SSHResidencyAttackType =
  | 'ssh_authorized_keys'
  | 'ssh_authorized_keys_tamper'
  | 'ssh_forced_command'
  | 'pam_module_backdoor'

export interface SSHResidencyEventEvidence {
  event_id: string
  created_at: string
  category: SSHResidencyCategory
  rule: SSHResidencyRule
  attack_type: SSHResidencyAttackType
  technique: 'T1098.004' | 'T1556.003'
  file_path: string
  account?: string
  uid?: number
  key_count?: number
  mode?: string
  key_type?: string
  fingerprint?: string
  service?: string
  directive_fingerprint?: string
}

export type CMSCoreIntegrityProduct = 'wordpress' | 'eyoucms'
export type CMSCoreIntegrityIssue = 'missing' | 'modified' | 'unexpected' | 'non_regular'
export type CMSCoreIntegrityRule =
  | 'core_checksum_missing'
  | 'core_checksum_modified'
  | 'core_checksum_unexpected'
  | 'core_checksum_non_regular'
  | 'ey_core_checksum_missing'
  | 'ey_core_checksum_modified'
  | 'ey_core_checksum_unexpected'
  | 'ey_core_checksum_non_regular'

export interface CMSCoreIntegrityEventEvidence {
  event_id: string
  created_at: string
  product: CMSCoreIntegrityProduct
  version: string
  issue: CMSCoreIntegrityIssue
  rule: CMSCoreIntegrityRule
  category: 'core'
  attack_type: 'core_integrity'
  checksum_schema: 'sentineledr-core-checksum-v1'
  file_path: string
  truncated: boolean
}

export type CMSDBAuditKind = 'account' | 'active_plugin'
export type CMSDBAuditCMS = 'wordpress' | 'eyoucms'
export type CMSDBAuditClassification = 'observed' | 'unexpected'

export interface CMSDBAuditEventEvidence {
  event_id: string
  created_at: string
  kind: CMSDBAuditKind
  cms: CMSDBAuditCMS
  classification: CMSDBAuditClassification
  attack_type: 'cms_db_account_inventory' | 'rogue_account' | 'cms_active_plugin_inventory'
  site_root: string
  matches_expected_set: boolean
  account?: string
  role?: string
  enabled?: boolean
  plugin?: string
}

export type WordPressIntegrityCategory = 'core' | 'content' | 'extension' | 'config'
export type WordPressIntegrityRule =
  | 'core_injection'
  | 'core_known_ioc'
  | 'core_root_php'
  | 'uploads_php'
  | 'uploads_disguised'
  | 'uploads_htaccess_exec'
  | 'muplugin_backdoor'
  | 'dropin_backdoor'
  | 'theme_functions_injection'
  | 'hidden_admin_code'
  | 'config_backup_exposed'
  | 'config_injection'
  | 'config_debug_enabled'
  | 'config_file_edit_allowed'
  | 'debug_log_present'
export type WordPressIntegrityAttackType =
  'backdoor' | 'webshell' | 'rogue_account' | 'config_exposure'

export interface WordPressIntegrityEventEvidence {
  event_id: string
  created_at: string
  category: WordPressIntegrityCategory
  rule: WordPressIntegrityRule
  attack_type: WordPressIntegrityAttackType
  site_root: string
  wordpress_version?: string
  artifact_path: string
  basis?: 'location' | 'location+content'
}

export type EyouCMSIntegrityCategory = 'core' | 'content' | 'extension' | 'config'
export type EyouCMSIntegrityRule =
  | 'ey_core_injection'
  | 'ey_root_php'
  | 'ey_installer_present'
  | 'ey_uploads_php'
  | 'ey_uploads_disguised'
  | 'ey_uploads_htaccess_exec'
  | 'ey_weapp_backdoor'
  | 'ey_runtime_backdoor'
  | 'ey_app_hook_injection'
  | 'ey_template_php'
  | 'ey_config_backup_exposed'
  | 'ey_config_injection'
  | 'ey_sql_backup_exposed'
  | 'ey_debug_enabled'
export type EyouCMSIntegrityAttackType = 'backdoor' | 'webshell' | 'config_exposure'

export interface EyouCMSIntegrityEventEvidence {
  event_id: string
  created_at: string
  category: EyouCMSIntegrityCategory
  rule: EyouCMSIntegrityRule
  attack_type: EyouCMSIntegrityAttackType
  site_root: string
  eyoucms_version?: string
  artifact_path: string
  app_trace_enabled?: boolean
}

export type SecurityBaselineCategory = 'ssh' | 'datastore' | 'perms'
export type SecurityBaselineRule =
  | 'sshd_permit_root_login'
  | 'sshd_permit_empty_passwords'
  | 'sshd_password_auth'
  | 'sshd_protocol_1'
  | 'sshd_gateway_ports'
  | 'sshd_x11_forwarding'
  | 'sshd_permit_user_environment'
  | 'sshd_max_auth_tries'
  | 'redis_no_auth_exposed'
  | 'redis_no_auth_local'
  | 'redis_protected_mode_off'
  | 'redis_weak_password'
  | 'mysql_skip_grant_tables'
  | 'mysql_bind_all'
  | 'mysql_local_infile'
  | 'shadow_world_accessible'
  | 'passwd_world_writable'
  | 'sudoers_world_accessible'
  | 'crontab_world_writable'
  | 'ssh_host_key_exposed'
  | 'authorized_keys_world_writable'
export type SecurityBaselineService = 'sshd' | 'redis' | 'mysql' | 'filesystem'

export interface SecurityBaselineEventEvidence {
  event_id: string
  created_at: string
  category: SecurityBaselineCategory
  rule: SecurityBaselineRule
  attack_type: 'misconfig'
  service: SecurityBaselineService
  target_path: string
  mode?: string
}

export type SiteIsolationCategory = 'isolation' | 'ownership' | 'permission'
export type SiteIsolationRule =
  | 'shared_docroot'
  | 'nested_docroot'
  | 'world_writable_docroot'
  | 'docroot_owner_root'
  | 'no_user_separation'
  | 'cross_site_symlink'

export interface SiteIsolationEventEvidence {
  event_id: string
  created_at: string
  category: SiteIsolationCategory
  rule: SiteIsolationRule
  attack_type:
    | 'shared_docroot'
    | 'nested_docroot'
    | 'world_writable_docroot'
    | 'docroot_owner_drift'
    | 'cross_site_symlink'
  target_path?: string
  site_domain?: string
  peer_site?: string
  system_user?: string
  mode?: string
  affected_site_count?: number
}

export type PrivilegeSurfaceCategory = 'suid' | 'capability' | 'sudo'
export type PrivilegeSurfaceRule =
  | 'suid_suspicious_path'
  | 'suid_shell'
  | 'suid_unexpected'
  | 'sgid_suspicious_path'
  | 'sgid_unexpected'
  | 'cap_dangerous'
  | 'cap_unexpected'
  | 'cap_suspicious_path'
  | 'sudo_nopasswd_all'
  | 'sudo_nopasswd_primitive'
export type PrivilegeSurfaceAttackType =
  | 'suid_suspicious_path'
  | 'suid_unexpected'
  | 'sgid_unexpected'
  | 'capability_escalation'
  | 'sudo_privilege_escalation'
export type PrivilegeSurfacePathClass =
  | 'temporary'
  | 'shared_memory'
  | 'user_home'
  | 'root_home'
  | 'web_root'
  | 'mounted_filesystem'
  | 'removable_media'
  | 'hidden_path'
export type PrivilegeSurfaceSubjectClass = 'user' | 'group' | 'netgroup' | 'all' | 'alias' | 'list'
export type PrivilegeSurfaceCommandClass =
  | 'all'
  | 'directory'
  | 'command_glob'
  | 'shell'
  | 'interpreter'
  | 'command'
  | 'editor'
  | 'service'
  | 'container'
  | 'package'
  | 'archive'
  | 'mount'
  | 'file_write'

export interface PrivilegeSurfaceEventEvidence {
  event_id: string
  created_at: string
  category: PrivilegeSurfaceCategory
  rule: PrivilegeSurfaceRule
  attack_type: PrivilegeSurfaceAttackType
  target_path: string
  mode?: string
  path_class?: PrivilegeSurfacePathClass
  capabilities?: string[]
  subject_class?: PrivilegeSurfaceSubjectClass
  command_class?: PrivilegeSurfaceCommandClass
  source_line?: number
}

export type InventorySnapshotKind = 'package' | 'cms'

export interface InventorySnapshotEventEvidence {
  event_id: string
  created_at: string
  kind: InventorySnapshotKind
  ecosystem: string
  item_count: number
  complete: boolean
}

// ---- attack chains ----

// Mirror of storage.Chain.
export interface Chain {
  id: string
  server_id: string
  site_id?: string
  src_ip?: string
  title?: string
  stage?: string
  total_score: number
  severity: Severity
  status: ChainStatus
  event_count: number
  started_at?: string
  last_at?: string
  created_at: string
}

// Mirror of storage.ChainEvent.
export interface ChainEvent {
  seq: number
  finding_id?: string
  occurred_at: string
  tactic?: string
  action: string
  description?: string
  entity_before?: Record<string, string>
  entity_after?: Record<string, string>
}

// Mirror of storage.ChainDetail (embeds Chain + timeline).
export interface ChainDetail extends Chain {
  timeline: ChainEvent[]
}

// ---- AI reports ----

// Mirror of storage.ReportMeta.
export interface ReportMeta {
  id: string
  server_id?: string
  kind: string
  format: ReportFormat
  period_from?: string
  period_to?: string
  created_at: string
}

// Mirror of storage.StoredReport (embeds ReportMeta + content).
export interface StoredReport extends ReportMeta {
  content: string
}

// Body for POST /api/v1/reports (report.GenerateRequest projection).
export interface ReportCreateBody {
  request_id: string
  from?: string
  to?: string
  format?: ReportFormat
  lang?: ReportLang
  kind?: string
  server_id?: string
}

// ---- session recordings ----

// Mirror of storage.RecordingEvent.
export interface RecordingEvent {
  ts: string
  kind: RecordingEventKind
  detail?: string
}

// Mirror of storage.RecordingMeta.
export interface RecordingMeta {
  id: string
  server_id: string
  session_kind: SessionKind
  actor_user?: string
  src_ip?: string
  trace_key?: string
  event_count: number
  started_at?: string
  ended_at?: string
  created_at: string
}

// Mirror of storage.StoredRecording (embeds RecordingMeta + timeline).
export interface StoredRecording extends RecordingMeta {
  timeline: RecordingEvent[]
  storage_ref?: string
}

// ---- threat intel ----

// Mirror of storage.ThreatIntel.
export interface ThreatIntel {
  ip: string
  score: number
  categories: string[]
  sources: Record<string, number>
  country?: string
  expires_at?: string
}

// ---- auth ----

export interface LoginRequest {
  username: string
  password: string
  org?: string
  mfa_code?: string
}

export interface LoginResponse {
  token: string
  expires_at: string
  role: string
  must_change_password: boolean
  session_id: string
  csrf_token?: string
}

// ---- agent commands (manual block/unblock) ----

// Action verbs accepted by POST /api/v1/commands (mirror storage.CmdBlockIP /
// storage.CmdUnblockIP). block_ip is guarded server-side against reserved/
// non-routable targets; unblock_ip is an unconditional revoke.
export type CommandAction = 'block_ip' | 'unblock_ip'

// Body for POST /api/v1/commands (api.commandEnqueueBody projection). `reason`
// carries the operator's motivation (free text); `ttl_sec` is optional (0/absent
// → agent default). The center re-validates `ip` and rejects reserved targets.
export interface CommandEnqueueBody {
  agent_id: string
  action: CommandAction
  ip: string
  reason?: string
  ttl_sec?: number
}

// Result of POST /api/v1/commands (api.commandEnqueueResponse projection).
// status: 'queued' (HTTP 201 — newly enqueued) | 'duplicate' (HTTP 200 — an
// equivalent command is already pending/delivered, an idempotent no-op). `id` is
// empty on a duplicate.
export interface CommandEnqueueResult {
  id: string
  agent_id: string
  action: CommandAction
  ip: string
  status: 'queued' | 'duplicate'
}

// Lifecycle status of an enqueued agent command (mirror storage.CmdPending /
// CmdDelivered / CmdAcked / CmdFailed). pending → delivered once the agent polls
// it, acked once the agent confirms it applied, failed on a terminal error.
export type CommandStatus = 'pending' | 'delivered' | 'acked' | 'failed'

// Read projection for GET /api/v1/commands (storage.CommandView). One historical
// agent command; `ip`/`reason`/`source_finding`/`detail` are optional (omitted
// when empty server-side), `delivered_at`/`acked_at` absent until the agent
// polls/confirms. Timestamps are RFC 3339 strings.
export interface CommandView {
  id: string
  agent_id: string
  action: CommandAction
  ip?: string
  reason?: string
  status: CommandStatus
  ttl_sec: number
  source_finding?: string
  detail?: string
  created_at: string
  delivered_at?: string
  acked_at?: string
}

// ---- destructive host response (admin/owner, exact two-step confirmation) ----

export type HostResponseAction = 'quarantine_file' | 'restore_file' | 'terminate_process'
export type HostResponseStatus =
  | 'prepared'
  | 'approved'
  | 'delivered'
  | 'executing'
  | 'succeeded'
  | 'failed'
  | 'stale'
  | 'expired'
  | 'execution_unknown'

export interface HostResponseCandidate {
  event_id: number
  server_id: string
  agent_id: string
  hostname: string
  observed_at: string
  target_kind: 'file' | 'process'
  action: HostResponseAction
}

export interface HostResponsePrepareInput {
  request_id: string
  event_id: number
  action: HostResponseAction
  escalate: boolean
  approval_ttl_seconds: number
}

export interface HostResponseApproveInput {
  confirm_hostname: string
}

export interface HostRestorePrepareInput {
  request_id: string
  approval_ttl_seconds: number
}

export interface HostResponseView {
  request_id: string
  event_id: number
  server_id: string
  agent_id: string
  hostname: string
  action: HostResponseAction
  escalate: boolean
  status: HostResponseStatus
  created_at: string
  approval_expires_at: string
  approved_at?: string
  delivered_at?: string
  executing_at?: string
  completed_at?: string
  source_request_id?: string
  restore_request_id?: string
  // Partition time of the source event (RFC3339, microsecond precision). It equals the
  // event detail `at` identity exactly; omitted when Center cannot prove it.
  event_created_at?: string
}

// ---- list envelopes ----

// Keyset-paginated envelope (findings, assets, command history, reports, and recordings). A full page carries
// both cursor fields; feed them back together so rows sharing one created_at
// cannot be skipped.
export interface KeysetList<T> {
  items: T[]
  count: number
  limit: number
  next_before?: string
  next_before_id?: string
}

// Offset-paginated envelope (legacy asset callers and chains).
export interface OffsetList<T> {
  items: T[]
  count: number
  limit: number
  offset: number
}
