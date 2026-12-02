package api

import (
	"errors"
	"log/slog"
)

var errAPIDependencyPanic = errors.New("api dependency panicked")

// apiFailureCategory 是管理 API 运行期依赖失败的固定诊断身份。调用点只能选择
// 编译期常量，禁止把 Store error、请求字段或第三方正文拼进日志。
type apiFailureCategory string

const (
	apiFailureListAlertPolicies                  apiFailureCategory = "list_alert_policies"
	apiFailureUpsertAlertPolicy                  apiFailureCategory = "upsert_alert_policy"
	apiFailureGetAlertCredentials                apiFailureCategory = "get_alert_credentials"
	apiFailureUpdateAlertCredentials             apiFailureCategory = "update_alert_credentials"
	apiFailureCreateAlertChannelTest             apiFailureCategory = "create_alert_channel_test"
	apiFailureGetAlertChannelTest                apiFailureCategory = "get_alert_channel_test"
	apiFailureListAlertDeliveryHistory           apiFailureCategory = "list_alert_delivery_history"
	apiFailureCreateAlertDeliveryRetry           apiFailureCategory = "create_alert_delivery_retry"
	apiFailureGetAlertDeliveryRetry              apiFailureCategory = "get_alert_delivery_retry"
	apiFailureLookupUser                         apiFailureCategory = "lookup_user"
	apiFailureIssueToken                         apiFailureCategory = "issue_token"
	apiFailureGetAccount                         apiFailureCategory = "get_account"
	apiFailureChangePassword                     apiFailureCategory = "change_password"
	apiFailureListManagedAccounts                apiFailureCategory = "list_managed_accounts"
	apiFailureListDeletedManagedAccounts         apiFailureCategory = "list_deleted_managed_accounts"
	apiFailureCreateManagedAccount               apiFailureCategory = "create_managed_account"
	apiFailureUpdateManagedAccount               apiFailureCategory = "update_managed_account"
	apiFailureResetManagedAccountPassword        apiFailureCategory = "reset_managed_account_password"
	apiFailureDeleteManagedAccount               apiFailureCategory = "delete_managed_account"
	apiFailureRestoreManagedAccount              apiFailureCategory = "restore_managed_account"
	apiFailureRevokeOwnSessions                  apiFailureCategory = "revoke_own_sessions"
	apiFailureMFALogin                           apiFailureCategory = "mfa_login"
	apiFailureMFASetup                           apiFailureCategory = "mfa_setup"
	apiFailureMFACancel                          apiFailureCategory = "mfa_cancel"
	apiFailureMFAConfirm                         apiFailureCategory = "mfa_confirm"
	apiFailureMFADisable                         apiFailureCategory = "mfa_disable"
	apiFailureMFARegenerateRecoveryCodes         apiFailureCategory = "mfa_regenerate_recovery_codes"
	apiFailureRecordLogin                        apiFailureCategory = "record_login"
	apiFailureListLoginHistory                   apiFailureCategory = "list_login_history"
	apiFailureListAccountSessions                apiFailureCategory = "list_account_sessions"
	apiFailureSetAccountSessionName              apiFailureCategory = "set_account_session_name"
	apiFailureRevokeAccountSession               apiFailureCategory = "revoke_account_session"
	apiFailureRevokeOtherAccountSessions         apiFailureCategory = "revoke_other_account_sessions"
	apiFailureRevokeManagedAccountSessions       apiFailureCategory = "revoke_managed_account_sessions"
	apiFailureResetManagedAccountMFA             apiFailureCategory = "reset_managed_account_mfa"
	apiFailureRefreshSession                     apiFailureCategory = "refresh_session"
	apiFailureGetAISettings                      apiFailureCategory = "get_ai_settings"
	apiFailureUpdateAISettings                   apiFailureCategory = "update_ai_settings"
	apiFailureTestAIConnection                   apiFailureCategory = "test_ai_connection"
	apiFailureGetMFAKeyRotation                  apiFailureCategory = "get_mfa_key_rotation"
	apiFailureListChains                         apiFailureCategory = "list_chains"
	apiFailureGetChain                           apiFailureCategory = "get_chain"
	apiFailureListCommands                       apiFailureCategory = "list_commands"
	apiFailureEnqueueCommand                     apiFailureCategory = "enqueue_command"
	apiFailureListFindings                       apiFailureCategory = "list_findings"
	apiFailureGetFinding                         apiFailureCategory = "get_finding"
	apiFailureGetFindingWorkload                 apiFailureCategory = "get_finding_workload"
	apiFailureUpdateFindingStatus                apiFailureCategory = "update_finding_status"
	apiFailureBatchUpdateFindingStatus           apiFailureCategory = "batch_update_finding_status"
	apiFailureListFindingHistory                 apiFailureCategory = "list_finding_history"
	apiFailureListFindingAssignmentHistory       apiFailureCategory = "list_finding_assignment_history"
	apiFailureGetFindingAssignment               apiFailureCategory = "get_finding_assignment"
	apiFailureListFindingAssignees               apiFailureCategory = "list_finding_assignees"
	apiFailureUpdateFindingAssignment            apiFailureCategory = "update_finding_assignment"
	apiFailureBatchUpdateFindingAssignment       apiFailureCategory = "batch_update_finding_assignment"
	apiFailureListFindingComments                apiFailureCategory = "list_finding_comments"
	apiFailureCreateFindingComment               apiFailureCategory = "create_finding_comment"
	apiFailureListRecordings                     apiFailureCategory = "list_recordings"
	apiFailureGetRecording                       apiFailureCategory = "get_recording"
	apiFailureGetRecordingReplay                 apiFailureCategory = "get_recording_replay"
	apiFailureGenerateReport                     apiFailureCategory = "generate_report"
	apiFailureListReports                        apiFailureCategory = "list_reports"
	apiFailureGetReport                          apiFailureCategory = "get_report"
	apiFailureGetReportRaw                       apiFailureCategory = "get_report_raw"
	apiFailureGetReportPDF                       apiFailureCategory = "get_report_pdf"
	apiFailureListSecurityRules                  apiFailureCategory = "list_security_rules"
	apiFailureCreateSecurityRule                 apiFailureCategory = "create_security_rule"
	apiFailureUpdateSecurityRule                 apiFailureCategory = "update_security_rule"
	apiFailureListServers                        apiFailureCategory = "list_servers"
	apiFailureListAgents                         apiFailureCategory = "list_agents"
	apiFailureGetAgent                           apiFailureCategory = "get_agent"
	apiFailureRevokeAgent                        apiFailureCategory = "revoke_agent"
	apiFailureGetServer                          apiFailureCategory = "get_server"
	apiFailureListSites                          apiFailureCategory = "list_sites"
	apiFailureGetSite                            apiFailureCategory = "get_site"
	apiFailureListEvents                         apiFailureCategory = "list_events"
	apiFailureGetEvent                           apiFailureCategory = "get_event"
	apiFailureGetSSHEventEvidence                apiFailureCategory = "get_ssh_event_evidence"
	apiFailureGetProcessEventEvidence            apiFailureCategory = "get_process_event_evidence"
	apiFailureGetNetworkEventEvidence            apiFailureCategory = "get_network_event_evidence"
	apiFailureGetFIMEventEvidence                apiFailureCategory = "get_fim_event_evidence"
	apiFailureGetHoneypotEventEvidence           apiFailureCategory = "get_honeypot_event_evidence"
	apiFailureGetWebShellEventEvidence           apiFailureCategory = "get_webshell_event_evidence"
	apiFailureGetWebLogEventEvidence             apiFailureCategory = "get_weblog_event_evidence"
	apiFailureGetPersistenceEventEvidence        apiFailureCategory = "get_persistence_event_evidence"
	apiFailureGetSSHResidencyEventEvidence       apiFailureCategory = "get_ssh_residency_event_evidence"
	apiFailureGetCMSCoreIntegrityEventEvidence   apiFailureCategory = "get_cms_core_integrity_event_evidence"
	apiFailureGetCMSDBAuditEventEvidence         apiFailureCategory = "get_cms_db_audit_event_evidence"
	apiFailureListAuditActivities                apiFailureCategory = "list_audit_activities"
	apiFailureGetWordPressIntegrityEventEvidence apiFailureCategory = "get_wordpress_integrity_event_evidence"
	apiFailureGetEyouCMSIntegrityEventEvidence   apiFailureCategory = "get_eyoucms_integrity_event_evidence"
	apiFailureGetSecurityBaselineEventEvidence   apiFailureCategory = "get_security_baseline_event_evidence"
	apiFailureGetSiteIsolationEventEvidence      apiFailureCategory = "get_site_isolation_event_evidence"
	apiFailureGetPrivilegeSurfaceEventEvidence   apiFailureCategory = "get_privilege_surface_event_evidence"
	apiFailureGetInventorySnapshotEventEvidence  apiFailureCategory = "get_inventory_snapshot_event_evidence"
	apiFailureGetHostResponseCandidate           apiFailureCategory = "get_host_response_candidate"
	apiFailurePrepareHostResponse                apiFailureCategory = "prepare_host_response"
	apiFailurePrepareHostRestore                 apiFailureCategory = "prepare_host_restore"
	apiFailureApproveHostResponse                apiFailureCategory = "approve_host_response"
	apiFailureGetHostResponse                    apiFailureCategory = "get_host_response"
	apiFailureGetThreatIntel                     apiFailureCategory = "get_threat_intel"
	apiFailureListVulnerabilities                apiFailureCategory = "list_vulnerabilities"
	apiFailureListNotifications                  apiFailureCategory = "list_notifications"
	apiFailureGetNotificationUnreadCount         apiFailureCategory = "get_notification_unread_count"
	apiFailureMarkNotificationRead               apiFailureCategory = "mark_notification_read"
	apiFailureMarkNotificationsReadThrough       apiFailureCategory = "mark_notifications_read_through"
	apiFailureGetNotificationPreferences         apiFailureCategory = "get_notification_preferences"
	apiFailureUpdateNotificationPreferences      apiFailureCategory = "update_notification_preferences"
	// 控制任务（daemon 升级/签名配置/维护 CLI）的固定类别；字符串与 M4.506a 前的调用点保持一致，
	// verify_* 为新增的校验器 panic 类别。
	apiFailureListAgentReleases          apiFailureCategory = "list_agent_releases"
	apiFailureListAgentUpgrades          apiFailureCategory = "list_agent_upgrades"
	apiFailureVerifyAgentRelease         apiFailureCategory = "verify_agent_release"
	apiFailureRegisterAgentRelease       apiFailureCategory = "register_agent_release"
	apiFailureEnqueueAgentUpgrade        apiFailureCategory = "enqueue_agent_upgrade"
	apiFailureListAgentConfigs           apiFailureCategory = "list_agent_configs"
	apiFailureListAgentConfigJobs        apiFailureCategory = "list_agent_config_jobs"
	apiFailureVerifyAgentConfig          apiFailureCategory = "verify_agent_config"
	apiFailureRegisterAgentConfig        apiFailureCategory = "register_agent_config"
	apiFailureEnqueueAgentConfig         apiFailureCategory = "enqueue_agent_config"
	apiFailureListMaintenanceReleases    apiFailureCategory = "list_maintenance_releases"
	apiFailureListMaintenanceUpgrades    apiFailureCategory = "list_maintenance_upgrades"
	apiFailureVerifyMaintenanceRelease   apiFailureCategory = "verify_maintenance_release"
	apiFailureRegisterMaintenanceRelease apiFailureCategory = "register_maintenance_release"
	apiFailureEnqueueMaintenanceUpgrade  apiFailureCategory = "enqueue_maintenance_upgrade"
)

// logAPIFailure 只记录固定类别，刻意不接受 error 参数，因此任意 Store/service
// error 的 Error 方法都不会被日志系统调用。logger 仍是可替换依赖；其 Handler panic
// 只丢失本条诊断，不得改变已经选定的 HTTP 失败语义。
func logAPIFailure(log *slog.Logger, category apiFailureCategory) {
	if log == nil {
		return
	}
	defer func() {
		_ = recover()
	}()
	log.Error("api dependency failed", "category", string(category))
}

// callAPIDependency 把一个返回“成功值+error”的 Store/service 调用限制在局部
// panic 边界内。恢复时既不格式化 recovered value，也不保留可能由依赖部分写入的
// 成功值；调用方继续走原有固定类别日志与通用 HTTP 500。
func callAPIDependency[T any](call func() (T, error)) (value T, err error) {
	defer func() {
		if recover() != nil {
			var zero T
			value = zero
			err = errAPIDependencyPanic
		}
	}()
	return call()
}

// callAPIDependency2 服务于 JWT 签发这类返回两个成功值的窄依赖调用，完成语义与
// callAPIDependency 相同。
func callAPIDependency2[A, B any](call func() (A, B, error)) (first A, second B, err error) {
	defer func() {
		if recover() != nil {
			var zeroA A
			var zeroB B
			first = zeroA
			second = zeroB
			err = errAPIDependencyPanic
		}
	}()
	return call()
}

// callAPIDependencyError 是只返回 error 的写操作版本；panic 同样折叠为固定类别。
func callAPIDependencyError(call func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = errAPIDependencyPanic
		}
	}()
	return call()
}

// isAPIError 对受控 sentinel 做分类，同时把任意自定义 Is/Unwrap panic 留在 API
// 边界内。分类失败按普通 500 处理，绝不记录 error 或 recovered value。
func isAPIError(err, target error) (matched bool) {
	defer func() {
		if recover() != nil {
			matched = false
		}
	}()
	return errors.Is(err, target)
}
