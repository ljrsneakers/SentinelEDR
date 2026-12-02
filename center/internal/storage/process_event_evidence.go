package storage

// 进程专项读面表达一次规则命中的采集时快照。它不是实时进程清单；PID 也不是
// 长期身份。Cmdline、环境、recording_v1、通用 JSON 与原始证据不进入本结构。

import "time"

const (
	ProcessRuleReverseShell         = "reverse_shell"
	ProcessRuleMiner                = "miner"
	ProcessRuleWebserverSpawnsShell = "webserver_spawns_shell"
	ProcessRuleMasquerade           = "masquerade"
	ProcessRuleSuspiciousDownload   = "suspicious_download"
	ProcessRuleTemporaryExecution   = "tmp_exec"
	ProcessRuleDeletedBinary        = "deleted_binary"
)

type ProcessEventEvidence struct {
	EventID           string    `json:"event_id"`
	CreatedAt         time.Time `json:"created_at"`
	Rule              string    `json:"rule"`
	AttackType        string    `json:"attack_type"`
	ProcessName       string    `json:"process_name,omitempty"`
	PID               int64     `json:"pid"`
	PPID              int64     `json:"ppid"`
	ParentProcessName string    `json:"parent_process_name,omitempty"`
	UID               int64     `json:"uid"`
	ExecutablePath    string    `json:"executable_path,omitempty"`
	State             string    `json:"state"`
	HasCmdline        bool      `json:"has_cmdline"`
	ExecutableDeleted bool      `json:"executable_deleted"`
	RSSKB             string    `json:"rss_kb,omitempty"`
	Evidence          string    `json:"evidence"`
}
