package storage

// 网络专项读面表达一次规则命中的30秒轮询快照。它不是当前连接状态、完整
// socket清单、NetFlow或PCAP；占位远端不会作为监听对端返回。

import "time"

const (
	NetworkEventKindOutbound = "outbound_connection"
	NetworkEventKindListener = "listening_socket"

	NetworkRuleC2Port           = "c2_port"
	NetworkRuleMinerPool        = "miner_pool"
	NetworkRuleReverseShellConn = "reverse_shell_conn"
	NetworkRuleWebserverOut     = "webserver_outbound"
	NetworkRuleBackdoorListener = "backdoor_listener"
)

type NetworkEventEvidence struct {
	EventID        string    `json:"event_id"`
	CreatedAt      time.Time `json:"created_at"`
	Kind           string    `json:"kind"`
	Rule           string    `json:"rule"`
	AttackType     string    `json:"attack_type"`
	Protocol       string    `json:"protocol"`
	LocalIP        string    `json:"local_ip"`
	LocalPort      int       `json:"local_port"`
	RemoteIP       string    `json:"remote_ip,omitempty"`
	RemotePort     int       `json:"remote_port,omitempty"`
	State          string    `json:"state"`
	UID            int64     `json:"uid"`
	PID            int64     `json:"pid,omitempty"`
	ProcessName    string    `json:"process_name,omitempty"`
	ExecutablePath string    `json:"executable_path,omitempty"`
	Evidence       string    `json:"evidence"`
}
