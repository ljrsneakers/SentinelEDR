package scan

// 攻击链关联的 worker 胶合层(M2)。把一条刚落库的 finding 投影成关联信号喂给内存
// 关联器(chain.Correlator),再把关联结果落库到 attack_chains / attack_chain_events。
//
// 三条设计红线:
//   - 尽力而为(best-effort):finding 已经在 Handle 里durably入库,这里所有 DB 错误
//     只记日志、绝不上抛 —— 上抛会让事件重投、finding 重复。关联失败顶多缺一条链边,
//     不影响告警与取证主链路。
//   - 串行化:chain.Correlator 非并发安全,chainKeys(关联器 Key -> DB uuid 映射)也
//     是共享可变态。消费者池是 N 个 goroutine,故整段「Observe + 落库」持 chainMu 独占,
//     把关联做成临界区。锁只护内存态与映射,DB 往返也在锁内(链集合规模小、写量低,
//     简单正确优先于并发度)。
//   - 身份归内存:哪些事件属于同一条链,始终由关联器判定;存储层只做无状态搬迁。合并
//     (一条新信号桥接两条旧链)时,先把新事件挂到存活链,再由 MergeChains 把被并链的
//     时间线迁入并整体重排 seq,最后刷新汇总。

import (
	"context"
	"strings"

	"github.com/sentineledr/center/internal/analysis/ai"
	"github.com/sentineledr/center/internal/analysis/chain"
	"github.com/sentineledr/center/internal/pipeline"
	"github.com/sentineledr/center/internal/storage"
)

// chainSink 是关联落库所需的最窄存储面:ChainWriter(建链/追加事件/刷新汇总)+
// ChainMerger(桥接合并的再挂靠)。*storage.Postgres 同时满足两者,故 worker 直接把
// 它作为 sink 传入;拆成接口便于用最小伪实现做单测,也与「按消费者切分接口」一致。
type chainSink interface {
	storage.ChainWriter
	storage.ChainMerger
}

// correlate 把一条已入库的 finding 缝进它的攻击链。全程 best-effort:任何 DB 错误只记
// 日志。整段持 chainMu,序列化关联器与 chainKeys 的访问(见文件头注释)。
//
// row 提供 org/server/标题/分数/严重度等已归一化字段;findingID 是刚入库的 finding uuid;
// verdict(可空)仅在明确判恶时提供 AI attack_type,用于把事件映射到更精确的 ATT&CK 战术;
// 未判恶或无判定时回退到采集器自带的 Event.Data["attack_type"](见 tacticFor / eventAttackType)。
func (p *Processor) correlate(ctx context.Context, rec pipeline.Record, row storage.FindingRow, findingID string, verdict *ai.Result) {
	if p.correlator == nil || p.chainSink == nil {
		return
	}
	defer func() {
		if recover() != nil {
			// 关联器或未来扩展 panic 不得破坏 finding 已落库后的 best-effort 契约。
			// recovered value 可能包含事件证据,绝不回显。
			p.log.Error("chain correlate: panic recovered", "server", row.ServerID, "finding", findingID)
		}
	}()

	// 事件时间优先用采集时刻,缺失回落到入库时刻(与 persistEvent 一致),保证窗口判定
	// 与时间线排序有稳定基准。
	occurred := rec.Event.Timestamp
	if occurred.IsZero() {
		occurred = rec.IngestedAt
	}

	attackType := ""
	if verdict != nil && verdict.Malicious {
		attackType = verdict.AttackType
	}

	// 时间线与 Findings 共享相同的逐行读侧预算；落库值与关联令牌均使用有界投影，
	// 合法 entity 原样保留（M4.513a）。TraceKey 已在 Handle 入口规范化。
	entities := boundedPersistEntities(rec.Event.Entities, chainEntityLimits)

	sig := chain.Signal{
		FindingID:  findingID,
		ServerID:   row.ServerID,
		SrcIP:      rec.Event.Entities["ip"],
		TraceKey:   rec.Event.TraceKey,
		Entities:   entities,
		Type:       rec.Event.Type,
		Tactic:     tacticFor(rec.Event.Type, attackType, eventAttackType(rec.Event.Data)),
		Title:      row.Title,
		Score:      row.Score,
		Severity:   row.Severity,
		OccurredAt: occurred,
	}

	p.chainMu.Lock()
	defer p.chainMu.Unlock()

	res := p.correlator.Observe(sig)

	// 定位/建链:res.Key 是本信号落入的(合并场景为存活)链。
	dbID, failed := p.ensureChain(ctx, row.OrgID, res)
	if failed {
		p.log.Warn("chain correlate: ensure chain failed", "server", row.ServerID, "key", res.Key)
		return
	}

	// 追加本步时间线。合并场景下 res.Seq 是重排后的临时序号,随后 MergeChains 会按
	// occurred_at 整体重排覆盖它,故此处直接用 res.Seq 无害。
	if failed := callAppendChainEvent(p.chainSink, ctx, storage.ChainEventRow{
		ChainID:     dbID,
		FindingID:   findingID,
		Seq:         res.Seq,
		OccurredAt:  occurred,
		Tactic:      sig.Tactic,
		Action:      chainAction(sig),
		Description: boundedPersistText(rec.Event.Message, storage.MaxChainDescriptionBytes),
		EntityAfter: sig.Entities,
	}); failed {
		p.log.Warn("chain correlate: append event failed", "chain", dbID, "finding", findingID)
		// 不 return:即便时间线这步没落上,仍尝试刷新汇总,让链头字段尽量跟上。
	}

	// 若本次并入把若干旧链桥接进存活链,做存储侧再挂靠(迁事件 + 重排 + 删空壳)。
	if len(res.Merged) > 0 {
		p.reconcileMerge(ctx, row.OrgID, dbID, res.Merged)
	}

	// 刷新链头汇总(标题/阶段/总分/严重度/最近活动)。TotalScore 单调不减,Stage 只进不退。
	if failed := callUpdateChainRollup(p.chainSink, ctx, row.OrgID, dbID, storage.ChainRollup{
		Title:      res.Title,
		Stage:      res.Stage,
		TotalScore: res.TotalScore,
		Severity:   res.Severity,
		LastAt:     res.LastAt,
	}); failed {
		p.log.Warn("chain correlate: rollup failed", "chain", dbID)
	}
}

// ensureChain 把关联器的内部 Key 解析成 DB chain uuid:映射已存在则复用;否则按 res 的
// 当前汇总建一条新链、登记映射后返回。调用方持 chainMu(读写 chainKeys 均在锁内)。
//
// 关联器与 chainKeys 都是进程内内存态、同生共死(worker 重启一起清零),故关联器发出的
// 每个 Key 必然是本进程内建的 —— 映射缺失即「该链尚未建」,无论 res.IsNew 与否都按需建链
// 兜底,避免把事件追加到不存在的 chain_id。
func (p *Processor) ensureChain(ctx context.Context, orgID string, res chain.Result) (string, bool) {
	if id, ok := p.chainKeys[res.Key]; ok {
		return id, false
	}
	id, failed := callCreateChain(p.chainSink, ctx, storage.ChainRow{
		OrgID:      orgID,
		ServerID:   res.ServerID,
		SrcIP:      res.SrcIP,
		Title:      res.Title,
		Stage:      res.Stage,
		TotalScore: res.TotalScore,
		Severity:   res.Severity,
		StartedAt:  res.StartedAt,
		LastAt:     res.LastAt,
	})
	if failed {
		return "", true
	}
	p.chainKeys[res.Key] = id
	return id, false
}

// reconcileMerge 把 mergedKeys(被并掉的旧链 Key)对应的 DB 链再挂靠到 survivorID。逐个把
// Key 解析成 DB uuid、从 chainKeys 摘除(其关联器状态已被删),再一次性 MergeChains 迁移 +
// 重排 + 删空壳。best-effort:错误只记日志。调用方持 chainMu。
//
// 映射缺失的 Key 跳过(理论上不该发生:被并链必是先前建过的);全部缺失则无事可做。
func (p *Processor) reconcileMerge(ctx context.Context, orgID, survivorID string, mergedKeys []string) {
	absorbed := make([]string, 0, len(mergedKeys))
	for _, k := range mergedKeys {
		if id, ok := p.chainKeys[k]; ok {
			absorbed = append(absorbed, id)
			delete(p.chainKeys, k)
		}
	}
	if len(absorbed) == 0 {
		return
	}
	if failed := callMergeChains(p.chainSink, ctx, orgID, survivorID, absorbed); failed {
		p.log.Warn("chain correlate: merge failed", "survivor", survivorID, "absorbed", absorbed)
	}
}

// 下列调用边界不返回 error/recovered value，只保留成功所需的最小结果。链存储是
// finding 提交后的 best-effort 扩展，任何实现缺陷都不应触发事件重投或泄漏正文。
func callCreateChain(sink chainSink, ctx context.Context, row storage.ChainRow) (id string, failed bool) {
	defer func() {
		if recover() != nil {
			id = ""
			failed = true
		}
	}()
	id, err := sink.CreateChain(ctx, row)
	return id, err != nil || id == ""
}

func callAppendChainEvent(sink chainSink, ctx context.Context, row storage.ChainEventRow) (failed bool) {
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	_, err := sink.AppendChainEvent(ctx, row)
	return err != nil
}

func callUpdateChainRollup(sink chainSink, ctx context.Context, orgID, chainID string, rollup storage.ChainRollup) (failed bool) {
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return sink.UpdateChainRollup(ctx, orgID, chainID, rollup) != nil
}

func callMergeChains(sink chainSink, ctx context.Context, orgID, survivorID string, absorbed []string) (failed bool) {
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	_, err := sink.MergeChains(ctx, orgID, survivorID, absorbed)
	return err != nil
}

// chainAction 为时间线一步取「动作」文案:优先信号标题,其次事件类型,兜底 "event"。
// attack_chain_events.action 为 NOT NULL,故必给非空值。
func chainAction(sig chain.Signal) string {
	switch {
	case sig.Title != "":
		return sig.Title
	case sig.Type != "":
		return sig.Type
	default:
		return "event"
	}
}

// tacticLookup 把「AI 攻击分类 / 采集事件类型」映射到 ATT&CK Enterprise 战术 slug,供
// 关联器算「链推进到的最靠后阶段」(见 chain.stageRank)。键覆盖两个来源的常见取值,取值
// 未命中则留空(空 tactic 不参与 stage 计算,不影响关联)。
var tacticLookup = map[string]string{
	// —— AI attack_type(更精确,优先查)——
	"webshell":             "persistence",
	"php_webshell":         "persistence",
	"backdoor":             "persistence",
	"reverse_shell":        "command_and_control",
	"bind_shell":           "command_and_control",
	"c2":                   "command_and_control",
	"sql_injection":        "initial_access",
	"rce":                  "execution",
	"command_injection":    "execution",
	"privilege_escalation": "privilege_escalation",
	"credential_theft":     "credential_access",
	"bruteforce":           "credential_access",
	"brute_force":          "credential_access",
	"miner":                "impact",
	"cryptominer":          "impact",
	"ransomware":           "impact",
	"data_exfiltration":    "exfiltration",
	"exfiltration":         "exfiltration",
	"defense_evasion":      "defense_evasion",
	"recon":                "reconnaissance",
	"scanning":             "reconnaissance",

	// —— 进程采集器规则 attack_type(M2.2;精确,AI 未判定时由事件 Data 提供)——
	// reverse_shell / cryptominer 已在上面的 AI attack_type 段登记,进程规则直接复用;
	// 其余五类是进程规则目录独有的分类,补全后进程事件才不会塌回粗粒度的 process=>execution。
	"web_rce":             "execution",
	"tmp_exec":            "execution",
	"suspicious_download": "command_and_control",
	"masquerade":          "defense_evasion",
	"fileless":            "defense_evasion",

	// —— 持久化采集器规则 attack_type(M2.5;精确,事件以 Type=integrity 落库,attack_type
	// 由 persist 采集器写进 Event.Data)。全部归到 ATT&CK Persistence:后门账户、ld.so.preload
	// 加载器 hook、cron/systemd 计划任务、rc.local/profile.d 启动项都是「重启/重登后仍在」的驻留手法。
	// "backdoor" 已在上面的 AI attack_type 段登记为 persistence,persist 的兜底类无需再列。
	"rogue_account":          "persistence",
	"empty_password_account": "persistence",
	"ld_preload":             "persistence",
	"cron_persistence":       "persistence",
	"systemd_persistence":    "persistence",
	"boot_persistence":       "persistence",
	"profile_persistence":    "persistence",

	// —— SSH authorized_keys / PAM 驻留采集器 attack_type(M2.9;精确,事件同以 Type=integrity
	// 落库,attack_type 由 sshkeys 采集器写进 Event.Data)。全部归到 ATT&CK Persistence —— 无论
	// 是 authorized_keys 里植入的公钥(T1098.004:免密登录后门,含 no-login 系统账户上的 key、
	// 伪装成 command= 的强制命令、以及 authorized_keys 文件权限被放宽以便他人追加)还是 /etc/pam.d
	// 里挂进来的流氓模块(T1556.003:pam_exec.so 外挂脚本、可写/临时路径加载的 .so、非常规模块名),
	// 都是「重启/重登后仍在」的凭据级驻留手法,与 persist 采集器的驻留类同性质。sshkeys 的兜底类
	// "backdoor" 已在上面的 AI attack_type 段登记为 persistence,无需再列。
	"ssh_authorized_keys":        "persistence",
	"ssh_authorized_keys_tamper": "persistence",
	"ssh_forced_command":         "persistence",
	"pam_module_backdoor":        "persistence",

	// —— 蜜罐采集器规则 attack_type(M3.6;精确,事件以 Type=honeypot 落库,attack_type 由
	// honeypot 采集器写进 Event.Data)。诱饵被触碰是「攻击者已在主机内、正上手翻找」的高置信
	// 信号,故各访问类均映射到中后段战术,让蜜罐命中真正推进 kill chain(而非塌成空 tactic):
	//   - read   诱饵是凭据/配置形态,读取即凭据窃取           => credential_access
	//   - write  篡改植入的诱饵(改内容/时间戳,常为反取证)     => defense_evasion
	//   - delete 删诱饵抹痕迹(Indicator Removal)             => defense_evasion
	//   - new    往受监控的蜜罐目录投放新文件(webshell/工具)  => persistence
	//   - tripwire 兜底:泛化的诱饵交互(攻击者发现了布放的诱饵) => discovery
	"honeypot_read":     "credential_access",
	"honeypot_write":    "defense_evasion",
	"honeypot_delete":   "defense_evasion",
	"honeypot_new":      "persistence",
	"honeypot_tripwire": "discovery",

	// —— 多站点隔离采集器 attack_type(M3.7a;精确,事件以 Type=vuln 落库,attack_type 由
	// siteguard 采集器写进 Event.Data)。只登记真正构成「跨租户越界」的隔离缺陷 —— 它们是
	// 一个站点被拿下后能横向摸到同机其它站点的实际路径,故推进 kill chain:
	//   - cross_site_symlink 一个站点树里的软链直指另一站点的 docroot(现成的跨租户读写通道) => lateral_movement
	//   - nested_docroot     一个站点根嵌套在另一个站点根内(外层站点天然可读写内层全部文件) => lateral_movement
	//   - world_writable_docroot  web 根人人可写(任意本地账户可投放 webshell 提权立足)      => privilege_escalation
	// 其余纯态势弱点(shared_docroot 共享根、docroot_owner_drift 属主漂移/无用户隔离、
	// site_isolation 泛化兜底)刻意不登记:它们与 vulnscan 的 "misconfig" 同性质 —— 缓慢变动的
	// 基线弱配置,本身不应单独推进某个链阶段(留空 tactic 即不参与 stage 计算,不影响关联)。
	"cross_site_symlink":     "lateral_movement",
	"nested_docroot":         "lateral_movement",
	"world_writable_docroot": "privilege_escalation",

	// —— 提权面基线采集器 attack_type(M3.9a;精确,事件以 Type=vuln 落库,attack_type 由
	// privesc 采集器写进 Event.Data)。这些精确类型全部是「本地已有立足点后抬升到 root」的真实提权
	// 途径,故一律映射到 ATT&CK Privilege Escalation,让命中真正推进 kill chain:
	//   - suid_unexpected      不在白名单内的 setuid-root 二进制(GTFOBins 式提权面)
	//   - sgid_unexpected      不在白名单内的 setgid 二进制(组权限越权面)
	//   - suid_suspicious_path setuid/setgid 落在可写/临时/web/家目录(攻击者自植的提权后门)
	//   - capability_escalation 文件带危险 Linux 能力(cap_setuid/cap_sys_admin/cap_dac_* 等,
	//                           免 setuid 位即可抬权)
	//   - sudo_privilege_escalation 非 root 主体可免密以 root 执行 ALL 或命令执行原语
	// privesc 的兜底类 priv_baseline(泛化的提权面基线,如缓慢变动的白名单外条目)刻意不登记:
	// 与 vulnscan/siteguard 的态势弱配置同性质,不单独推进链阶段(留空 tactic 不参与 stage 计算)。
	"suid_unexpected":           "privilege_escalation",
	"sgid_unexpected":           "privilege_escalation",
	"suid_suspicious_path":      "privilege_escalation",
	"capability_escalation":     "privilege_escalation",
	"sudo_privilege_escalation": "privilege_escalation",

	// —— 采集事件类型(AI 未判定时的回落)——
	"weblog":   "initial_access",
	"web":      "initial_access",
	"ssh":      "credential_access",
	"login":    "credential_access",
	"process":  "execution",
	"proc":     "execution",
	"file":     "persistence",
	"cron":     "persistence",
	"network":  "command_and_control",
	"net":      "command_and_control",
	"honeypot": "discovery", // 兜底:honeypot 事件缺 attack_type 时,泛化为「发现布放的诱饵」
}

// tacticFor 按精度从高到低尝试若干「攻击分类」来源(attackTypes,约定 AI 判定在前、
// 采集器自带 attack_type 在后),第一个命中 tacticLookup 的即为该信号的 ATT&CK 战术;
// 全部未命中再退到粗粒度的 eventType;再不济留空。键统一小写归一后查表(与关联器 norm
// 同一套「取值即身份」直觉)。空候选查表必不命中,天然被跳过,故调用方可放心传入空串。
func tacticFor(eventType string, attackTypes ...string) string {
	for _, at := range attackTypes {
		if t, ok := tacticLookup[normKey(at)]; ok {
			return t
		}
	}
	if t, ok := tacticLookup[normKey(eventType)]; ok {
		return t
	}
	return ""
}

// eventAttackType 取采集器写进事件明细的攻击分类:进程采集器(M2.2)的规则会把命中的
// attack_type(cryptominer/reverse_shell/web_rce/masquerade/tmp_exec/suspicious_download/
// fileless)放进 Event.Data["attack_type"]。它是 AI 未判定该事件时更精确的战术来源,补上
// 后进程事件不再塌回粗粒度的 process=>execution。仅接受字符串值,类型不符或缺失一律返回
// 空串(查表必不命中,安全跳过)。
func eventAttackType(data map[string]any) string {
	if v, ok := data["attack_type"].(string); ok {
		return v
	}
	return ""
}

// normKey 归一化查表键:小写 + 去首尾空白。空串直接返回(查表必不命中)。刻意本地实现,
// 不外借 chain 包的未导出 norm,保持包边界清晰。
func normKey(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}
