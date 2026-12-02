package chain

// 本文件收拢关联引擎里「纯函数」性质的分级/评分辅助:ATT&CK 战术(tactic)排序、
// 严重度排序、以及攻击链汇总风险分公式。把它们从有状态的 Correlator 里剥离出来,
// 一方面让 chain.go 专注于「窗口 + 共享实体 + 桥接合并」的关联骨架,另一方面这些
// 函数无副作用、无时钟依赖,可被单元测试逐点钉死行为(见 stage_test.go)。
//
// 与仓库其它包一致:仅依赖标准库,不引入任何 DB/时钟/随机源。

import "strings"

// tacticOrder 是 ATT&CK Enterprise 战术的推进顺序(杀伤链从侦察到影响)。序号即
// 「阶段越靠后越危险」的单调标尺:index 0 的 reconnaissance 记为 rank 1,末尾的
// impact 记为 rank 14。空 / 未知战术不在表内,stageRank 返回 0,排在所有已知阶段
// 之前,不会污染「取最靠后阶段」的比较。
//
// 之所以内置一张静态表而非查外部知识库:tactic slug 是稳定的枚举,离线内置既保证
// 确定性,也让本层零依赖、可在任何环境编译运行。
var tacticOrder = []string{
	"reconnaissance",
	"resource_development",
	"initial_access",
	"execution",
	"persistence",
	"privilege_escalation",
	"defense_evasion",
	"credential_access",
	"discovery",
	"lateral_movement",
	"collection",
	"command_and_control",
	"exfiltration",
	"impact",
}

// tacticRank 是 tacticOrder 的倒排:slug -> rank(1..len)。未登记的键取 map 零值
// 0,天然承担「未知/空 => 0」的语义,无需额外分支。
var tacticRank = func() map[string]int {
	m := make(map[string]int, len(tacticOrder))
	for i, t := range tacticOrder {
		m[t] = i + 1
	}
	return m
}()

// severityOrder 是严重度由低到高的规范序列。rank 1..5 与之一一对应,rank 0 表示
// 「未知/空」(低于 info),映射回空串。用它把成员里五花八门的大小写/空白归一到
// 一套规范值,避免链上出现 "High" / "high" / "HIGH" 三种写法。
var severityOrder = []string{"info", "low", "medium", "high", "critical"}

// norm 统一小写并去除首尾空白,是 tactic / severity 归一化的唯一入口。集中在此,
// 保证「判定共享、排序、计数」用的是同一套归一规则,不会因某处漏归一而产生
// "Execution" 与 "execution" 被当作两个阶段的偏差。
func norm(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// stageRank 返回某 ATT&CK 战术的阶段序号;未知或空战术返回 0。这是「取链上最靠后
// 阶段」比较的基元:序号越大代表攻击推进得越深。
func stageRank(tactic string) int { return tacticRank[norm(tactic)] }

// severityRank 把严重度字符串映射为可比较序号(info<low<medium<high<critical),
// 未知/空返回 0。大小写与空白不敏感。
func severityRank(sev string) int {
	switch norm(sev) {
	case "info":
		return 1
	case "low":
		return 2
	case "medium":
		return 3
	case "high":
		return 4
	case "critical":
		return 5
	default:
		return 0
	}
}

// severityString 把 severityRank 的序号还原为规范严重度串;rank 0(或越界)还原为
// 空串,表示「链上没有任何已知严重度成员」。用规范值回写而非回显成员原串,确保
// 汇总后的 Severity 永远是 severityOrder 里的某个值或空串。
func severityString(rank int) string {
	if rank >= 1 && rank <= len(severityOrder) {
		return severityOrder[rank-1]
	}
	return ""
}

// totalScore 计算一条攻击链的汇总风险分,公式:
//
//	min(100, peak + 10*(distinctTactics-1))
//
// 其中 peak 是链内成员的最高单点风险分,distinctTactics 是链覆盖到的「不同 ATT&CK
// 战术阶段」数量。设计意图:
//   - 以 peak 为基:一条链至少和它最危险的一步一样危险(峰值严重度)。
//   - 每多覆盖一个不同战术阶段 +10:同一攻击横跨越多杀伤链阶段(侦察->落地->提权->
//     外泄……),说明它越完整、越可信,是「杀伤链广度」加成。
//   - 封顶 100:分数是 0..100 的风险刻度,不允许溢出。
//
// distinctTactics 的下界处理:当链上一个可识别战术都没有(distinctTactics==0)时,
// 广度加成记为 0 而非 -10 —— 否则公式会让「无战术标注」的链倒扣分,违背「单调不减」。
// distinctTactics==1 时加成也为 0(只覆盖一个阶段,无广度可言)。因此加成实为
// 10*max(0, distinctTactics-1)。
//
// 单调不减保证:成员只增不减,故 peak 与 distinctTactics 均单调不减,叠加封顶后
// totalScore 亦单调不减 —— 链只会越并越危险,不会因新证据反而降分。
func totalScore(peak, distinctTactics int) int {
	bonus := 0
	if distinctTactics > 1 {
		bonus = 10 * (distinctTactics - 1)
	}
	score := peak + bonus
	if score > 100 {
		score = 100
	}
	if score < 0 {
		score = 0
	}
	return score
}
