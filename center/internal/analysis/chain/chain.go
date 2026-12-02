// Package chain 是 M2「攻击链重建」里程碑的关联引擎层:一个纯内存、纯标准库、
// 完全确定性的滑动窗口关联器。它把上游归一化后的检测信号(Signal —— 一条 finding
// 的快照)按「主机隔离 + 共享实体 + 事件时间窗口」缝合成攻击链(Chain);当一条新
// 信号同时触达多条既有链(把原本独立的两段活动桥接起来)时,按 union-find 语义把
// 它们合并为一条,成员归并重排、汇总重算。
//
// 设计原则(与 storage/assets.go 的「零外部依赖」一脉相承):
//   - 不碰数据库 / 网络 / 墙钟:窗口判定一律基于 Signal.OccurredAt(事件时间),
//     而非 time.Now,从而对日志回放、乱序重放与单元测试都完全可复现。链的内部标识
//     Key 由自增计数器生成("chain-1"、"chain-2"……),不引入随机数 / 时间戳,保证
//     确定性与稳定性;调用方据此把内部 Key 映射到数据库里的 chain id。
//   - 非并发安全:关联器被设计为由单个 worker 串行驱动(与 pipeline 的单消费者模型
//     一致),内部不加锁;并发扩展交由调用侧的按主机 / 分片策略解决,把锁开销挡在
//     热路径之外。
//   - 有状态但可快照:内部保存全部活跃链;Chains() 以确定性顺序返回只读快照,供
//     API / 巡检 / 测试使用。本层不做持久化与过期淘汰(留给调用方按 DB 生命周期
//     管理),只负责在内存里把信号关联成链。
package chain

import (
	"sort"
	"strconv"
	"time"
)

// DefaultWindow 是默认关联窗口:相邻证据的事件时间间隔在此之内才认为属于同一波
// 活动。30 分钟兼顾「同一攻击的多步动作通常相隔不久」与「避免把数小时后的无关事件
// 误缝进来」。window<=0 时 New 回落到本值。
const DefaultWindow = 30 * time.Minute

// Signal 是一条已归一化的检测信号(一个 finding),喂给关联器。
type Signal struct {
	FindingID  string            // 关联的 finding uuid(可空)
	ServerID   string            // 归属服务器(链按服务器隔离:一条攻击链只在一台主机上)
	SrcIP      string            // 攻击源 IP(可空)
	TraceKey   string            // 溯源缝合键(ip/session/inode/pid 谱系,可空)
	Entities   map[string]string // {file,user,session,url,pid,...}
	Type       string            // 事件类型(webshell/ssh/process/...)
	Tactic     string            // ATT&CK tactic slug(见 stageRank;可空)
	Title      string            // 人类可读标题
	Score      int               // 0..100 该信号风险分
	Severity   string            // info/low/medium/high/critical
	OccurredAt time.Time         // 事件发生时间(用它做窗口判定 —— 事件时间,非墙钟)
}

// Member 是某条链里的一步(已并入的信号快照 + 分配的序号)。
type Member struct {
	Seq    int
	Signal Signal
}

// Chain 是关联器内存里的一条攻击链快照。
type Chain struct {
	Key        string    // 关联器内部稳定标识(供调用方映射到 DB chain id)
	ServerID   string    //
	SrcIP      string    // 代表性源 IP(首个非空)
	Title      string    // 代表性标题(取风险最高成员)
	Stage      string    // 当前推进到的最靠后 ATT&CK tactic(见 stageRank)
	TotalScore int       // 汇总风险分(单调不减,见 totalScore)
	Severity   string    // 成员中的最高严重度
	StartedAt  time.Time // 最早成员 OccurredAt
	LastAt     time.Time // 最新成员 OccurredAt
	Members    []Member  // 按 Seq(=并入顺序)升序
}

// Result 是 Observe 的返回:告诉调用方这次信号落到哪条链、是不是新链、分配的序号,
// 以及并入后的汇总。
type Result struct {
	Key        string // 落入的链的 Key
	IsNew      bool   // 是否新建了链
	Seq        int    // 本信号在链内分配的序号
	Stage      string // 并入后链的 Stage
	TotalScore int    // 并入后链的 TotalScore
	Severity   string // 并入后链的 Severity
	Title      string // 并入后链的代表标题
	ServerID   string //
	SrcIP      string //
	StartedAt  time.Time
	LastAt     time.Time
	Merged     []string // 若本次并入把若干既有链桥接合并,列出被合并掉的旧 Key(其成员已迁入 Key)
}

// memberRec 是链内成员的内部表示。它比对外的 Member 多两样东西:
//   - arrival:全局单调递增的「到达序」(每次 Observe 分配一个),用作合并重排时
//     OccurredAt 相等的稳定平局键,以及「代表性 SrcIP / 标题」取「先到者」的依据。
//     跨链合并后,单条链内的 seq 会被重排,唯有 arrival 是全局唯一且不变的定序基准。
//   - seq:成员在其所属链内当前分配的序号(1 起)。
type memberRec struct {
	signal  Signal
	arrival uint64
	seq     int
}

// chainState 是一条攻击链的内部可变状态。对外投影为 Chain;字段用未导出小写名,
// 与只读快照的导出字段区分开,避免调用方误改内部状态。
//
// tokens 是本链当前拥有的「实体令牌」集合(维度\x00取值,见 signalTokens),用于:
//   - 快速判断新信号是否与本链共享实体(经由 Correlator.index 反查);
//   - 合并 / 迁移时把令牌在倒排索引里改挂到存活链名下。
type chainState struct {
	id         int    // 创建序(= Key 里的数字),合并时「id 最小者存活」
	key        string // "chain-<id>"
	serverID   string // 链所属主机(与成员 ServerID 一致)
	srcIP      string // 代表性源 IP(recompute 重算)
	title      string // 代表性标题(recompute 重算)
	stage      string // 最靠后 ATT&CK tactic(recompute 重算)
	totalScore int    // 汇总风险分(recompute 重算)
	severity   string // 最高严重度(recompute 重算)
	startedAt  time.Time
	lastAt     time.Time
	members    []memberRec
	tokens     map[string]struct{}
}

// Correlator 是有状态的滑动窗口关联器(非并发安全,由单 worker 串行驱动)。
type Correlator struct {
	window      time.Duration
	nextID      int    // 下一条新链的创建序(从 1 起)
	nextArrival uint64 // 下一条信号的全局到达序(从 1 起)

	// chains 是全部活跃链:Key -> 状态。供 Chains() 快照与合并时删除存活外的链。
	chains map[string]*chainState

	// index 是实体令牌的倒排:token -> (chainKey -> 链)。一个 token 可能同时挂在
	// 多条链上 —— 因为窗口过期后同一实体可以另起新链,两条窗口相隔的链会共享同一
	// token 却互不归并。因此候选收集后仍需按「同主机 + 在窗口内」二次过滤。
	index map[string]map[string]*chainState
}

// New 构造关联器。window<=0 回落到 DefaultWindow —— 一次误配不会把窗口塌成 0
// 而让每条信号都独立成链(等于关闭关联)。
func New(window time.Duration) *Correlator {
	if window <= 0 {
		window = DefaultWindow
	}
	return &Correlator{
		window:      window,
		nextID:      1,
		nextArrival: 1,
		chains:      make(map[string]*chainState),
		index:       make(map[string]map[string]*chainState),
	}
}

// entitySep 分隔实体「维度」与「取值」,用 NUL 避免与取值内容(路径/URL/用户名)
// 冲突,从而保证只有「同一维度且取值相等」才产生相同令牌 —— 不会出现 SrcIP 与
// Entities["file"] 恰好取值相同而被误判共享的跨维度串味。
const entitySep = "\x00"

// entityDims 是参与共享判定的 Entities 子键(有序,仅为令牌生成稳定)。契约规定的
// 关联实体维度为:TraceKey、SrcIP,以及 Entities 里的 file/session/user/url。
var entityDims = []string{"file", "session", "user", "url"}

// signalTokens 生成一条信号的全部实体令牌(维度\x00取值),空值维度跳过。两条信号
// 只要有任一令牌相同,即视为「在同一实体维度上取值相等且非空」=> 共享实体。
func signalTokens(s Signal) []string {
	toks := make([]string, 0, 2+len(entityDims))
	if s.TraceKey != "" {
		toks = append(toks, "trace"+entitySep+s.TraceKey)
	}
	if s.SrcIP != "" {
		toks = append(toks, "srcip"+entitySep+s.SrcIP)
	}
	for _, dim := range entityDims {
		if v := s.Entities[dim]; v != "" { // Entities 为 nil 时取零值空串,安全
			toks = append(toks, dim+entitySep+v)
		}
	}
	return toks
}

// Observe 并入一条信号并返回关联结果。窗口判定基于事件时间(Signal.OccurredAt)。
//
// 流程:
//  1. 收集候选链:经倒排索引取出与本信号共享任一实体、且同主机、且在活跃窗口内的
//     全部既有链(candidates 已按创建序 id 升序,确定)。
//  2. 无候选 => 新建一条链。
//  3. 恰一条候选 => 直接并入(seq = 并入顺序,追加在末尾)。
//  4. 多条候选 => 桥接合并(union-find):以 id 最小者为存活链,其余整体迁入并从
//     索引 / chains 删除;并入新信号后,对存活链全体成员按 OccurredAt 升序(平局按
//     全局到达序)重排并重新分配 seq。Result.Merged 列出被并掉的旧 Key。
func (c *Correlator) Observe(sig Signal) Result {
	arrival := c.nextArrival
	c.nextArrival++

	cands := c.candidates(sig)

	// —— 情形一:无候选,新建链 ——
	if len(cands) == 0 {
		ch := c.newChain(sig.ServerID)
		seq := c.addMember(ch, sig, arrival)
		ch.recompute()
		c.chains[ch.key] = ch
		return c.result(ch, true, seq, nil)
	}

	// —— 情形二 / 三:并入既有链,存活者取 id 最小者 ——
	survivor := cands[0]
	var merged []string

	// 把其余候选链(桥接对象)整体迁入存活链,并从倒排索引与 chains 中摘除。
	for _, o := range cands[1:] {
		for tok := range o.tokens {
			c.indexDel(tok, o)
		}
		survivor.members = append(survivor.members, o.members...)
		delete(c.chains, o.key)
		merged = append(merged, o.key)
	}

	// 追加本次新信号(seq 暂缺:合并场景稍后统一重排分配;单链场景随后补齐)。
	survivor.members = append(survivor.members, memberRec{signal: cloneSignal(sig), arrival: arrival})

	// 登记本次新信号的令牌;仅在确实发生桥接合并时,再把被迁入成员(others)的令牌
	// 改挂到存活链名下。存活链自身原有成员的令牌早已挂在其名下,故无须重扫 —— 旧实现
	// 每次并入都重扫全体成员(含存活链原有成员)是 O(n²) 冗余,在单一串行 worker 上
	// 会随链增长放大延迟。addTokens 幂等,且 others 的 tokens 等于其全体成员派生令牌
	// 之并集,故此处与「重扫全体」得到完全相同的令牌集合与倒排索引,纯属行为等价优化。
	c.addTokens(survivor, sig)
	for _, o := range cands[1:] {
		for i := range o.members {
			c.addTokens(survivor, o.members[i].signal)
		}
	}

	var newSeq int
	if len(merged) > 0 {
		// 发生桥接合并:全体成员按 OccurredAt 升序重排,平局按全局到达序 arrival
		// (在任一单链内 arrival 顺序即原 seq 顺序,故这忠实实现「稳定,平局按原
		// Seq」,且跨链也完全确定),随后重新分配 seq = 1..N。
		sort.SliceStable(survivor.members, func(i, j int) bool {
			a, b := survivor.members[i], survivor.members[j]
			if !a.signal.OccurredAt.Equal(b.signal.OccurredAt) {
				return a.signal.OccurredAt.Before(b.signal.OccurredAt)
			}
			return a.arrival < b.arrival
		})
		for i := range survivor.members {
			survivor.members[i].seq = i + 1
			if survivor.members[i].arrival == arrival {
				newSeq = survivor.members[i].seq
			}
		}
	} else {
		// 未合并的普通并入:按并入顺序取下一号,追加在末尾即可,不重排既有成员。
		newSeq = len(survivor.members)
		survivor.members[newSeq-1].seq = newSeq
	}

	survivor.recompute()
	return c.result(survivor, false, newSeq, merged)
}

// candidates 收集可与 sig 并入的既有链:经倒排索引取出共享任一实体的链,再按
// 「同主机 + 活跃窗口」过滤,最后按创建序 id 升序返回(确定,且便于取 id 最小者为
// 合并存活方)。返回空表示应新建链。
func (c *Correlator) candidates(sig Signal) []*chainState {
	seen := make(map[string]*chainState)
	for _, tok := range signalTokens(sig) {
		for k, ch := range c.index[tok] {
			seen[k] = ch // 去重:一条链可能因多个共享令牌被反查多次
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]*chainState, 0, len(seen))
	for _, ch := range seen {
		if ch.serverID == sig.ServerID && c.active(ch, sig.OccurredAt) {
			out = append(out, ch)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

// active 判定事件时间 at 是否落在链 ch 的活跃窗口内。
//
// 契约的主判据是「at 在 [lastAt, lastAt+window] 内」(信号大致按时间有序到达);为
// 对轻微乱序鲁棒,放宽为「at 落在 [startedAt-window, lastAt+window] 内即视为活跃」
// —— 这既覆盖主判据(该区间是其超集),也允许一条 OccurredAt 略早于 lastAt 的迟到
// 信号仍缝入本链。边界取闭区间:恰好间隔 == window 视为仍活跃。
func (c *Correlator) active(ch *chainState, at time.Time) bool {
	lo := ch.startedAt.Add(-c.window)
	hi := ch.lastAt.Add(c.window)
	return !at.Before(lo) && !at.After(hi)
}

// newChain 分配一条空链(仅占好 id / Key / 主机),成员与汇总由调用者补齐。
func (c *Correlator) newChain(serverID string) *chainState {
	id := c.nextID
	c.nextID++
	return &chainState{
		id:       id,
		key:      "chain-" + strconv.Itoa(id),
		serverID: serverID,
		tokens:   make(map[string]struct{}),
	}
}

// addMember 把信号作为新成员追加到链末尾并分配下一个 seq(仅用于新建链 / 单链
// 追加的确定顺序场景),同时登记其实体令牌。返回分配到的 seq。
func (c *Correlator) addMember(ch *chainState, sig Signal, arrival uint64) int {
	seq := len(ch.members) + 1
	ch.members = append(ch.members, memberRec{signal: cloneSignal(sig), arrival: arrival, seq: seq})
	c.addTokens(ch, sig)
	return seq
}

// addTokens 把 sig 的实体令牌并入链的 tokens 集并登记到倒排索引;已存在的令牌无
// 操作(幂等)。用于新成员并入,以及合并后把迁入成员的令牌改挂到存活链。
func (c *Correlator) addTokens(ch *chainState, sig Signal) {
	for _, tok := range signalTokens(sig) {
		if _, ok := ch.tokens[tok]; !ok {
			ch.tokens[tok] = struct{}{}
			c.indexAdd(tok, ch)
		}
	}
}

// indexAdd 在倒排索引里把链挂到 token 下。
func (c *Correlator) indexAdd(tok string, ch *chainState) {
	m := c.index[tok]
	if m == nil {
		m = make(map[string]*chainState)
		c.index[tok] = m
	}
	m[ch.key] = ch
}

// indexDel 从倒排索引里摘除某链在 token 下的挂载;桶空则删除桶,避免索引无限膨胀。
func (c *Correlator) indexDel(tok string, ch *chainState) {
	if m := c.index[tok]; m != nil {
		delete(m, ch.key)
		if len(m) == 0 {
			delete(c.index, tok)
		}
	}
}

// recompute 依据当前成员集重算链的全部汇总字段。所有汇总都是成员集合的纯函数,
// 因此无论是普通并入还是合并重排后,一次全量重算即可保持一致,无需增量维护。
//
// 各字段语义:
//   - severity:成员最高严重度(info<low<medium<high<critical);无已知严重度则空串。
//   - stage:成员中 stageRank 最大的 tactic slug(推进得最靠后的 ATT&CK 阶段);
//     全为未知/空则空串。因成员只增,stage 的 rank 单调不减 => 阶段只进不退。
//   - totalScore:见 totalScore 公式(峰值分 + 杀伤链广度加成,封顶 100,单调不减)。
//   - title:风险分最高成员的标题;并列取「先到者」(全局到达序最小)。
//   - srcIP:代表性源 IP —— 首个(按全局到达序)非空 SrcIP 的成员,合并重排后不漂移。
//   - startedAt/lastAt:成员 OccurredAt 的最早/最晚。
func (ch *chainState) recompute() {
	var peak int
	sevRank := 0
	stageR := 0
	stage := ""
	tactics := make(map[string]struct{})
	var started, last time.Time
	titleScore := -1
	var titleArrival uint64
	title := ""
	srcArrival := ^uint64(0) // uint64 最大值:任何真实到达序都比它小
	src := ""

	for i := range ch.members {
		m := &ch.members[i]
		s := m.signal

		if s.Score > peak {
			peak = s.Score
		}
		if r := severityRank(s.Severity); r > sevRank {
			sevRank = r
		}

		// 只有可识别的 ATT&CK 战术才计入「杀伤链广度」—— 与 stage 取同一集合(stageRank
		// 对未登记 slug 返回 0)。否则上游噪声/未登记的非空 tactic 串会虚增 distinct
		// tactics,让 totalScore 拿到本不该有的广度加成,却又因 stageRank 为 0 而不推进
		// Stage,造成「高分但 Stage 落后/为空」的自相矛盾。
		if r := stageRank(s.Tactic); r > 0 {
			t := norm(s.Tactic)
			tactics[t] = struct{}{}
			if r > stageR {
				stageR = r
				stage = t
			}
		}

		if i == 0 {
			started, last = s.OccurredAt, s.OccurredAt
		} else {
			if s.OccurredAt.Before(started) {
				started = s.OccurredAt
			}
			if s.OccurredAt.After(last) {
				last = s.OccurredAt
			}
		}

		// 代表标题:分最高者;分相同取先到者(到达序更小)。
		if s.Score > titleScore || (s.Score == titleScore && m.arrival < titleArrival) {
			titleScore = s.Score
			titleArrival = m.arrival
			title = s.Title
		}

		// 代表 SrcIP:首个(到达序最小)非空源 IP。
		if s.SrcIP != "" && m.arrival < srcArrival {
			srcArrival = m.arrival
			src = s.SrcIP
		}
	}

	ch.totalScore = totalScore(peak, len(tactics))
	ch.severity = severityString(sevRank)
	ch.stage = stage
	ch.title = title
	ch.srcIP = src
	ch.startedAt = started
	ch.lastAt = last
}

// result 从存活链投影出 Observe 的返回。
func (c *Correlator) result(ch *chainState, isNew bool, seq int, merged []string) Result {
	return Result{
		Key:        ch.key,
		IsNew:      isNew,
		Seq:        seq,
		Stage:      ch.stage,
		TotalScore: ch.totalScore,
		Severity:   ch.severity,
		Title:      ch.title,
		ServerID:   ch.serverID,
		SrcIP:      ch.srcIP,
		StartedAt:  ch.startedAt,
		LastAt:     ch.lastAt,
		Merged:     merged,
	}
}

// Chains 返回当前所有链的快照(确定性顺序:按 StartedAt 再按 Key)。供 API/测试/巡检。
//
// 返回的是深拷贝:每个成员的 Signal.Entities map 都被复制,调用方随意读写快照都不会
// 触及关联器内部状态(内部同样在并入时对 Entities 做过防御性拷贝,双向隔离)。
func (c *Correlator) Chains() []Chain {
	out := make([]Chain, 0, len(c.chains))
	for _, ch := range c.chains {
		members := make([]Member, len(ch.members))
		for i := range ch.members {
			members[i] = Member{
				Seq:    ch.members[i].seq,
				Signal: cloneSignal(ch.members[i].signal),
			}
		}
		// 成员本应已按 seq 升序(内部不变量);此处防御性再排一次,确保对外契约
		// 「Members 按 Seq 升序」不受任何未来改动影响。
		sort.SliceStable(members, func(i, j int) bool { return members[i].Seq < members[j].Seq })

		out = append(out, Chain{
			Key:        ch.key,
			ServerID:   ch.serverID,
			SrcIP:      ch.srcIP,
			Title:      ch.title,
			Stage:      ch.stage,
			TotalScore: ch.totalScore,
			Severity:   ch.severity,
			StartedAt:  ch.startedAt,
			LastAt:     ch.lastAt,
			Members:    members,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.Before(out[j].StartedAt)
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// cloneSignal 深拷贝信号中唯一的引用类型字段 Entities,其余为值类型直接复制。用于:
//   - 并入时把外部传入的信号隔离进内部状态(调用方事后改 map 不会污染链);
//   - 快照时把内部状态隔离给外部(调用方改快照不会污染链)。
func cloneSignal(s Signal) Signal {
	if s.Entities != nil {
		m := make(map[string]string, len(s.Entities))
		for k, v := range s.Entities {
			m[k] = v
		}
		s.Entities = m
	}
	return s
}
