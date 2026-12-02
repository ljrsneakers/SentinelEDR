package scan

import (
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/sentineledr/center/internal/model"
	"github.com/sentineledr/center/internal/storage"
)

// siteCensusCategory is the siteguard collector's inventory-finding category
// (agent-side catInventory). The one-shot inventory event carries the full site
// census under Data["site_records"]; every other siteguard event is a weakness.
// Kept as a literal (not an import) because the agent is a separate Go module.
const siteCensusCategory = "inventory"

// srRoot is one (site_id, doc_root) pair the resolver matches file paths against.
type srRoot struct {
	siteID  string
	docRoot string // POSIX-cleaned, no trailing slash (except "/")
	domain  string
}

type siteStamp struct {
	siteID string
	kind   storage.EventSiteMatchKind
	value  string
}

// siteResolver maps a file path to the id of the site whose document root is the
// longest prefix of that path, per server. It is the center-side complement of
// the agent's siteguard census: once a server's roots are loaded, any event or
// finding whose file lies under a known doc_root is attributed to that tenant.
//
// Concurrency-safe: the consumer pool runs many Handle goroutines, so Resolve
// (RLock) and Set (Lock) are guarded by an RWMutex. Resolve does no allocation
// and no I/O — loading roots from the store is the processor's job; this type is
// a pure, replaceable in-memory index so it stays trivially unit-testable.
type siteResolver struct {
	mu    sync.RWMutex
	roots map[string][]srRoot // serverID -> roots, longest doc_root first
}

// newSiteResolver returns an empty resolver.
func newSiteResolver() *siteResolver {
	return &siteResolver{roots: make(map[string][]srRoot)}
}

// Set replaces a server's root table. Roots are POSIX-cleaned, de-duplicated by
// doc_root (first wins) and sorted longest-first so Resolve's first hit is the
// longest (most specific) match. Entries with an empty id or root are dropped; an
// empty result removes the server's entry entirely.
func (r *siteResolver) Set(serverID string, roots []srRoot) {
	cleaned := make([]srRoot, 0, len(roots))
	seen := make(map[string]bool, len(roots))
	for _, rt := range roots {
		dr := path.Clean(strings.TrimSpace(rt.docRoot))
		if rt.siteID == "" || dr == "" || dr == "." || seen[dr] {
			continue
		}
		seen[dr] = true
		cleaned = append(cleaned, srRoot{
			siteID:  rt.siteID,
			docRoot: dr,
			domain:  strings.ToLower(strings.TrimSpace(rt.domain)),
		})
	}
	sort.Slice(cleaned, func(i, j int) bool {
		if len(cleaned[i].docRoot) != len(cleaned[j].docRoot) {
			return len(cleaned[i].docRoot) > len(cleaned[j].docRoot)
		}
		return cleaned[i].docRoot < cleaned[j].docRoot
	})
	r.mu.Lock()
	if len(cleaned) == 0 {
		delete(r.roots, serverID)
	} else {
		r.roots[serverID] = cleaned
	}
	r.mu.Unlock()
}

// Resolve returns the site id whose doc_root is the longest prefix of filePath on
// serverID, or "" when the server is unknown or no root contains the path. The
// match is boundary-aware: a doc_root of /www/a never matches /www/ab.
func (r *siteResolver) Resolve(serverID, filePath string) string {
	return r.ResolveStamp(serverID, filePath).siteID
}

// ResolveStamp 除 SiteID 外冻结实际命中的 doc_root，供 Event 首次落库时在同一
// Site 行锁下重验。它不返回原始文件路径，避免把事件自由文本扩大到持久层边界。
func (r *siteResolver) ResolveStamp(serverID, filePath string) siteStamp {
	filePath = strings.TrimSpace(filePath)
	if filePath == "" {
		return siteStamp{}
	}
	cp := path.Clean(filePath)
	r.mu.RLock()
	roots := r.roots[serverID]
	r.mu.RUnlock()
	for _, rt := range roots { // longest-first: first containing root wins
		if srWithin(rt.docRoot, cp) {
			return siteStamp{siteID: rt.siteID, kind: storage.EventSiteMatchPath, value: rt.docRoot}
		}
	}
	return siteStamp{}
}

// ResolveReference 把 Agent 提供的 canonical UUID 或域名引用解析为该服务器清册内的
// canonical SiteID。域名只有唯一命中时才成立，重复域名失败关闭，绝不任意挑选站点。
func (r *siteResolver) ResolveReference(serverID, reference string) string {
	return r.ResolveReferenceStamp(serverID, reference).siteID
}

// ResolveReferenceStamp 区分显式 Site UUID 与域名匹配。UUID 本身就是稳定身份
// 证明；域名则冻结 resolver 使用的规范小写值，首次写入时必须与当前行重新一致。
func (r *siteResolver) ResolveReferenceStamp(serverID, reference string) siteStamp {
	reference = strings.TrimSpace(reference)
	if reference == "" {
		return siteStamp{}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, root := range r.roots[serverID] {
		if strings.EqualFold(root.siteID, reference) {
			return siteStamp{siteID: root.siteID, kind: storage.EventSiteMatchID}
		}
	}
	domain := strings.ToLower(reference)
	matched := ""
	for _, root := range r.roots[serverID] {
		if root.domain != domain {
			continue
		}
		if matched != "" && matched != root.siteID {
			return siteStamp{}
		}
		matched = root.siteID
	}
	if matched == "" {
		return siteStamp{}
	}
	return siteStamp{siteID: matched, kind: storage.EventSiteMatchDomain, value: domain}
}

// srWithin reports whether target is root itself or nested inside it. Both must be
// POSIX-cleaned already (Set cleans roots, Resolve cleans the target). The trailing
// separator makes the prefix test boundary-aware so a sibling sharing a textual
// prefix (/www/ab vs root /www/a) is not a false match.
func srWithin(root, target string) bool {
	if root == target {
		return true
	}
	sep := root
	if !strings.HasSuffix(sep, "/") {
		sep += "/"
	}
	return strings.HasPrefix(target, sep)
}

// parseSiteCensus extracts a hosted-site census from a siteguard inventory event.
// It returns (records, true) only for the inventory event (Data["category"] ==
// "inventory") that carries a "site_records" array; every other event yields
// (nil, false). Each record with a non-empty doc_root becomes a SiteInput; a
// replacement snapshot 必须整批有效：任一非对象、字段类型错误、空/非法 doc_root、
// 超量或超预算值都使本次清册 no-op，禁止跳过坏项后软删除被省略的合法站点。
func parseSiteCensus(e model.Event) ([]storage.SiteInput, bool) {
	if len(e.Data) == 0 {
		return nil, false
	}
	if cat, _ := e.Data["category"].(string); cat != siteCensusCategory {
		return nil, false
	}
	raw, ok := e.Data["site_records"].([]any)
	if !ok || len(raw) > storage.MaxSiteCensusRecords {
		return nil, false
	}
	out := make([]storage.SiteInput, 0, len(raw))
	for _, item := range raw {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, false
		}
		docRoot, ok := srCensusString(m, "doc_root", true)
		if !ok {
			return nil, false
		}
		domain, ok := srCensusString(m, "domain", false)
		if !ok {
			return nil, false
		}
		systemUser, ok := srCensusString(m, "system_user", false)
		if !ok {
			return nil, false
		}
		cms, ok := srCensusString(m, "cms", false)
		if !ok {
			return nil, false
		}
		phpVersion, ok := srCensusString(m, "php_version", false)
		if !ok {
			return nil, false
		}
		out = append(out, storage.SiteInput{
			Domain:     domain,
			DocRoot:    docRoot,
			SystemUser: systemUser,
			CMS:        cms,
			PHPVersion: phpVersion,
		})
	}
	frozen, err := storage.NormalizeAndValidateSiteCensus(out)
	if err != nil {
		return nil, false
	}
	return frozen, true
}

// srCensusString 只接受 JSON string。可选字段缺失时为空；显式 null 或其它类型
// 是快照损坏，不能与“缺失”混同后继续应用部分 replacement。
func srCensusString(values map[string]any, key string, required bool) (string, bool) {
	value, exists := values[key]
	if !exists {
		return "", !required
	}
	text, ok := value.(string)
	if !ok {
		return "", false
	}
	return text, true
}

// srRootsFromStorage adapts the storage projection to the resolver's internal
// pair type.
func srRootsFromStorage(in []storage.SiteRoot) []srRoot {
	out := make([]srRoot, 0, len(in))
	for _, r := range in {
		out = append(out, srRoot{siteID: r.SiteID, docRoot: r.DocRoot, domain: r.Domain})
	}
	return out
}
