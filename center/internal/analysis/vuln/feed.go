// Package vuln 从运维挂载的本地 OSV JSON 数据目录构建只读索引，并把 Agent 上报的
// 软件包快照转换为持久化漏洞事实。该包不包含任何网络客户端，主机软件清单不会离开
// 自管 Center。
package vuln

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

const (
	maxFeedFiles              = 100_000
	maxFeedFileBytes          = 8 << 20
	maxFeedTotalBytes         = 512 << 20
	maxFeedJSONDepth          = 64
	maxFeedFileJSONCost       = 32 << 20
	maxFeedTotalJSONCost      = 512 << 20
	feedJSONContainerCost     = 256
	feedJSONMemberCost        = 128
	feedJSONArrayElementCost  = 32
	feedJSONScalarCost        = 32
	maxDirectoryMatchWork     = 64 << 20
	maxDirectoryMatches       = 20_000
	matchPackageFixedCost     = 256
	matchCandidateFixedCost   = 512
	matchVersionMergeCost     = 128
	matchCollectionEntryCost  = 32
	matchMapEntryCost         = 128
	matchScalarCost           = 32
	maxInventoryPkgs          = 10_000
	maxPackageNameLen         = 256
	maxPackageVersion         = 512
	maxAdvisoryIDLen          = 256
	maxSummaryLen             = 1024
	maxAliases                = 32
	maxAliasLen               = 256
	maxPrimaryCVELen          = 128
	maxEcosystemLength        = 128
	maxCMSCoreComponents      = 256
	maxCMSExtensionComponents = 4096
	maxCMSComponentName       = 191
	maxInstanceKeyLen         = 1024
	maxComponentKind          = 32

	WordPressCoreEcosystem   = "SentinelEDR CMS:wordpress-core"
	WordPressPluginEcosystem = "SentinelEDR CMS:wordpress-plugin"
	WordPressThemeEcosystem  = "SentinelEDR CMS:wordpress-theme"
	EyouCMSCoreEcosystem     = "SentinelEDR CMS:eyoucms-core"
	EyouCMSWeappEcosystem    = "SentinelEDR CMS:eyoucms-weapp"
)

// Package 是 Center 匹配所需的最小包身份。
type Package struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Kind        string `json:"kind,omitempty"`
	InstanceKey string `json:"instance_key,omitempty"`
	SiteRoot    string `json:"site_root,omitempty"`
}

// Snapshot 是 Agent package_inventory 事件的受限投影。
type Snapshot struct {
	SchemaVersion int       `json:"schema_version"`
	AttackType    string    `json:"attack_type"`
	Ecosystem     string    `json:"ecosystem"`
	OSID          string    `json:"os_id"`
	OSVersion     string    `json:"os_version"`
	Packages      []Package `json:"packages"`
	Complete      bool      `json:"complete"`
}

// Match 是单台服务器当前命中的一条漏洞事实。
type Match struct {
	Source       string
	AdvisoryID   string
	CVE          string
	Component    string
	Version      string
	FixedVersion string
	Severity     string
	Summary      string
	Aliases      []string
	Kind         string
	InstanceKey  string
	SiteRoot     string
}

// Stats 描述最近一次成功加载的离线情报索引。
type Stats struct {
	Files              int
	Records            int
	Affected           int
	Ecosystems         int
	CompleteEcosystems int
}

type feedManifest struct {
	SchemaVersion      int      `json:"schema_version"`
	RecordCount        int      `json:"record_count"`
	CompleteEcosystems []string `json:"complete_ecosystems"`
}

type osvRecord struct {
	ID               string         `json:"id"`
	Summary          string         `json:"summary"`
	Aliases          []string       `json:"aliases"`
	Severity         []osvSeverity  `json:"severity"`
	DatabaseSpecific map[string]any `json:"database_specific"`
	Affected         []osvAffected  `json:"affected"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvAffected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Ranges            []osvRange     `json:"ranges"`
	Versions          []string       `json:"versions"`
	Severity          []osvSeverity  `json:"severity"`
	DatabaseSpecific  map[string]any `json:"database_specific"`
	EcosystemSpecific map[string]any `json:"ecosystem_specific"`
}

type osvRange struct {
	Type   string     `json:"type"`
	Events []osvEvent `json:"events"`
}

type osvEvent struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
	Limit        string `json:"limit"`
}

type indexedAffected struct {
	record    osvRecord
	affected  []osvAffected
	matchWork uint64
}

type feedIndex struct {
	byPackage          map[string][]indexedAffected
	matchWorkByPackage map[string]uint64
	ecosystems         map[string]struct{}
	completeEcosystem  map[string]struct{}
	stats              Stats
}

type installedVersionMatch struct {
	match                 Match
	candidate             *indexedAffected
	newestAffectedVersion string
	fixedConflict         bool
}

// Directory 持有可原子热替换的本地 OSV 索引。Reload 失败时保留最后一份成功索引。
type Directory struct {
	path string
	idx  atomic.Pointer[feedIndex]
}

// NewDirectory 创建并立即加载目录。空路径会返回错误，避免误以为情报已启用。
func NewDirectory(path string) (*Directory, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("vuln feed: directory is empty")
	}
	d := &Directory{path: path}
	if _, err := d.Reload(); err != nil {
		return nil, err
	}
	return d, nil
}

// Reload 完整构建新索引后再原子发布；任何坏文件或越界都会拒绝整次刷新。
func (d *Directory) Reload() (Stats, error) {
	idx, err := loadDirectory(d.path)
	if err != nil {
		return Stats{}, err
	}
	d.idx.Store(idx)
	return idx.stats, nil
}

// Stats 返回当前已发布索引的统计信息。
func (d *Directory) Stats() Stats {
	idx := d.idx.Load()
	if idx == nil {
		return Stats{}
	}
	return idx.stats
}

// Match 匹配一份快照。covered 只有在 manifest.json 明确声明该 ecosystem 完整、
// 且声明的记录总数校验通过时才为 true；未覆盖时仍可返回正向命中，但调用方不得
// 据此批量标记旧事实为已修复。
func (d *Directory) Match(snapshot Snapshot) (matches []Match, covered bool) {
	return d.matchWithLimits(snapshot, maxDirectoryMatchWork, maxDirectoryMatches)
}

// matchWithLimits 在任何结果集合分配前证明整份快照的最坏匹配成本。预算是固定工作
// 单位，不是墙钟承诺；它同时计算重复包名带来的 candidate 乘法与候选内部的动态
// versions/ranges/events/aliases/severity 扫描。测试可注入更小预算验证精确边界。
func (d *Directory) matchWithLimits(snapshot Snapshot, workBudget uint64, maxMatches int) (matches []Match, covered bool) {
	idx := d.idx.Load()
	if idx == nil {
		return nil, false
	}
	if _, ok := idx.ecosystems[snapshot.Ecosystem]; !ok {
		return nil, false
	}
	if _, ok := directoryMatchWork(idx, snapshot, workBudget); !ok || maxMatches < 0 {
		return nil, false
	}
	_, covered = idx.completeEcosystem[snapshot.Ecosystem]
	aggregated := make([]installedVersionMatch, 0)
	byFact := make(map[string]int)
	for _, pkg := range snapshot.Packages {
		candidates := idx.byPackage[indexKey(snapshot.Ecosystem, pkg.Name)]
		for candidateIndex := range candidates {
			candidate := &candidates[candidateIndex]
			isAffected, fixed, severity := matchAffectedGroup(snapshot.Ecosystem, pkg.Version, candidate.record, candidate.affected)
			if !isAffected {
				continue
			}
			key := candidate.record.ID + "\x00" + pkg.Name + "\x00" + pkg.InstanceKey
			if aggregateIndex, exists := byFact[key]; exists {
				aggregate := &aggregated[aggregateIndex]
				// 无 manifest 的兼容 feed 仍可能含重复 advisory ID；稳定事实继续
				// 只采用最先索引的 record，但同一 record 对同名多安装版本必须合并。
				if aggregate.candidate != candidate {
					continue
				}
				mergeInstalledVersionMatch(snapshot.Ecosystem, aggregate, pkg, fixed, severity)
				continue
			}
			if len(aggregated) >= maxMatches {
				// 不能把前缀当作正向增量事实返回；调用方会持久化非空前缀，
				// 因此任何输出越界都必须同时撤销 matches 与 covered。
				return nil, false
			}
			aliases := boundedAliases(candidate.record.Aliases)
			byFact[key] = len(aggregated)
			aggregated = append(aggregated, installedVersionMatch{candidate: candidate, newestAffectedVersion: pkg.Version, match: Match{
				Source:       "osv",
				AdvisoryID:   candidate.record.ID,
				CVE:          primaryCVE(candidate.record.ID, aliases),
				Component:    pkg.Name,
				Version:      pkg.Version,
				FixedVersion: fixed,
				Severity:     severity,
				Summary:      truncate(candidate.record.Summary, maxSummaryLen),
				Aliases:      aliases,
				Kind:         pkg.Kind,
				InstanceKey:  pkg.InstanceKey,
				SiteRoot:     pkg.SiteRoot,
			}})
		}
	}
	matches = make([]Match, len(aggregated))
	for i := range aggregated {
		finalizeInstalledVersionMatch(snapshot.Ecosystem, &aggregated[i])
		matches[i] = aggregated[i].match
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].Severity != matches[j].Severity {
			return severityRank(matches[i].Severity) > severityRank(matches[j].Severity)
		}
		if matches[i].Component != matches[j].Component {
			return matches[i].Component < matches[j].Component
		}
		if matches[i].AdvisoryID != matches[j].AdvisoryID {
			return matches[i].AdvisoryID < matches[j].AdvisoryID
		}
		return matches[i].InstanceKey < matches[j].InstanceKey
	})
	return matches, covered
}

// mergeInstalledVersionMatch 把同一持久事实身份下的多个已安装版本折叠为一条。
// 事实表的唯一键有意不含 version；若在这里逐版本输出，Processor/Store 只会
// 整批拒绝。严重度取所有实际命中版本的最高值；代表版本在最高严重度集合内
// 取生态比较器下最旧者，未知比较器只承诺字节序稳定。修复候选已经分别通过
// affected 完整联集复验，再取最晚候选；未知比较器出现冲突时保守留空。
func mergeInstalledVersionMatch(ecosystem string, aggregate *installedVersionMatch, pkg Package, fixed, severity string) {
	compare, comparable := ecosystemComparator(ecosystem)
	if comparable {
		relation := compare(pkg.Version, aggregate.newestAffectedVersion)
		if relation > 0 || (relation == 0 && pkg.Version < aggregate.newestAffectedVersion) {
			aggregate.newestAffectedVersion = pkg.Version
		}
	}
	currentSeverity := severityRank(aggregate.match.Severity)
	nextSeverity := severityRank(severity)
	if nextSeverity > currentSeverity || (nextSeverity == currentSeverity &&
		preferRepresentativeVersion(pkg.Version, aggregate.match.Version, compare, comparable)) {
		aggregate.match.Version = pkg.Version
		aggregate.match.Severity = severity
		aggregate.match.Kind = pkg.Kind
		aggregate.match.InstanceKey = pkg.InstanceKey
		aggregate.match.SiteRoot = pkg.SiteRoot
	}

	if fixed == "" || aggregate.fixedConflict {
		return
	}
	if aggregate.match.FixedVersion == "" {
		aggregate.match.FixedVersion = fixed
		return
	}
	if !comparable {
		if fixed != aggregate.match.FixedVersion {
			aggregate.match.FixedVersion = ""
			aggregate.fixedConflict = true
		}
		return
	}
	relation := compare(fixed, aggregate.match.FixedVersion)
	if relation > 0 || (relation == 0 && fixed < aggregate.match.FixedVersion) {
		aggregate.match.FixedVersion = fixed
	}
}

func finalizeInstalledVersionMatch(ecosystem string, aggregate *installedVersionMatch) {
	compare, comparable := ecosystemComparator(ecosystem)
	if !comparable || aggregate.match.FixedVersion == "" {
		return
	}
	// 退出 advisory applicability 联集仍不足以证明修复了所有已安装版本：
	// 一个低版本的候选可能只是把同机更高版本降级。候选必须严格晚于实际
	// 命中的最高安装版本；不能证明时保守清空建议，但正向事实仍保留。
	if compare(aggregate.match.FixedVersion, aggregate.newestAffectedVersion) <= 0 {
		aggregate.match.FixedVersion = ""
	}
}

func preferRepresentativeVersion(candidate, current string, compare versionCompare, comparable bool) bool {
	if !comparable {
		return candidate < current
	}
	relation := compare(candidate, current)
	return relation < 0 || (relation == 0 && candidate < current)
}

// directoryMatchWork 只读取加载期冻结的聚合权重，运行成本与快照包数成正比。
// 同名不同版本包会重复计入同一个 fanout，防止加载期单 key 上限被请求侧乘法绕过。
func directoryMatchWork(idx *feedIndex, snapshot Snapshot, budget uint64) (uint64, bool) {
	var used uint64
	for _, pkg := range snapshot.Packages {
		// 除既有 applicability 扫描外，同一稳定事实的多安装版本还会比较
		// representative/newest/fixed。按最多四拍双边字符串扫描预授权，
		// 不能让聚合语义把 M4.210a 的全有或全无预算变成漏计。
		packageWork := uint64(matchPackageFixedCost * 3)
		addMatchWork(&packageWork, multiplyMatchWork(matchStringsWork(
			snapshot.Ecosystem, pkg.Name, pkg.Version, pkg.Kind, pkg.InstanceKey, pkg.SiteRoot,
		), 8))
		if !consumeMatchWork(&used, budget, packageWork) {
			return used, false
		}
		if !consumeMatchWork(&used, budget, idx.matchWorkByPackage[indexKey(snapshot.Ecosystem, pkg.Name)]) {
			return used, false
		}
	}
	return used, true
}

// ParseSnapshot 只识别 package_inventory 事件，并对数量与字段长度做第二道信任边界校验。
func ParseSnapshot(data map[string]any) (Snapshot, bool, error) {
	attackType, _ := data["attack_type"].(string)
	if attackType != "package_inventory" {
		return Snapshot{}, false, nil
	}
	b, err := json.Marshal(data)
	if err != nil {
		return Snapshot{}, true, fmt.Errorf("vuln inventory: encode: %w", err)
	}
	var snapshot Snapshot
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&snapshot); err != nil {
		return Snapshot{}, true, fmt.Errorf("vuln inventory: decode: %w", err)
	}
	if snapshot.SchemaVersion != 1 {
		return Snapshot{}, true, fmt.Errorf("vuln inventory: unsupported schema version %d", snapshot.SchemaVersion)
	}
	snapshot.Ecosystem = strings.TrimSpace(snapshot.Ecosystem)
	if !validPublicEcosystemIdentity(snapshot.Ecosystem) {
		return Snapshot{}, true, errors.New("vuln inventory: invalid ecosystem")
	}
	if len(snapshot.Packages) > maxInventoryPkgs {
		return Snapshot{}, true, fmt.Errorf("vuln inventory: package count %d exceeds %d", len(snapshot.Packages), maxInventoryPkgs)
	}
	unique := make(map[string]Package, len(snapshot.Packages))
	for _, pkg := range snapshot.Packages {
		pkg.Name = strings.TrimSpace(pkg.Name)
		pkg.Version = strings.TrimSpace(pkg.Version)
		if !validSnapshotPackageIdentity(snapshot.Ecosystem, pkg.Name) ||
			!validSnapshotVersion(snapshot.Ecosystem, pkg.Version) {
			return Snapshot{}, true, errors.New("vuln inventory: invalid package identity")
		}
		if pkg.Kind != "" || pkg.InstanceKey != "" || pkg.SiteRoot != "" {
			return Snapshot{}, true, errors.New("vuln inventory: system package contains CMS identity")
		}
		unique[pkg.Name+"\x00"+pkg.Version] = pkg
	}
	snapshot.Packages = snapshot.Packages[:0]
	for _, pkg := range unique {
		snapshot.Packages = append(snapshot.Packages, pkg)
	}
	sort.Slice(snapshot.Packages, func(i, j int) bool {
		if snapshot.Packages[i].Name == snapshot.Packages[j].Name {
			return snapshot.Packages[i].Version < snapshot.Packages[j].Version
		}
		return snapshot.Packages[i].Name < snapshot.Packages[j].Name
	})
	return snapshot, true, nil
}

// ParseCMSSnapshot 只识别 cms_inventory 事件。CMS 私有 ecosystem 仅使用显式
// affected.versions，Center 不猜核心、插件或主题的第三方版本排序。
func ParseCMSSnapshot(data map[string]any) (Snapshot, bool, error) {
	attackType, _ := data["attack_type"].(string)
	if attackType != "cms_inventory" {
		return Snapshot{}, false, nil
	}
	b, err := json.Marshal(data)
	if err != nil {
		return Snapshot{}, true, fmt.Errorf("vuln CMS inventory: encode: %w", err)
	}
	var wire struct {
		SchemaVersion int       `json:"schema_version"`
		Ecosystem     string    `json:"ecosystem"`
		Components    []Package `json:"components"`
		Complete      bool      `json:"complete"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&wire); err != nil {
		return Snapshot{}, true, fmt.Errorf("vuln CMS inventory: decode: %w", err)
	}
	if wire.SchemaVersion != 1 {
		return Snapshot{}, true, fmt.Errorf("vuln CMS inventory: unsupported schema version %d", wire.SchemaVersion)
	}
	wire.Ecosystem = strings.TrimSpace(wire.Ecosystem)
	expectedName := ""
	expectedKind := ""
	maxComponents := maxCMSCoreComponents
	switch wire.Ecosystem {
	case WordPressCoreEcosystem:
		expectedName = "wordpress"
		expectedKind = "core"
	case WordPressPluginEcosystem:
		expectedKind = "plugin"
		maxComponents = maxCMSExtensionComponents
	case WordPressThemeEcosystem:
		expectedKind = "theme"
		maxComponents = maxCMSExtensionComponents
	case EyouCMSCoreEcosystem:
		expectedName = "eyoucms"
		expectedKind = "core"
	case EyouCMSWeappEcosystem:
		expectedKind = "plugin"
		maxComponents = maxCMSExtensionComponents
	default:
		return Snapshot{}, true, errors.New("vuln CMS inventory: unsupported ecosystem")
	}
	if len(wire.Components) > maxComponents {
		return Snapshot{}, true, fmt.Errorf("vuln CMS inventory: component count %d exceeds %d", len(wire.Components), maxComponents)
	}
	unique := make(map[string]Package, len(wire.Components))
	for _, component := range wire.Components {
		component.Name = strings.TrimSpace(component.Name)
		component.Version = strings.TrimSpace(component.Version)
		component.Kind = strings.TrimSpace(component.Kind)
		component.InstanceKey = strings.TrimSpace(component.InstanceKey)
		component.SiteRoot = strings.TrimSpace(component.SiteRoot)
		validName := component.Name == expectedName
		if expectedName == "" {
			validName = validCMSComponentSlug(component.Name)
		}
		if !validName || component.Kind != expectedKind || len(component.Kind) > maxComponentKind ||
			!validFeedVersionBoundary(component.Version) {
			return Snapshot{}, true, errors.New("vuln CMS inventory: invalid component identity")
		}
		if !validCMSRoot(component.InstanceKey) || component.SiteRoot != component.InstanceKey {
			return Snapshot{}, true, errors.New("vuln CMS inventory: invalid site root")
		}
		key := component.Name + "\x00" + component.InstanceKey
		if existing, duplicate := unique[key]; duplicate {
			if existing != component {
				return Snapshot{}, true, errors.New("vuln CMS inventory: conflicting duplicate component")
			}
			continue
		}
		unique[key] = component
	}
	packages := make([]Package, 0, len(unique))
	for _, component := range unique {
		packages = append(packages, component)
	}
	sort.Slice(packages, func(i, j int) bool {
		if packages[i].InstanceKey == packages[j].InstanceKey {
			return packages[i].Name < packages[j].Name
		}
		return packages[i].InstanceKey < packages[j].InstanceKey
	})
	return Snapshot{
		SchemaVersion: wire.SchemaVersion,
		AttackType:    attackType,
		Ecosystem:     wire.Ecosystem,
		Packages:      packages,
		Complete:      wire.Complete,
	}, true, nil
}

func validCMSComponentSlug(value string) bool {
	if value == "" || len(value) > maxCMSComponentName || value != strings.ToLower(value) {
		return false
	}
	for i, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || (i > 0 && (r == '-' || r == '_' || r == '.')) {
			continue
		}
		return false
	}
	return true
}

func validCMSRoot(value string) bool {
	if value == "" || len(value) > maxInstanceKeyLen || !path.IsAbs(value) ||
		path.Clean(value) != value || value == "/" || strings.ContainsAny(value, "\\\x00\r\n") {
		return false
	}
	// CMS root 是完整快照的稳定事实身份。普通ASCII空格可存在于真实目录名；
	// 其它Unicode空白、控制、格式、零宽或双向字符无法由人可靠区分，若进入
	// complete快照会制造假实例并关闭旧root事实，因此必须在Matcher前拒绝。
	for _, r := range value {
		if r == ' ' {
			continue
		}
		if !unicode.IsGraphic(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func loadDirectory(root string) (*feedIndex, error) {
	info, err := os.Lstat(root)
	if err != nil {
		return nil, fmt.Errorf("vuln feed: stat directory: %w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("vuln feed: path is not a directory")
	}
	manifest, err := readManifest(root)
	if err != nil {
		return nil, err
	}
	idx := &feedIndex{
		byPackage:          make(map[string][]indexedAffected),
		matchWorkByPackage: make(map[string]uint64),
		ecosystems:         make(map[string]struct{}),
		completeEcosystem:  make(map[string]struct{}),
	}
	var authoritativeRecordIDs map[string]struct{}
	if manifest != nil {
		authoritativeRecordIDs = make(map[string]struct{})
	}
	var totalBytes int64
	var totalJSONCost uint64
	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || strings.ToLower(filepath.Ext(entry.Name())) != ".json" {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("vuln feed: symbolic links are not allowed: %s", path)
		}
		if filepath.Clean(path) == filepath.Join(filepath.Clean(root), "manifest.json") {
			return nil
		}
		idx.stats.Files++
		if idx.stats.Files > maxFeedFiles {
			return fmt.Errorf("vuln feed: file count exceeds %d", maxFeedFiles)
		}
		fileInfo, err := entry.Info()
		if err != nil {
			return err
		}
		if fileInfo.Size() > maxFeedFileBytes {
			return fmt.Errorf("vuln feed: %s exceeds %d bytes", path, maxFeedFileBytes)
		}
		if !fileInfo.Mode().IsRegular() {
			return fmt.Errorf("vuln feed: non-regular JSON file: %s", path)
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		remainingJSONCost := uint64(maxFeedTotalJSONCost) - totalJSONCost
		records, bytesRead, jsonCost, err := readRecords(root, relative, manifest != nil, remainingJSONCost)
		if err != nil {
			return err
		}
		totalBytes += bytesRead
		if totalBytes > maxFeedTotalBytes {
			return fmt.Errorf("vuln feed: total bytes exceed %d", maxFeedTotalBytes)
		}
		totalJSONCost += jsonCost
		for _, record := range records {
			if err := addRecord(idx, record, manifest != nil, authoritativeRecordIDs); err != nil {
				return fmt.Errorf("vuln feed: %s: %w", path, err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("vuln feed: load: %w", err)
	}
	idx.stats.Ecosystems = len(idx.ecosystems)
	if manifest != nil {
		if idx.stats.Records != manifest.RecordCount {
			return nil, fmt.Errorf("vuln feed: manifest record_count=%d, loaded=%d", manifest.RecordCount, idx.stats.Records)
		}
		for _, ecosystem := range manifest.CompleteEcosystems {
			ecosystem = strings.TrimSpace(ecosystem)
			if !validPublicEcosystemIdentity(ecosystem) {
				return nil, errors.New("vuln feed: manifest has invalid ecosystem identity")
			}
			if _, exists := idx.ecosystems[ecosystem]; !exists {
				return nil, fmt.Errorf("vuln feed: manifest declares missing ecosystem %q", ecosystem)
			}
			idx.completeEcosystem[ecosystem] = struct{}{}
		}
	}
	idx.stats.CompleteEcosystems = len(idx.completeEcosystem)
	return idx, nil
}

func readManifest(root string) (*feedManifest, error) {
	f, err := openFeedRegular(root, "manifest.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("vuln feed: read manifest: %w", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxFeedFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("vuln feed: read manifest: %w", err)
	}
	if len(b) > maxFeedFileBytes {
		return nil, errors.New("vuln feed: manifest exceeds safety limit")
	}
	result := preflightAuthoritativeJSON(b, feedJSONSchemaManifest, false, maxFeedFileJSONCost, maxFeedJSONDepth)
	if result.issue != feedJSONPreflightOK {
		return nil, authoritativeJSONPreflightError("manifest", result.issue)
	}
	var manifest feedManifest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		return nil, fmt.Errorf("vuln feed: parse manifest: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("vuln feed: manifest contains trailing JSON")
	}
	if manifest.SchemaVersion != 1 || manifest.RecordCount <= 0 || len(manifest.CompleteEcosystems) == 0 {
		return nil, errors.New("vuln feed: invalid manifest")
	}
	return &manifest, nil
}

func readRecords(root, relative string, manifestAuthoritative bool, remainingJSONCost uint64) ([]osvRecord, int64, uint64, error) {
	f, err := openFeedRegular(root, relative)
	if err != nil {
		return nil, 0, 0, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxFeedFileBytes+1))
	if err != nil {
		return nil, 0, 0, err
	}
	if len(b) > maxFeedFileBytes {
		return nil, 0, 0, errors.New("record exceeds safety limit")
	}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 {
		return nil, 0, 0, errors.New("empty JSON record")
	}
	if manifestAuthoritative && !utf8.Valid(trimmed) {
		return nil, 0, 0, errors.New("authoritative record is not valid UTF-8")
	}
	var jsonCost uint64
	if manifestAuthoritative {
		budget := min(uint64(maxFeedFileJSONCost), remainingJSONCost)
		result := preflightAuthoritativeJSON(trimmed, feedJSONSchemaRecord, true, budget, maxFeedJSONDepth)
		if result.issue != feedJSONPreflightOK {
			return nil, 0, 0, authoritativeJSONPreflightError("record", result.issue)
		}
		jsonCost = result.cost
	}
	if trimmed[0] == '[' {
		var records []osvRecord
		if err := json.Unmarshal(trimmed, &records); err != nil {
			return nil, 0, 0, err
		}
		return records, int64(len(b)), jsonCost, nil
	}
	var record osvRecord
	if err := json.Unmarshal(trimmed, &record); err != nil {
		return nil, 0, 0, err
	}
	return []osvRecord{record}, int64(len(b)), jsonCost, nil
}

type feedJSONContainer struct {
	kind      json.Delim
	expectKey bool
	keys      map[string]struct{}
}

// hasUniqueJSONObjects 在正式反序列化前逐 token 证明每个对象内的解码后键唯一。
// encoding/json 会对重复键采用 last-key-wins；权威 feed 若允许该歧义，可能在
// manifest 仍授予关闭权时覆盖 affected/package/events 等适用性事实。显式栈避免
// 递归检查引入新的调用栈边界；调用方仍负责原始字节和 UTF-8 预算。
func hasUniqueJSONObjects(raw []byte, allowArrayRoot bool) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	stack := make([]feedJSONContainer, 0, 4)
	rootStarted := false
	rootComplete := false

	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return rootComplete && len(stack) == 0
		}
		if err != nil || rootComplete {
			return false
		}

		if delimiter, ok := token.(json.Delim); ok {
			switch delimiter {
			case '{', '[':
				if !rootStarted {
					if delimiter != '{' && (!allowArrayRoot || delimiter != '[') {
						return false
					}
					rootStarted = true
				} else if !consumeFeedJSONValue(&stack) {
					return false
				}
				frame := feedJSONContainer{kind: delimiter}
				if delimiter == '{' {
					frame.expectKey = true
					frame.keys = make(map[string]struct{})
				}
				stack = append(stack, frame)
			case '}', ']':
				if len(stack) == 0 {
					return false
				}
				top := stack[len(stack)-1]
				expected := json.Delim('}')
				if top.kind == '[' {
					expected = ']'
				}
				if delimiter != expected || (top.kind == '{' && !top.expectKey) {
					return false
				}
				stack = stack[:len(stack)-1]
				if len(stack) == 0 {
					rootComplete = true
				}
			default:
				return false
			}
			continue
		}

		if len(stack) == 0 {
			return false
		}
		top := &stack[len(stack)-1]
		if top.kind == '{' && top.expectKey {
			key, ok := token.(string)
			if !ok {
				return false
			}
			if _, duplicate := top.keys[key]; duplicate {
				return false
			}
			top.keys[key] = struct{}{}
			top.expectKey = false
			continue
		}
		if !consumeFeedJSONValue(&stack) {
			return false
		}
	}
}

func consumeFeedJSONValue(stack *[]feedJSONContainer) bool {
	if len(*stack) == 0 {
		return false
	}
	top := &(*stack)[len(*stack)-1]
	if top.kind == '{' {
		if top.expectKey {
			return false
		}
		top.expectKey = true
	}
	return true
}

type feedJSONSchema uint8

const (
	feedJSONSchemaArbitrary feedJSONSchema = iota
	feedJSONSchemaManifest
	feedJSONSchemaRecord
	feedJSONSchemaSeverity
	feedJSONSchemaAffected
	feedJSONSchemaPackage
	feedJSONSchemaRange
	feedJSONSchemaEvent
)

type feedJSONSchemaContainer struct {
	kind          json.Delim
	objectSchema  feedJSONSchema
	elementSchema feedJSONSchema
	expectKey     bool
	pendingKey    string
}

// hasCanonicalAuthoritativeJSONKeys 只在当前强类型投影的已知结构位置
// 要求键名与 json tag 精确一致。encoding/json 会把 Affected 等大小写
// 别名匹配到 affected 并 last-key-wins；权威 feed 不能让这类别名改写
// 删除性适用性事实。未知 OSV 扩展字段及 database/ecosystem_specific
// 内部对象仍保持 JSON 大小写敏感语义，不做全局词表限制。
func hasCanonicalAuthoritativeJSONKeys(raw []byte, rootSchema feedJSONSchema, allowArrayRoot bool) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	stack := make([]feedJSONSchemaContainer, 0, 4)
	rootStarted := false
	rootComplete := false

	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return rootComplete && len(stack) == 0
		}
		if err != nil || rootComplete {
			return false
		}

		if delimiter, ok := token.(json.Delim); ok {
			switch delimiter {
			case '{', '[':
				childSchema := rootSchema
				if !rootStarted {
					if delimiter != '{' && (!allowArrayRoot || delimiter != '[') {
						return false
					}
					rootStarted = true
				} else {
					var consumed bool
					childSchema, consumed = consumeFeedJSONSchemaValue(&stack)
					if !consumed {
						return false
					}
				}
				frame := feedJSONSchemaContainer{kind: delimiter}
				if delimiter == '{' {
					frame.objectSchema = childSchema
					frame.expectKey = true
				} else {
					frame.elementSchema = childSchema
				}
				stack = append(stack, frame)
			case '}', ']':
				if len(stack) == 0 {
					return false
				}
				top := stack[len(stack)-1]
				expected := json.Delim('}')
				if top.kind == '[' {
					expected = ']'
				}
				if delimiter != expected || (top.kind == '{' && !top.expectKey) {
					return false
				}
				stack = stack[:len(stack)-1]
				if len(stack) == 0 {
					rootComplete = true
				}
			default:
				return false
			}
			continue
		}

		if len(stack) == 0 {
			return false
		}
		top := &stack[len(stack)-1]
		if top.kind == '{' && top.expectKey {
			key, ok := token.(string)
			if !ok || !canonicalFeedJSONKey(top.objectSchema, key) {
				return false
			}
			top.pendingKey = key
			top.expectKey = false
			continue
		}
		if _, consumed := consumeFeedJSONSchemaValue(&stack); !consumed {
			return false
		}
	}
}

func consumeFeedJSONSchemaValue(stack *[]feedJSONSchemaContainer) (feedJSONSchema, bool) {
	if len(*stack) == 0 {
		return feedJSONSchemaArbitrary, false
	}
	top := &(*stack)[len(*stack)-1]
	if top.kind == '[' {
		return top.elementSchema, true
	}
	if top.expectKey {
		return feedJSONSchemaArbitrary, false
	}
	childSchema := childFeedJSONSchema(top.objectSchema, top.pendingKey)
	top.pendingKey = ""
	top.expectKey = true
	return childSchema, true
}

func canonicalFeedJSONKey(schema feedJSONSchema, key string) bool {
	var known []string
	switch schema {
	case feedJSONSchemaArbitrary:
		return true
	case feedJSONSchemaManifest:
		known = []string{"schema_version", "record_count", "complete_ecosystems"}
	case feedJSONSchemaRecord:
		known = []string{"id", "summary", "aliases", "severity", "database_specific", "affected"}
	case feedJSONSchemaSeverity:
		known = []string{"type", "score"}
	case feedJSONSchemaAffected:
		known = []string{"package", "ranges", "versions", "severity", "database_specific", "ecosystem_specific"}
	case feedJSONSchemaPackage:
		known = []string{"ecosystem", "name"}
	case feedJSONSchemaRange:
		known = []string{"type", "events"}
	case feedJSONSchemaEvent:
		known = []string{"introduced", "fixed", "last_affected", "limit"}
	default:
		return false
	}
	for _, canonical := range known {
		if strings.EqualFold(key, canonical) {
			return key == canonical
		}
	}
	return true
}

func childFeedJSONSchema(schema feedJSONSchema, key string) feedJSONSchema {
	switch schema {
	case feedJSONSchemaRecord:
		switch key {
		case "severity":
			return feedJSONSchemaSeverity
		case "affected":
			return feedJSONSchemaAffected
		}
	case feedJSONSchemaAffected:
		switch key {
		case "package":
			return feedJSONSchemaPackage
		case "ranges":
			return feedJSONSchemaRange
		case "severity":
			return feedJSONSchemaSeverity
		}
	case feedJSONSchemaRange:
		if key == "events" {
			return feedJSONSchemaEvent
		}
	}
	return feedJSONSchemaArbitrary
}

type feedJSONPreflightIssue uint8

const (
	feedJSONPreflightOK feedJSONPreflightIssue = iota
	feedJSONPreflightSyntax
	feedJSONPreflightDuplicateKey
	feedJSONPreflightNonCanonicalKey
	feedJSONPreflightResource
)

type feedJSONPreflightResult struct {
	cost  uint64
	issue feedJSONPreflightIssue
}

type feedJSONPreflightContainer struct {
	kind          json.Delim
	objectSchema  feedJSONSchema
	elementSchema feedJSONSchema
	expectKey     bool
	pendingKey    string
	keys          map[string]struct{}
}

// preflightAuthoritativeJSON 在 json.Unmarshal 创建大切片、map 和强类型结构体前，
// 用同一次 token 遍历完成 M4.207 的对象键唯一、M4.208 的规范强类型键，以及
// 当前深度/动态结构成本证明。成本按容器、成员、数组元素、标量和解码字符串计费；
// 这是加载期资源包络，不代表 Match 阶段的候选比较工作量。
func preflightAuthoritativeJSON(
	raw []byte,
	rootSchema feedJSONSchema,
	allowArrayRoot bool,
	budget uint64,
	maxDepth int,
) feedJSONPreflightResult {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	stack := make([]feedJSONPreflightContainer, 0, min(maxDepth, 4))
	var used uint64
	rootStarted := false
	rootComplete := false

	for {
		token, err := decoder.Token()
		if err == io.EOF {
			if rootComplete && len(stack) == 0 {
				return feedJSONPreflightResult{cost: used, issue: feedJSONPreflightOK}
			}
			return feedJSONPreflightResult{issue: feedJSONPreflightSyntax}
		}
		if err != nil || rootComplete {
			return feedJSONPreflightResult{issue: feedJSONPreflightSyntax}
		}

		if delimiter, ok := token.(json.Delim); ok {
			switch delimiter {
			case '{', '[':
				if maxDepth <= 0 || len(stack)+1 > maxDepth {
					return feedJSONPreflightResult{issue: feedJSONPreflightResource}
				}
				childSchema := rootSchema
				if !rootStarted {
					if delimiter != '{' && (!allowArrayRoot || delimiter != '[') {
						return feedJSONPreflightResult{issue: feedJSONPreflightSyntax}
					}
					rootStarted = true
				} else {
					var arrayElement bool
					var consumed bool
					childSchema, arrayElement, consumed = consumeFeedJSONPreflightValue(&stack)
					if !consumed {
						return feedJSONPreflightResult{issue: feedJSONPreflightSyntax}
					}
					if arrayElement && !chargeFeedJSONCost(&used, feedJSONArrayElementCost, budget) {
						return feedJSONPreflightResult{issue: feedJSONPreflightResource}
					}
				}
				if !chargeFeedJSONCost(&used, feedJSONContainerCost, budget) {
					return feedJSONPreflightResult{issue: feedJSONPreflightResource}
				}
				frame := feedJSONPreflightContainer{kind: delimiter}
				if delimiter == '{' {
					frame.objectSchema = childSchema
					frame.expectKey = true
					frame.keys = make(map[string]struct{})
				} else {
					frame.elementSchema = childSchema
				}
				stack = append(stack, frame)
			case '}', ']':
				if len(stack) == 0 {
					return feedJSONPreflightResult{issue: feedJSONPreflightSyntax}
				}
				top := stack[len(stack)-1]
				expected := json.Delim('}')
				if top.kind == '[' {
					expected = ']'
				}
				if delimiter != expected || (top.kind == '{' && !top.expectKey) {
					return feedJSONPreflightResult{issue: feedJSONPreflightSyntax}
				}
				stack = stack[:len(stack)-1]
				if len(stack) == 0 {
					rootComplete = true
				}
			default:
				return feedJSONPreflightResult{issue: feedJSONPreflightSyntax}
			}
			continue
		}

		if len(stack) == 0 {
			return feedJSONPreflightResult{issue: feedJSONPreflightSyntax}
		}
		top := &stack[len(stack)-1]
		if top.kind == '{' && top.expectKey {
			key, ok := token.(string)
			if !ok {
				return feedJSONPreflightResult{issue: feedJSONPreflightSyntax}
			}
			if !chargeFeedJSONCost(&used, feedJSONMemberCost, budget) ||
				!chargeFeedJSONCost(&used, uint64(len(key)), budget) {
				return feedJSONPreflightResult{issue: feedJSONPreflightResource}
			}
			if _, duplicate := top.keys[key]; duplicate {
				return feedJSONPreflightResult{issue: feedJSONPreflightDuplicateKey}
			}
			if !canonicalFeedJSONKey(top.objectSchema, key) {
				return feedJSONPreflightResult{issue: feedJSONPreflightNonCanonicalKey}
			}
			top.keys[key] = struct{}{}
			top.pendingKey = key
			top.expectKey = false
			continue
		}

		_, arrayElement, consumed := consumeFeedJSONPreflightValue(&stack)
		if !consumed {
			return feedJSONPreflightResult{issue: feedJSONPreflightSyntax}
		}
		if arrayElement && !chargeFeedJSONCost(&used, feedJSONArrayElementCost, budget) {
			return feedJSONPreflightResult{issue: feedJSONPreflightResource}
		}
		scalarCost, ok := feedJSONTokenScalarCost(token)
		if !ok || !chargeFeedJSONCost(&used, scalarCost, budget) {
			if !ok {
				return feedJSONPreflightResult{issue: feedJSONPreflightSyntax}
			}
			return feedJSONPreflightResult{issue: feedJSONPreflightResource}
		}
	}
}

func consumeFeedJSONPreflightValue(stack *[]feedJSONPreflightContainer) (feedJSONSchema, bool, bool) {
	if len(*stack) == 0 {
		return feedJSONSchemaArbitrary, false, false
	}
	top := &(*stack)[len(*stack)-1]
	if top.kind == '[' {
		return top.elementSchema, true, true
	}
	if top.expectKey {
		return feedJSONSchemaArbitrary, false, false
	}
	childSchema := childFeedJSONSchema(top.objectSchema, top.pendingKey)
	top.pendingKey = ""
	top.expectKey = true
	return childSchema, false, true
}

func feedJSONTokenScalarCost(token any) (uint64, bool) {
	switch value := token.(type) {
	case string:
		return feedJSONScalarCost + uint64(len(value)), true
	case json.Number:
		return feedJSONScalarCost + uint64(len(value.String())), true
	case bool, nil:
		return feedJSONScalarCost, true
	default:
		return 0, false
	}
}

func chargeFeedJSONCost(used *uint64, amount, budget uint64) bool {
	if *used > budget || amount > budget-*used {
		return false
	}
	*used += amount
	return true
}

func authoritativeJSONPreflightError(component string, issue feedJSONPreflightIssue) error {
	prefix := "authoritative record"
	if component == "manifest" {
		prefix = "vuln feed: manifest"
	}
	switch issue {
	case feedJSONPreflightDuplicateKey:
		return errors.New(prefix + " has invalid JSON object identity")
	case feedJSONPreflightNonCanonicalKey:
		return errors.New(prefix + " has invalid JSON field identity")
	case feedJSONPreflightResource:
		return errors.New(prefix + " JSON structure exceeds safety limit")
	default:
		return errors.New(prefix + " has invalid JSON structure")
	}
}

func addRecord(idx *feedIndex, record osvRecord, manifestAuthoritative bool, authoritativeRecordIDs map[string]struct{}) error {
	record.ID = strings.TrimSpace(record.ID)
	if !validMatcherOutputText(record.ID, 1, maxAdvisoryIDLen) {
		return errors.New("invalid advisory identity")
	}
	// optional展示字段不得让一个有效applicability在Processor成功值边界被整批
	// 拒绝。加载期先冻结安全摘要与alias子集，Match只读取不可变索引。
	record.Summary = boundedOptionalMatcherText(record.Summary, maxSummaryLen)
	record.Aliases = boundedAliases(record.Aliases)
	if manifestAuthoritative && !hasUniqueMatcherMetadataIdentities(record) {
		// database/ecosystem_specific 保持开放扩展词表，但 Matcher 会对少量
		// 语义键做 EqualFold。若同一 map 含多个大小写别名，Go map 遍历会让
		// severity/fixed_version 随机 first-wins；固定失败且不回显键或正文。
		return errors.New("ambiguous matcher metadata identity")
	}
	if manifestAuthoritative {
		if _, duplicate := authoritativeRecordIDs[record.ID]; duplicate {
			// manifest 的 record_count 只能证明记录数量，不能证明稳定身份唯一。
			// 错误不得携带 ID；情报标识也属于不可信 feed 正文。
			return errors.New("duplicate advisory identity in authoritative feed")
		}
		authoritativeRecordIDs[record.ID] = struct{}{}
	}
	idx.stats.Records++
	// 同一record可用多个affected表达同package的applicability联集。加载时只在
	// 当前record内按package分组；无manifest目录的重复record ID仍保持既有
	// first-wins兼容，不能被误并成一个权威事实。
	groupByPackage := make(map[string]int)
	groups := make([]indexedAffected, 0, len(record.Affected))
	groupKeys := make([]string, 0, len(record.Affected))
	for _, affected := range record.Affected {
		rawEcosystem := affected.Package.Ecosystem
		rawName := affected.Package.Name
		ecosystem := strings.TrimSpace(rawEcosystem)
		name := strings.TrimSpace(rawName)
		privateCMS := privateCMSEcosystem(ecosystem)
		if privateCMS {
			if rawEcosystem != ecosystem || rawName != name {
				return errors.New("non-canonical private CMS package identity")
			}
			if err := validatePrivateCMSAffected(ecosystem, name, affected.Versions); err != nil {
				return err
			}
		}
		if !validPublicEcosystemIdentity(ecosystem) ||
			!validSnapshotPackageIdentity(ecosystem, name) {
			// 无 manifest 的目录没有关闭权，可继续保留旧版“忽略不支持条目、只做
			// 正向发现”的兼容语义。有 manifest 时 record_count 已把当前 record
			// 算入完整性声明；再静默跳过 affected 会让同生态其它正常记录替它
			// 建立 covered，并在完整 inventory 中错误关闭旧事实，必须整次拒绝。
			if manifestAuthoritative {
				return errors.New("invalid public package identity in authoritative feed")
			}
			continue
		}
		if !privateCMS {
			if err := validatePublicAffectedVersions(ecosystem, affected); err != nil {
				if manifestAuthoritative {
					return err
				}
				// Additive directories have no close authority. Skip a Debian
				// affected whose version syntax cannot correspond to a complete
				// Agent snapshot; never normalize it into another package fact.
				continue
			}
			if manifestAuthoritative {
				if err := validateAuthoritativePublicAffected(ecosystem, affected); err != nil {
					return err
				}
			}
		}
		idx.ecosystems[ecosystem] = struct{}{}
		key := indexKey(ecosystem, name)
		matchWork := candidateMatchWork(record, affected)
		groupIndex, exists := groupByPackage[key]
		if !exists {
			groupIndex = len(groups)
			groupByPackage[key] = groupIndex
			groupKeys = append(groupKeys, key)
			groups = append(groups, indexedAffected{record: record})
		}
		groups[groupIndex].affected = append(groups[groupIndex].affected, affected)
		addMatchWork(&groups[groupIndex].matchWork, matchWork)
		packageWork := idx.matchWorkByPackage[key]
		addMatchWork(&packageWork, matchWork)
		idx.matchWorkByPackage[key] = packageWork
		idx.stats.Affected++
	}
	for i, group := range groups {
		idx.byPackage[groupKeys[i]] = append(idx.byPackage[groupKeys[i]], group)
	}
	return nil
}

// validPublicFeedIdentity 冻结可授予coverage的生态/包身份。控制字符虽然是
// 合法JSON文本，却永远不会等于真实清单身份；权威feed若接受它们，manifest
// 仍可对同生态返回covered并错误关闭旧事实。无manifest路径只跳过坏affected。
func validPublicFeedIdentity(value string, maxBytes int) bool {
	return value != "" && len(value) <= maxBytes && utf8.ValidString(value) &&
		strings.TrimSpace(value) == value &&
		!strings.ContainsAny(value, "\x00\r\n")
}

// validPublicEcosystemIdentity 允许发行版生态名中的普通ASCII空格，但拒绝
// 其它Unicode空白以及控制、格式、零宽和双向字符。manifest与affected必须
// 共享该身份，否则正常生态仍可取得coverage而坏别名记录没有candidate。
func validPublicEcosystemIdentity(value string) bool {
	if !validPublicFeedIdentity(value, maxEcosystemLength) {
		return false
	}
	for _, r := range value {
		if r == ' ' {
			continue
		}
		if !unicode.IsGraphic(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// validPublicPackageIdentity 在通用安全文本之上拒绝包名中的全部Unicode空白
// 与不可见字符。生态名可合法包含内部空格（例如 Rocky Linux:9），不能复用
// 这条更严格规则；public Debian/RPM 包身份则必须能稳定对应Agent清单。
func validPublicPackageIdentity(value string) bool {
	if !validPublicFeedIdentity(value, maxPackageNameLen) {
		return false
	}
	for _, r := range value {
		if !unicode.IsGraphic(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// validSnapshotPackageIdentity freezes each supported distribution's package
// name grammar wherever a complete snapshot or authoritative feed can close
// old facts. Private/custom ecosystems retain the visible-text boundary.
func validSnapshotPackageIdentity(ecosystem, value string) bool {
	if !validPublicPackageIdentity(value) {
		return false
	}
	switch {
	case debianFamilyEcosystem(ecosystem):
		return validDebianPackageName(value)
	case rpmFamilyEcosystem(ecosystem):
		return validRPMPackageName(value)
	default:
		return true
	}
}

func validDebianPackageName(value string) bool {
	if len(value) < 2 || len(value) > maxPackageNameLen || !isLowerASCIIAlphaNumeric(value[0]) {
		return false
	}
	for i := range value {
		if isLowerASCIIAlphaNumeric(value[i]) {
			continue
		}
		switch value[i] {
		case '+', '-', '.':
		default:
			return false
		}
	}
	return true
}

func isLowerASCIIAlphaNumeric(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= '0' && value <= '9'
}

// validRPMPackageName mirrors RPM's current package-name character policy.
// Percent/braces are accepted as literal compatible bytes; this feed loader
// never performs RPM macro expansion. RPM also rejects adjacent dots.
func validRPMPackageName(value string) bool {
	if value == "" || len(value) > maxPackageNameLen || strings.Contains(value, "..") {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if isASCIIAlphaNumeric(c) {
			continue
		}
		if i == 0 {
			if c == '_' || c == '%' {
				continue
			}
			return false
		}
		switch c {
		case '.', '-', '_', '+', '%', '{', '}':
		default:
			return false
		}
	}
	return true
}

func debianFamilyEcosystem(ecosystem string) bool {
	return strings.HasPrefix(ecosystem, "Debian:") || strings.HasPrefix(ecosystem, "Ubuntu:")
}

func validSnapshotVersion(ecosystem, value string) bool {
	if !validFeedVersionBoundary(value) {
		return false
	}
	switch {
	case debianFamilyEcosystem(ecosystem):
		return validDebianVersion(value)
	case rpmFamilyEcosystem(ecosystem):
		return validRPMVersion(value)
	default:
		return true
	}
}

// validDebianVersion mirrors the Agent DPKG collector's fail-closed grammar.
// Keeping the policy validation adjacent to the local comparator ensures that
// complete snapshots and authoritative ranges cannot grant close authority to
// versions the comparator would parse ambiguously.
func validDebianVersion(value string) bool {
	if len(value) == 0 || len(value) > maxPackageVersion {
		return false
	}
	rest := value
	hasEpoch := false
	if colon := strings.IndexByte(value, ':'); colon >= 0 {
		epoch := value[:colon]
		if epoch == "" {
			return false
		}
		for i := range epoch {
			if epoch[i] < '0' || epoch[i] > '9' {
				return false
			}
		}
		if _, err := strconv.ParseUint(epoch, 10, 64); err != nil {
			return false
		}
		rest = value[colon+1:]
		hasEpoch = true
	}
	if rest == "" {
		return false
	}
	upstream := rest
	revision := ""
	if hyphen := strings.LastIndexByte(rest, '-'); hyphen >= 0 {
		upstream = rest[:hyphen]
		revision = rest[hyphen+1:]
		if revision == "" {
			return false
		}
	}
	if upstream == "" || upstream[0] < '0' || upstream[0] > '9' {
		return false
	}
	for i := range upstream {
		c := upstream[i]
		if isASCIIAlphaNumeric(c) {
			continue
		}
		switch c {
		case '.', '+', '-', '~':
		case ':':
			if !hasEpoch {
				return false
			}
		default:
			return false
		}
	}
	for i := range revision {
		c := revision[i]
		if isASCIIAlphaNumeric(c) {
			continue
		}
		switch c {
		case '.', '+', '~':
		default:
			return false
		}
	}
	return true
}

func rpmFamilyEcosystem(ecosystem string) bool {
	if strings.HasPrefix(ecosystem, "SentinelEDR RPM:") {
		return true
	}
	name, _, _ := strings.Cut(ecosystem, ":")
	switch name {
	case "AlmaLinux", "Rocky Linux", "Red Hat", "SUSE", "openSUSE", "Photon OS", "TuxCare":
		return true
	default:
		return false
	}
}

// validRPMVersion freezes the EVR syntax shared by Agent snapshots and local
// feeds before rpmvercmp-style ordering can grant close authority.
func validRPMVersion(value string) bool {
	if len(value) == 0 || len(value) > maxPackageVersion {
		return false
	}
	rest := value
	if colon := strings.IndexByte(value, ':'); colon >= 0 {
		epoch := value[:colon]
		if epoch == "" {
			return false
		}
		for i := range epoch {
			if epoch[i] < '0' || epoch[i] > '9' {
				return false
			}
		}
		if _, err := strconv.ParseUint(epoch, 10, 64); err != nil {
			return false
		}
		rest = value[colon+1:]
	}
	version := rest
	release := ""
	if hyphen := strings.LastIndexByte(rest, '-'); hyphen >= 0 {
		version = rest[:hyphen]
		release = rest[hyphen+1:]
		if release == "" {
			return false
		}
	}
	return validRPMVersionPart(version) && (release == "" || validRPMVersionPart(release))
}

func validRPMVersionPart(value string) bool {
	if value == "" {
		return false
	}
	hasAlphaNumeric := false
	for i := range value {
		c := value[i]
		if isASCIIAlphaNumeric(c) {
			hasAlphaNumeric = true
			continue
		}
		switch c {
		case '.', '_', '+', '~', '^':
		default:
			return false
		}
	}
	return hasAlphaNumeric
}

// validatePublicAffectedVersions applies the ecosystem-specific package
// version grammar to both authoritative and additive public feeds. Its caller
// fails the whole authoritative load, while an additive directory skips only
// the affected and retains covered=false. Other ecosystems keep their existing
// syntax.
func validatePublicAffectedVersions(ecosystem string, affected osvAffected) error {
	var validVersion func(string) bool
	switch {
	case debianFamilyEcosystem(ecosystem):
		validVersion = validDebianVersion
	case rpmFamilyEcosystem(ecosystem):
		validVersion = validRPMVersion
	default:
		return nil
	}
	for _, version := range affected.Versions {
		if validFeedVersionBoundary(version) && !validVersion(version) {
			return errors.New("invalid package version syntax in public feed")
		}
	}
	for _, affectedRange := range affected.Ranges {
		if !strings.EqualFold(affectedRange.Type, "ECOSYSTEM") {
			continue
		}
		for _, event := range affectedRange.Events {
			for _, value := range [...]string{event.Introduced, event.Fixed, event.LastAffected, event.Limit} {
				if value != "" && validFeedVersionBoundary(value) && !validVersion(value) {
					return errors.New("invalid package range version syntax in public feed")
				}
			}
		}
	}
	return nil
}

// hasUniqueMatcherMetadataIdentities 只约束当前 Matcher 实际读取的顶层扩展键。
// 单个 legacy 大小写拼写继续接受；未知扩展键仍按 JSON 大小写敏感语义共存；
// 不同 map 之间的既有优先级也不在这里合并。
func hasUniqueMatcherMetadataIdentities(record osvRecord) bool {
	if !hasUniqueFoldedKeys(record.DatabaseSpecific, "severity", "priority", "urgency") {
		return false
	}
	for _, affected := range record.Affected {
		if !hasUniqueFoldedKeys(affected.DatabaseSpecific, "severity", "priority", "urgency", "fixed_version") ||
			!hasUniqueFoldedKeys(affected.EcosystemSpecific, "severity", "priority", "urgency", "fixed_version") {
			return false
		}
	}
	return true
}

func hasUniqueFoldedKeys(values map[string]any, semanticKeys ...string) bool {
	seen := make([]bool, len(semanticKeys))
	for existing := range values {
		for i, semantic := range semanticKeys {
			if !strings.EqualFold(existing, semantic) {
				continue
			}
			if seen[i] {
				return false
			}
			seen[i] = true
			break
		}
	}
	return true
}

// candidateMatchWork 在索引发布前冻结单个 candidate 的最坏工作权重。这里按
// Matcher 实际会扫描的字符串、集合和顶层扩展 map 计费；map 的嵌套值不会被
// 匹配器遍历，因此只对实际读取的 string 值计费。倍率覆盖 EqualFold/Trim、
// range 关闭边界复核、CVSS 解析及 aliases 二次扫描，不能拿加载期 JSON 成本替代。
func candidateMatchWork(record osvRecord, affected osvAffected) uint64 {
	// 每个候选除自身 applicability 外，还可能参与同一稳定事实的跨已安装版本
	// severity/version/fixed 聚合；该固定成本必须在 Match 前一并授权。
	work := uint64(matchCandidateFixedCost + matchVersionMergeCost)
	addMatchWork(&work, matchStringsWork(record.ID, record.Summary))

	for _, alias := range record.Aliases {
		addMatchWork(&work, matchCollectionEntryCost)
		// boundedAliases 会完整扫描输入，并在固定32项有序窗口内做最多
		// 5次二分字符串比较；额外倍率覆盖TrimSpace、去重比较与后续
		// primaryCVE扫描，不能沿用旧first-32路径的提前break成本。
		addMatchWork(&work, multiplyMatchWork(matchStringsWork(alias), 8))
	}
	for _, severity := range record.Severity {
		addMatchWork(&work, matchCollectionEntryCost)
		addMatchWork(&work, multiplyMatchWork(matchStringsWork(severity.Type, severity.Score), 4))
	}
	for _, severity := range affected.Severity {
		addMatchWork(&work, matchCollectionEntryCost)
		addMatchWork(&work, multiplyMatchWork(matchStringsWork(severity.Type, severity.Score), 4))
	}

	// recordSeverity 对三个 map 各按三个候选键扫描；explicitFixedVersion 在
	// exact-only 路径还会再扫描 affected 的两个 map。
	addMatchWork(&work, multiplyMatchWork(matchMapWork(record.DatabaseSpecific), 3))
	addMatchWork(&work, multiplyMatchWork(matchMapWork(affected.DatabaseSpecific), 4))
	addMatchWork(&work, multiplyMatchWork(matchMapWork(affected.EcosystemSpecific), 4))

	for _, version := range affected.Versions {
		addMatchWork(&work, matchCollectionEntryCost)
		// affectedVersion 先判当前 exact 命中并复验单affected候选；同一
		// record/package有siblings时还会再对完整affected联集复验一次。
		// Debian/RPM exact 现在使用版本比较器：每拍会解析epoch/revision并
		// 扫描分段，按三拍、每拍最多三次字符串遍历预授权，不能沿用原始
		// 字节相等的三倍成本。
		addMatchWork(&work, multiplyMatchWork(matchStringsWork(version), 9))
	}
	for _, affectedRange := range affected.Ranges {
		addMatchWork(&work, matchCollectionEntryCost)
		// 当前命中、单affected候选复验与跨sibling完整联集复验都会读取
		// range类型；额外倍率覆盖EqualFold与候选比较。
		addMatchWork(&work, multiplyMatchWork(matchStringsWork(affectedRange.Type), 6))
		for _, event := range affectedRange.Events {
			addMatchWork(&work, matchCollectionEntryCost)
			eventWork := matchStringsWork(event.Introduced, event.Fixed, event.LastAffected, event.Limit)
			// affectedByEvents 的前向查找与closing复核使同一事件单拍最坏
			// 被访问三次；单affected与跨sibling安全证明合计最多三拍。
			addMatchWork(&work, multiplyMatchWork(eventWork, 9))
		}
	}
	return work
}

func matchMapWork(values map[string]any) uint64 {
	var work uint64
	for key, raw := range values {
		addMatchWork(&work, matchMapEntryCost)
		addMatchWork(&work, matchStringsWork(key))
		if value, ok := raw.(string); ok {
			addMatchWork(&work, matchStringsWork(value))
		}
	}
	return work
}

func matchStringsWork(values ...string) uint64 {
	var work uint64
	for _, value := range values {
		addMatchWork(&work, matchScalarCost)
		addMatchWork(&work, uint64(len(value)))
	}
	return work
}

func multiplyMatchWork(work uint64, factor uint64) uint64 {
	if factor != 0 && work > ^uint64(0)/factor {
		return ^uint64(0)
	}
	return work * factor
}

func addMatchWork(total *uint64, amount uint64) {
	if amount > ^uint64(0)-*total {
		*total = ^uint64(0)
		return
	}
	*total += amount
}

func consumeMatchWork(used *uint64, budget, amount uint64) bool {
	if *used > budget || amount > budget-*used {
		return false
	}
	*used += amount
	return true
}

// validateAuthoritativePublicAffected 只接受当前 Matcher 能完整解释的 public
// applicability 子集。无 manifest 的增量目录不调用本函数，继续保持只增不减兼容。
func validateAuthoritativePublicAffected(ecosystem string, affected osvAffected) error {
	hasApplicability := false
	for _, version := range affected.Versions {
		if !validFeedVersionBoundary(version) {
			return errors.New("invalid exact version in authoritative public feed")
		}
		hasApplicability = true
	}

	if len(affected.Ranges) > 0 {
		compare, supportsRanges := ecosystemComparator(ecosystem)
		if !supportsRanges {
			return errors.New("unsupported range in authoritative public feed")
		}
		for _, affectedRange := range affected.Ranges {
			if affectedRange.Type != strings.TrimSpace(affectedRange.Type) ||
				!strings.EqualFold(affectedRange.Type, "ECOSYSTEM") {
				return errors.New("unsupported range in authoritative public feed")
			}
			if !validAuthoritativeRangeEvents(affectedRange.Events, compare) {
				return errors.New("invalid range events in authoritative public feed")
			}
			hasApplicability = true
		}
	}

	if !hasApplicability {
		return errors.New("authoritative public affected has no supported applicability")
	}
	return nil
}

func validAuthoritativeRangeEvents(events []osvEvent, compare versionCompare) bool {
	if len(events) == 0 || compare == nil {
		return false
	}
	expectIntroduced := true
	introduced := ""
	previousEnd := ""
	previousEndInclusive := false
	for _, event := range events {
		kind, value, ok := singleRangeEvent(event)
		if !ok || !validFeedVersionBoundary(value) {
			return false
		}
		if expectIntroduced {
			if kind != "introduced" {
				return false
			}
			if previousEnd != "" {
				if value == "0" {
					return false
				}
				relation := compare(value, previousEnd)
				if relation < 0 || (previousEndInclusive && relation == 0) {
					return false
				}
			}
			introduced = value
			expectIntroduced = false
			continue
		}
		if kind == "introduced" {
			// 一个开放区间后再次 introduced 会被当前 matcher 解释成两个都不闭合
			// 的区间；权威 feed 不允许这种歧义。
			return false
		}
		if introduced != "0" {
			relation := compare(value, introduced)
			if (kind == "last_affected" && relation < 0) ||
				(kind != "last_affected" && relation <= 0) {
				return false
			}
		}
		previousEnd = value
		previousEndInclusive = kind == "last_affected"
		introduced = ""
		expectIntroduced = true
	}
	// 最后一个 introduced 表示开放区间；最后一个关闭事件表示闭区间结束，二者都可求值。
	return true
}

func singleRangeEvent(event osvEvent) (kind, value string, ok bool) {
	for _, field := range []struct {
		kind  string
		value string
	}{
		{kind: "introduced", value: event.Introduced},
		{kind: "fixed", value: event.Fixed},
		{kind: "last_affected", value: event.LastAffected},
		{kind: "limit", value: event.Limit},
	} {
		if field.value == "" {
			continue
		}
		if value != "" {
			return "", "", false
		}
		kind, value = field.kind, field.value
	}
	return kind, value, value != ""
}

// validFeedVersionBoundary 拒绝永远无法稳定对应Agent清单身份的Unicode
// 空白、控制、格式与零宽字符。Debian/RPM/CMS版本中的可见标点继续由既有
// 精确匹配或生态比较器解释；无manifest的public additive feed不调用本函数，
// 保持只增不减兼容。
func validFeedVersionBoundary(value string) bool {
	if !validPublicFeedIdentity(value, maxPackageVersion) {
		return false
	}
	for _, r := range value {
		if !unicode.IsGraphic(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func privateCMSEcosystem(ecosystem string) bool {
	switch ecosystem {
	case WordPressCoreEcosystem, WordPressPluginEcosystem, WordPressThemeEcosystem,
		EyouCMSCoreEcosystem, EyouCMSWeappEcosystem:
		return true
	default:
		return false
	}
}

func validatePrivateCMSAffected(ecosystem, name string, versions []string) error {
	validName := false
	switch ecosystem {
	case WordPressCoreEcosystem:
		validName = name == "wordpress"
	case EyouCMSCoreEcosystem:
		validName = name == "eyoucms"
	case WordPressPluginEcosystem, WordPressThemeEcosystem, EyouCMSWeappEcosystem:
		validName = validCMSComponentSlug(name)
	}
	if !validName {
		return errors.New("invalid private CMS package identity")
	}
	if len(versions) == 0 {
		return errors.New("private CMS affected entry has no explicit versions")
	}
	for _, version := range versions {
		if !validFeedVersionBoundary(version) {
			return errors.New("invalid private CMS affected version")
		}
	}
	return nil
}

func indexKey(ecosystem, name string) string { return ecosystem + "\x00" + name }

func affectedVersion(ecosystem, version string, affected osvAffected) (bool, string) {
	compare, supportsRanges := ecosystemComparator(ecosystem)
	exactAffected := false
	for _, listed := range affected.Versions {
		if exactVersionEquivalent(ecosystem, version, listed) {
			exactAffected = true
			break
		}
	}
	if !supportsRanges {
		if exactAffected {
			return true, explicitFixedVersion(affected)
		}
		return false, ""
	}

	rangeAffected, fixed := affectedByRanges(version, affected.Ranges, compare)
	if !exactAffected && !rangeAffected {
		return false, ""
	}
	// exact 列表本身不声明修复版本；当前版本若没有被任何 range 覆盖，
	// 不能从无关 future range 借用 fixed。range 无候选或候选仍落在完整
	// exact∪ranges 联集中时同样保守留空，禁止递归猜测更晚版本。
	// 无 manifest 的 additive feed 仍允许旧版 range 兼容输入，但它没有关闭权。
	// range.fixed 只是一条可选修复建议：若它超出 Processor 的成功值文本契约，
	// 保留正向漏洞事实并清空建议，禁止一个坏展示字段毒化同批全部 matches。
	// authoritative feed 已由 validateAuthoritativePublicAffected 更严格地失败关闭。
	if !rangeAffected || !validMatcherOutputText(fixed, 1, maxPackageVersion) ||
		affectedByApplicability(ecosystem, fixed, affected, compare) {
		return true, ""
	}
	return true, fixed
}

// matchAffectedGroup treats every affected entry for one record/package as a
// union. A single vulnerability fact must not depend on which matching entry
// happened to be indexed first. A remediation candidate is therefore chosen
// only from entries that cover the installed version and must leave the union
// of every sibling entry before it is published.
func matchAffectedGroup(ecosystem, version string, record osvRecord, group []osvAffected) (bool, string, string) {
	if len(group) == 0 {
		return false, "", ""
	}
	if len(group) == 1 {
		matched, fixed := affectedVersion(ecosystem, version, group[0])
		if !matched {
			return false, "", ""
		}
		return true, fixed, recordSeverity(record, group[0])
	}

	compare, supportsRanges := ecosystemComparator(ecosystem)
	matched := false
	severity := ""
	fixed := ""
	unknownFixedConflict := false

	for _, affected := range group {
		entryMatched, candidate := affectedVersion(ecosystem, version, affected)
		if !entryMatched {
			continue
		}
		matched = true
		if entrySeverity := affectedSpecificSeverity(affected); severityRank(entrySeverity) > severityRank(severity) {
			severity = entrySeverity
		}
		if candidate == "" {
			continue
		}
		if fixed == "" {
			fixed = candidate
			continue
		}
		if !supportsRanges {
			if candidate != fixed {
				unknownFixedConflict = true
			}
			continue
		}
		comparison := compare(candidate, fixed)
		if comparison > 0 || (comparison == 0 && candidate < fixed) {
			fixed = candidate
		}
	}

	if !matched {
		return false, "", ""
	}
	if severity == "" {
		severity = recordFallbackSeverity(record)
	}
	if fixed == "" || unknownFixedConflict {
		return true, "", severity
	}
	for _, affected := range group {
		if affectedByApplicability(ecosystem, fixed, affected, compare) {
			return true, "", severity
		}
	}
	return true, fixed, severity
}

// affectedByRanges 保持正向命中为所有 ECOSYSTEM range 的联集；修复候选
// 只能来自实际覆盖当前版本的 range。多个候选取 comparator 下最晚者，
// 等价版本再按字节序冻结，避免输入数组顺序进入成功值。
func affectedByRanges(version string, ranges []osvRange, compare versionCompare) (bool, string) {
	affected := false
	var fixed string
	for _, affectedRange := range ranges {
		if !strings.EqualFold(affectedRange.Type, "ECOSYSTEM") {
			continue
		}
		ok, candidate := affectedByEvents(version, affectedRange.Events, compare)
		if !ok {
			continue
		}
		affected = true
		if candidate != "" && (fixed == "" || compare(candidate, fixed) > 0 ||
			(compare(candidate, fixed) == 0 && candidate < fixed)) {
			fixed = candidate
		}
	}
	return affected, fixed
}

func affectedByApplicability(ecosystem, version string, affected osvAffected, compare versionCompare) bool {
	for _, listed := range affected.Versions {
		if exactVersionEquivalent(ecosystem, version, listed) {
			return true
		}
	}
	if compare == nil {
		return false
	}
	affectedByRange, _ := affectedByRanges(version, affected.Ranges, compare)
	return affectedByRange
}

// exactVersionEquivalent uses distribution semantics only for the Debian and
// RPM families whose grammar and comparator are both audited. SentinelEDR's
// CentOS namespace gets RPM exact semantics without thereby enabling ranges.
// CMS and unknown/exact-only ecosystems remain byte exact.
func exactVersionEquivalent(ecosystem, left, right string) bool {
	switch {
	case debianFamilyEcosystem(ecosystem):
		return compareDebianVersion(left, right) == 0
	case rpmFamilyEcosystem(ecosystem):
		return compareRPMVersion(left, right) == 0
	default:
		return left == right
	}
}

func explicitFixedVersion(affected osvAffected) string {
	for _, values := range []map[string]any{affected.EcosystemSpecific, affected.DatabaseSpecific} {
		for key, raw := range values {
			if !strings.EqualFold(key, "fixed_version") {
				continue
			}
			value, ok := raw.(string)
			if !ok {
				continue
			}
			value = strings.TrimSpace(value)
			if value != "" && len(value) <= maxPackageVersion && !strings.ContainsAny(value, "\x00\r\n") {
				return value
			}
		}
	}
	return ""
}

func affectedByEvents(version string, events []osvEvent, compare versionCompare) (bool, string) {
	for i, event := range events {
		if event.Introduced == "" {
			continue
		}
		introduced := event.Introduced
		if introduced == "0" {
			introduced = ""
		}
		for j := i + 1; j < len(events); j++ {
			end := events[j]
			if end.Introduced != "" {
				break
			}
			if end.Fixed != "" {
				if atLeast(version, introduced, compare) && compare(version, end.Fixed) < 0 {
					return true, end.Fixed
				}
				break
			}
			if end.LastAffected != "" {
				if atLeast(version, introduced, compare) && compare(version, end.LastAffected) <= 0 {
					return true, ""
				}
				break
			}
			if end.Limit != "" {
				if atLeast(version, introduced, compare) && compare(version, end.Limit) < 0 {
					return true, ""
				}
				break
			}
		}
		if atLeast(version, introduced, compare) && !hasClosingEvent(events[i+1:]) {
			return true, ""
		}
	}
	return false, ""
}

func hasClosingEvent(events []osvEvent) bool {
	for _, event := range events {
		if event.Introduced != "" {
			return false
		}
		if event.Fixed != "" || event.LastAffected != "" || event.Limit != "" {
			return true
		}
	}
	return false
}

type versionCompare func(string, string) int

func ecosystemComparator(ecosystem string) (versionCompare, bool) {
	name, _, _ := strings.Cut(ecosystem, ":")
	switch name {
	case "Debian", "Ubuntu":
		return compareDebianVersion, true
	case "AlmaLinux", "Rocky Linux", "Red Hat", "SUSE", "openSUSE", "Photon OS", "TuxCare":
		return compareRPMVersion, true
	default:
		// Unknown ecosystems may still use authoritative exact versions, but
		// interpreting range boundaries with the wrong ordering could create
		// false positives or false remediation claims.
		return nil, false
	}
}

func atLeast(version, introduced string, compare versionCompare) bool {
	return introduced == "" || compare(version, introduced) >= 0
}

func recordSeverity(record osvRecord, affected osvAffected) string {
	if severity := affectedSpecificSeverity(affected); severity != "" {
		return severity
	}
	return recordFallbackSeverity(record)
}

func affectedSpecificSeverity(affected osvAffected) string {
	for _, source := range []map[string]any{affected.DatabaseSpecific, affected.EcosystemSpecific} {
		if severity := severityFromMap(source); severity != "" {
			return severity
		}
	}
	return highestSeverity(affected.Severity)
}

func recordFallbackSeverity(record osvRecord) string {
	if severity := severityFromMap(record.DatabaseSpecific); severity != "" {
		return severity
	}
	if severity := highestSeverity(record.Severity); severity != "" {
		return severity
	}
	return "medium"
}

// highestSeverity folds an OSV severity array without letting array order
// decide the result. Unsupported entries remain ignorable for compatibility;
// every supported numeric/CVSS v3 score participates and the highest
// normalized tier wins.
func highestSeverity(values []osvSeverity) string {
	highest := ""
	for _, value := range values {
		severity := ""
		if score, ok := numericSeverityScore(value.Score); ok {
			severity = severityFromScore(score)
		} else if score, ok := cvssV3BaseScore(value.Score); ok {
			severity = severityFromScore(score)
		}
		if severityRank(severity) > severityRank(highest) {
			highest = severity
		}
	}
	return highest
}

func severityFromMap(values map[string]any) string {
	for _, key := range []string{"severity", "priority", "urgency"} {
		for existing, raw := range values {
			if !strings.EqualFold(existing, key) {
				continue
			}
			if value, ok := raw.(string); ok {
				if severity := normalizeSeverity(value); severity != "" {
					return severity
				}
			}
		}
	}
	return ""
}

func normalizeSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical", "urgent":
		return "critical"
	case "high", "important":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low", "minor", "negligible":
		return "low"
	default:
		return ""
	}
}

func severityFromScore(score float64) string {
	switch {
	case score >= 9:
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	default:
		return "low"
	}
}

func severityRank(severity string) int {
	switch severity {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 1
	}
}

func primaryCVE(id string, aliases []string) string {
	if validMatcherOutputText(id, 1, maxPrimaryCVELen) && strings.HasPrefix(strings.ToUpper(id), "CVE-") {
		return id
	}
	for _, alias := range aliases {
		if validMatcherOutputText(alias, 1, maxPrimaryCVELen) && strings.HasPrefix(strings.ToUpper(alias), "CVE-") {
			return alias
		}
	}
	return ""
}

func boundedAliases(in []string) []string {
	out := make([]string, 0, min(len(in), maxAliases))
	for _, alias := range in {
		alias = strings.TrimSpace(alias)
		if !validMatcherOutputText(alias, 1, maxAliasLen) {
			continue
		}
		position := sort.SearchStrings(out, alias)
		if position < len(out) && out[position] == alias {
			continue
		}
		if len(out) < maxAliases {
			out = append(out, "")
			copy(out[position+1:], out[position:len(out)-1])
			out[position] = alias
			continue
		}
		if position >= maxAliases {
			continue
		}
		copy(out[position+1:], out[position:len(out)-1])
		out[position] = alias
	}
	return out
}

// truncate 先清除边缘空白，再按 UTF-8 字节预算保留最长完整 rune 前缀。
// 禁止直接 value[:max] 产生非法成功值，也不追加省略号扩张固定预算。
func truncate(value string, max int) string {
	value = strings.TrimSpace(value)
	if len(value) <= max {
		return value
	}
	cutoff := max
	for cutoff > 0 && !utf8.RuneStart(value[cutoff]) {
		cutoff--
	}
	return value[:cutoff]
}

// validMatcherOutputText 与 scan Processor 的 boundedSafeText 保持同一成功值
// 语义。这里不能导入scan包；两侧的字节预算由本包常量显式对齐。
func validMatcherOutputText(value string, minBytes, maxBytes int) bool {
	if len(value) < minBytes || len(value) > maxBytes || !utf8.ValidString(value) ||
		strings.TrimSpace(value) != value {
		return false
	}
	return !strings.ContainsAny(value, "\x00\r\n")
}

func boundedOptionalMatcherText(value string, maxBytes int) string {
	value = truncate(value, maxBytes)
	if !validMatcherOutputText(value, 0, maxBytes) {
		return ""
	}
	return value
}
