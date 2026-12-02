package storage

import (
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// 动态成本限制在256KiB，覆盖encoding/json最坏HTML转义后仍能落入API共用2MiB信封。
	MaxEventAssetListBatchBytes = 256 << 10
	MaxEventAssetTitleBytes     = 4 << 10
	eventAssetFixedCost         = 192
)

// ErrInvalidEventAssetResult 是事件索引输入或不可信成功值违反边界时的固定类别。
var ErrInvalidEventAssetResult = errors.New("invalid event asset result")

func ValidEventAssetID(value string) bool {
	n, err := strconv.ParseInt(value, 10, 64)
	return err == nil && n > 0 && strconv.FormatInt(n, 10) == value
}

func ValidEventAssetType(value string) bool {
	_, ok := validEventTypes[value]
	return ok
}

func ValidateEventAssetQuery(q EventAssetQuery) error {
	if !ValidLoginUUID(q.OrgID) ||
		(q.ServerID != "" && !ValidLoginUUID(q.ServerID)) ||
		(q.SiteID != "" && !ValidLoginUUID(q.SiteID)) ||
		(q.Type != "" && !ValidEventAssetType(q.Type)) ||
		q.Before.IsZero() != (q.BeforeID == "") ||
		(!q.Before.IsZero() && (!validFindingTime(q.Before) || !ValidEventAssetID(q.BeforeID))) ||
		(!q.From.IsZero() && !validFindingTime(q.From)) ||
		(!q.Until.IsZero() && !validFindingTime(q.Until)) ||
		(!q.From.IsZero() && !q.Until.IsZero() && !q.From.Before(q.Until)) {
		return ErrInvalidEventAssetResult
	}
	return nil
}

func ValidateEventAsset(item EventAsset) error {
	if _, ok := eventAssetCost(item); !ok {
		return ErrInvalidEventAssetResult
	}
	return nil
}

func ValidateEventAssetList(items []EventAsset, limit int) error {
	limit = ClampEventAssetLimit(limit)
	if len(items) > limit {
		return ErrInvalidEventAssetResult
	}
	used := 0
	seen := make(map[string]struct{}, len(items))
	for i := range items {
		cost, ok := eventAssetCost(items[i])
		identity := eventAssetIdentity(items[i].ID, items[i].CreatedAt)
		_, duplicate := seen[identity]
		if !ok || duplicate || cost > MaxEventAssetListBatchBytes-used ||
			(i > 0 && !eventAssetTupleBefore(items[i-1], items[i])) {
			return ErrInvalidEventAssetResult
		}
		seen[identity] = struct{}{}
		used += cost
	}
	return nil
}

func eventAssetCost(item EventAsset) (int, bool) {
	if !ValidEventAssetID(item.ID) || !ValidLoginUUID(item.ServerID) ||
		!validAssetText(item.Hostname, MaxAssetHostnameBytes, false) ||
		!ValidEventAssetType(item.Type) || !validEventAssetTitle(item.Title) ||
		item.Score < 0 || item.Score > 100 || !validFindingTime(item.CreatedAt) {
		return 0, false
	}
	if _, ok := validSeverities[item.Severity]; !ok {
		return 0, false
	}
	if item.SiteID == "" {
		if item.SiteDomain != "" {
			return 0, false
		}
	} else if !ValidLoginUUID(item.SiteID) ||
		!validSiteText(item.SiteDomain, MaxSiteDomainBytes, false) {
		return 0, false
	}
	return eventAssetFixedCost + len(item.ID) + len(item.ServerID) + len(item.Hostname) +
		len(item.SiteID) + len(item.SiteDomain) + len(item.Type) + len(item.Severity) +
		len(item.Title), true
}

func validEventAssetTitle(value string) bool {
	if value == "" || len(value) > MaxEventAssetTitleBytes || !utf8.ValidString(value) ||
		strings.TrimSpace(value) != value {
		return false
	}
	for _, char := range value {
		if unicode.IsControl(char) {
			return false
		}
	}
	return true
}

func eventAssetTupleBefore(previous, current EventAsset) bool {
	if previous.CreatedAt.After(current.CreatedAt) {
		return true
	}
	if !previous.CreatedAt.Equal(current.CreatedAt) {
		return false
	}
	previousID, previousErr := strconv.ParseInt(previous.ID, 10, 64)
	currentID, currentErr := strconv.ParseInt(current.ID, 10, 64)
	return previousErr == nil && currentErr == nil && previousID > currentID
}

func eventAssetIdentity(id string, createdAt time.Time) string {
	return id + "@" + createdAt.UTC().Format(time.RFC3339Nano)
}
