package storage

import "errors"

const (
	MaxHoneypotBaselineDecoys        = 256
	MaxHoneypotUnreadableDirectories = 4096
	// MaxHoneypotDiscoveryEntries 与采集器 hpMaxEntries 及 0107 View 的 1..4096 同步。
	MaxHoneypotDiscoveryEntries = 4096
)

var ErrInvalidHoneypotEventEvidence = errors.New("invalid honeypot event evidence")

func ValidateHoneypotEventEvidence(item HoneypotEventEvidence) error {
	if !ValidEventAssetID(item.EventID) || !validFindingTime(item.CreatedAt) {
		return ErrInvalidHoneypotEventEvidence
	}
	if item.Kind != HoneypotEventKindCapacityExceeded && (item.MaxEntries != nil || item.MaxDecoys != nil) {
		return ErrInvalidHoneypotEventEvidence
	}
	switch item.Kind {
	case HoneypotEventKindBaseline:
		if item.DecoyCount == nil || *item.DecoyCount < 0 || *item.DecoyCount > MaxHoneypotBaselineDecoys ||
			!honeypotOperationalFieldsEmpty(item) || !honeypotTripwireFieldsEmpty(item) {
			return ErrInvalidHoneypotEventEvidence
		}
	case HoneypotEventKindVisibilityDegraded:
		if item.DecoyCount != nil || item.UnreadableDirectoryCount == nil ||
			*item.UnreadableDirectoryCount < 1 || *item.UnreadableDirectoryCount > MaxHoneypotUnreadableDirectories ||
			item.CarriedForward == nil || *item.CarriedForward < 0 || *item.CarriedForward > MaxHoneypotBaselineDecoys ||
			!honeypotTripwireFieldsEmpty(item) {
			return ErrInvalidHoneypotEventEvidence
		}
	case HoneypotEventKindCapacityExceeded:
		if item.MaxEntries == nil || *item.MaxEntries < 1 || *item.MaxEntries > MaxHoneypotDiscoveryEntries ||
			item.MaxDecoys == nil || *item.MaxDecoys < 1 || *item.MaxDecoys > MaxHoneypotBaselineDecoys ||
			item.DecoyCount != nil || !honeypotOperationalFieldsEmpty(item) || !honeypotTripwireFieldsEmpty(item) {
			return ErrInvalidHoneypotEventEvidence
		}
	default:
		if item.DecoyCount != nil || item.UnreadableDirectoryCount != nil || item.CarriedForward != nil ||
			!validHoneypotTripwireIdentity(item) {
			return ErrInvalidHoneypotEventEvidence
		}
		if !validHoneypotVariant(item) {
			return ErrInvalidHoneypotEventEvidence
		}
	}
	return nil
}

func honeypotOperationalFieldsEmpty(item HoneypotEventEvidence) bool {
	return item.UnreadableDirectoryCount == nil && item.CarriedForward == nil
}

func honeypotTripwireFieldsEmpty(item HoneypotEventEvidence) bool {
	return item.Rule == "" && item.AttackType == "" && item.DecoyKind == "" && item.FilePath == "" &&
		item.OldATimeUnix == nil && item.NewATimeUnix == nil && item.OldSizeBytes == nil && item.NewSizeBytes == nil &&
		item.OldMTimeUnix == nil && item.NewMTimeUnix == nil && item.OldCTimeUnix == nil && item.NewCTimeUnix == nil &&
		item.OldMode == nil && item.NewMode == nil && item.InodeChanged == nil &&
		item.LastSizeBytes == nil && item.LastMTimeUnix == nil
}

func validHoneypotTripwireIdentity(item HoneypotEventEvidence) bool {
	if !validFIMPath(item.FilePath) || !validHoneypotDecoyKind(item.DecoyKind) {
		return false
	}
	wantRule, wantAttack := "", ""
	switch item.Kind {
	case HoneypotEventKindRead:
		wantRule, wantAttack = "hp_decoy_read", "honeypot_read"
	case HoneypotEventKindModified:
		wantRule, wantAttack = "hp_decoy_modified", "honeypot_write"
	case HoneypotEventKindDeleted:
		wantRule, wantAttack = "hp_decoy_deleted", "honeypot_delete"
	case HoneypotEventKindIntruder:
		wantRule, wantAttack = "hp_dir_intruder", "honeypot_new"
	default:
		return false
	}
	return item.Rule == wantRule && item.AttackType == wantAttack
}

func validHoneypotVariant(item HoneypotEventEvidence) bool {
	switch item.Kind {
	case HoneypotEventKindRead:
		return item.OldATimeUnix != nil && item.NewATimeUnix != nil &&
			validHoneypotTime(*item.OldATimeUnix) && validHoneypotTime(*item.NewATimeUnix) &&
			*item.NewATimeUnix > *item.OldATimeUnix && honeypotNonReadFieldsEmpty(item)
	case HoneypotEventKindModified:
		if item.OldSizeBytes == nil || item.NewSizeBytes == nil || item.OldMTimeUnix == nil ||
			item.NewMTimeUnix == nil || item.OldCTimeUnix == nil || item.NewCTimeUnix == nil ||
			item.OldMode == nil || item.NewMode == nil || item.InodeChanged == nil ||
			!validHoneypotSize(*item.OldSizeBytes) || !validHoneypotSize(*item.NewSizeBytes) ||
			!validHoneypotTime(*item.OldMTimeUnix) || !validHoneypotTime(*item.NewMTimeUnix) ||
			!validHoneypotTime(*item.OldCTimeUnix) || !validHoneypotTime(*item.NewCTimeUnix) ||
			item.OldATimeUnix != nil || item.NewATimeUnix != nil || item.LastSizeBytes != nil || item.LastMTimeUnix != nil {
			return false
		}
		return *item.OldSizeBytes != *item.NewSizeBytes || *item.OldMTimeUnix != *item.NewMTimeUnix ||
			*item.OldCTimeUnix != *item.NewCTimeUnix || *item.OldMode != *item.NewMode || *item.InodeChanged
	case HoneypotEventKindDeleted:
		return item.LastSizeBytes != nil && item.LastMTimeUnix != nil &&
			validHoneypotSize(*item.LastSizeBytes) && validHoneypotTime(*item.LastMTimeUnix) &&
			honeypotNonDeleteFieldsEmpty(item)
	case HoneypotEventKindIntruder:
		return item.NewSizeBytes != nil && item.NewMTimeUnix != nil &&
			validHoneypotSize(*item.NewSizeBytes) && validHoneypotTime(*item.NewMTimeUnix) &&
			honeypotNonIntruderFieldsEmpty(item)
	default:
		return false
	}
}

func honeypotNonReadFieldsEmpty(item HoneypotEventEvidence) bool {
	return item.OldSizeBytes == nil && item.NewSizeBytes == nil && item.OldMTimeUnix == nil && item.NewMTimeUnix == nil &&
		item.OldCTimeUnix == nil && item.NewCTimeUnix == nil && item.OldMode == nil && item.NewMode == nil &&
		item.InodeChanged == nil && item.LastSizeBytes == nil && item.LastMTimeUnix == nil
}

func honeypotNonDeleteFieldsEmpty(item HoneypotEventEvidence) bool {
	return item.OldATimeUnix == nil && item.NewATimeUnix == nil && item.OldSizeBytes == nil && item.NewSizeBytes == nil &&
		item.OldMTimeUnix == nil && item.NewMTimeUnix == nil && item.OldCTimeUnix == nil && item.NewCTimeUnix == nil &&
		item.OldMode == nil && item.NewMode == nil && item.InodeChanged == nil
}

func honeypotNonIntruderFieldsEmpty(item HoneypotEventEvidence) bool {
	return item.OldATimeUnix == nil && item.NewATimeUnix == nil && item.OldSizeBytes == nil &&
		item.OldMTimeUnix == nil && item.OldCTimeUnix == nil && item.NewCTimeUnix == nil &&
		item.OldMode == nil && item.NewMode == nil && item.InodeChanged == nil &&
		item.LastSizeBytes == nil && item.LastMTimeUnix == nil
}

func validHoneypotDecoyKind(value string) bool {
	return value == "credentials" || value == "backup" || value == "config" || value == "db_dump"
}

func validHoneypotSize(value int64) bool {
	return value >= 0 && value <= maxFIMSafeInteger
}

func validHoneypotTime(value int64) bool {
	return value >= -maxFIMSafeInteger && value <= maxFIMSafeInteger
}
