package storage

import (
	"errors"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxFIMEventPathBytes = 4 << 10
	MaxFIMBaselineFiles  = 200_000
	maxFIMSafeInteger    = int64(9_007_199_254_740_991)
)

var ErrInvalidFIMEventEvidence = errors.New("invalid fim event evidence")

func ValidateFIMEventEvidence(item FIMEventEvidence) error {
	if !ValidEventAssetID(item.EventID) || !validFindingTime(item.CreatedAt) {
		return ErrInvalidFIMEventEvidence
	}
	switch item.Kind {
	case FIMEventKindBaseline:
		if item.FileCount == nil || *item.FileCount < 0 || *item.FileCount > MaxFIMBaselineFiles ||
			item.Operation != "" || item.FilePath != "" || item.Hash != nil ||
			item.PreviousHash != nil || item.HashSkipped != nil || item.Sensitive != nil ||
			item.SizeBytes != nil || item.Mode != nil || item.UID != nil || item.GID != nil ||
			item.Inode != "" || item.MTimeUnix != nil {
			return ErrInvalidFIMEventEvidence
		}
	case FIMEventKindChange:
		if !validFIMOperation(item.Operation) || !validFIMPath(item.FilePath) ||
			item.Hash == nil || !validFIMHash(*item.Hash, true) ||
			item.HashSkipped == nil || item.Sensitive == nil || item.SizeBytes == nil ||
			item.Mode == nil || item.UID == nil || item.GID == nil || item.MTimeUnix == nil ||
			*item.SizeBytes < 0 || *item.SizeBytes > maxFIMSafeInteger ||
			*item.MTimeUnix < -maxFIMSafeInteger || *item.MTimeUnix > maxFIMSafeInteger ||
			!validFIMInode(item.Inode) || item.FileCount != nil {
			return ErrInvalidFIMEventEvidence
		}
		if *item.HashSkipped && *item.Hash != "" {
			return ErrInvalidFIMEventEvidence
		}
		switch item.Operation {
		case FIMOperationModified:
			if item.PreviousHash == nil || !validFIMHash(*item.PreviousHash, true) ||
				(*item.Hash != "" && *item.PreviousHash != "" && *item.Hash == *item.PreviousHash) {
				return ErrInvalidFIMEventEvidence
			}
		case FIMOperationAdded, FIMOperationDeleted, FIMOperationAttributes:
			if item.PreviousHash != nil {
				return ErrInvalidFIMEventEvidence
			}
		}
	default:
		return ErrInvalidFIMEventEvidence
	}
	return nil
}

func validFIMOperation(value string) bool {
	return value == FIMOperationAdded || value == FIMOperationModified || value == FIMOperationDeleted ||
		value == FIMOperationAttributes
}

func validFIMPath(value string) bool {
	if value == "" || len(value) > MaxFIMEventPathBytes || !utf8.ValidString(value) ||
		!path.IsAbs(value) || path.Clean(value) != value {
		return false
	}
	for _, char := range value {
		if unicode.IsControl(char) {
			return false
		}
	}
	return true
}

func validFIMHash(value string, allowEmpty bool) bool {
	if value == "" {
		return allowEmpty
	}
	if len(value) != 64 {
		return false
	}
	for _, char := range value {
		if !strings.ContainsRune("0123456789abcdef", char) {
			return false
		}
	}
	return true
}

func validFIMInode(value string) bool {
	if value == "0" {
		return true
	}
	if value == "" || value[0] == '0' || len(value) > 20 {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}
