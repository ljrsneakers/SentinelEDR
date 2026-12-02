package storage

// 本文件是带外管理员使用的全局 MFA previous 主密钥退役就绪读面。数据库函数
// 只返回阶段与聚合数量；稳定身份、用户、密文和恢复摘要均不得被物化到应用。

import (
	"context"
	"errors"
	"fmt"
)

var ErrInvalidMFAKeyRetirementStatus = errors.New("storage: invalid mfa key retirement status")

type MFAKeyRetirementPhase int16

const (
	MFAKeyRetirementInvalid        MFAKeyRetirementPhase = 0
	MFAKeyRetirementSingleKey      MFAKeyRetirementPhase = 1
	MFAKeyRetirementPrepared       MFAKeyRetirementPhase = 2
	MFAKeyRetirementActivePrevious MFAKeyRetirementPhase = 3
)

type MFAKeyRetirementStatus struct {
	Phase                MFAKeyRetirementPhase
	PreviousTOTP         int64
	PreviousRecoverySets int64
}

func (s MFAKeyRetirementStatus) Ready() bool {
	return s.Phase == MFAKeyRetirementActivePrevious && s.PreviousTOTP == 0 &&
		s.PreviousRecoverySets == 0
}

func (s MFAKeyRetirementStatus) PhaseName() string {
	switch s.Phase {
	case MFAKeyRetirementSingleKey:
		return "single_key"
	case MFAKeyRetirementPrepared:
		return "prepared"
	case MFAKeyRetirementActivePrevious:
		return "active_previous"
	default:
		return "invalid"
	}
}

type MFAKeyRetirementReader interface {
	GlobalMFAKeyRetirementStatus(context.Context) (MFAKeyRetirementStatus, error)
}

func (p *Postgres) GlobalMFAKeyRetirementStatus(ctx context.Context) (MFAKeyRetirementStatus, error) {
	var raw int16
	var result MFAKeyRetirementStatus
	if err := p.pool.QueryRow(ctx, `SELECT phase,previous_totp,previous_recovery_sets
	      FROM public.sentineledr_admin_mfa_key_retirement_status()`).Scan(
		&raw, &result.PreviousTOTP, &result.PreviousRecoverySets,
	); err != nil {
		return MFAKeyRetirementStatus{}, fmt.Errorf("storage: read mfa key retirement status: %w", err)
	}
	result.Phase = MFAKeyRetirementPhase(raw)
	if result.Phase < MFAKeyRetirementSingleKey || result.Phase > MFAKeyRetirementActivePrevious ||
		result.PreviousTOTP < 0 || result.PreviousTOTP > MaxLoginGeneration ||
		result.PreviousRecoverySets < 0 || result.PreviousRecoverySets > MaxLoginGeneration ||
		(result.Phase != MFAKeyRetirementActivePrevious &&
			(result.PreviousTOTP != 0 || result.PreviousRecoverySets != 0)) {
		return MFAKeyRetirementStatus{}, ErrInvalidMFAKeyRetirementStatus
	}
	return result, nil
}

var _ MFAKeyRetirementReader = (*Postgres)(nil)
