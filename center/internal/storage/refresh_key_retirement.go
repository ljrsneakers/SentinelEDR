package storage

// 本文件是带外管理员使用的全局Refresh previous主密钥退役就绪读面。数据库
// 只返回阶段与聚合数量；稳定身份、会话、用户和摘要均不得进入应用结果。

import (
	"context"
	"errors"
	"fmt"
)

var ErrInvalidRefreshKeyRetirementStatus = errors.New("storage: invalid refresh key retirement status")

type RefreshKeyRetirementPhase int16

const (
	RefreshKeyRetirementInvalid        RefreshKeyRetirementPhase = 0
	RefreshKeyRetirementSingleKey      RefreshKeyRetirementPhase = 1
	RefreshKeyRetirementPrepared       RefreshKeyRetirementPhase = 2
	RefreshKeyRetirementActivePrevious RefreshKeyRetirementPhase = 3
)

type RefreshKeyRetirementStatus struct {
	Phase                RefreshKeyRetirementPhase
	PreviousLiveFamilies int64
	UnknownLiveFamilies  int64
}

func (s RefreshKeyRetirementStatus) Ready() bool {
	return s.Phase == RefreshKeyRetirementActivePrevious && s.PreviousLiveFamilies == 0 &&
		s.UnknownLiveFamilies == 0
}

func (s RefreshKeyRetirementStatus) PhaseName() string {
	switch s.Phase {
	case RefreshKeyRetirementSingleKey:
		return "single_key"
	case RefreshKeyRetirementPrepared:
		return "prepared"
	case RefreshKeyRetirementActivePrevious:
		return "active_previous"
	default:
		return "invalid"
	}
}

type RefreshKeyRetirementReader interface {
	GlobalRefreshKeyRetirementStatus(context.Context) (RefreshKeyRetirementStatus, error)
}

func (p *Postgres) GlobalRefreshKeyRetirementStatus(ctx context.Context) (RefreshKeyRetirementStatus, error) {
	var raw int16
	var result RefreshKeyRetirementStatus
	if err := p.pool.QueryRow(ctx, `SELECT phase,previous_live_families,unknown_live_families
	      FROM public.sentineledr_admin_refresh_key_retirement_status()`).Scan(
		&raw, &result.PreviousLiveFamilies, &result.UnknownLiveFamilies,
	); err != nil {
		return RefreshKeyRetirementStatus{}, fmt.Errorf("storage: read refresh key retirement status: %w", err)
	}
	result.Phase = RefreshKeyRetirementPhase(raw)
	if result.Phase < RefreshKeyRetirementSingleKey || result.Phase > RefreshKeyRetirementActivePrevious ||
		result.PreviousLiveFamilies < 0 || result.PreviousLiveFamilies > MaxLoginGeneration ||
		result.UnknownLiveFamilies < 0 || result.UnknownLiveFamilies > MaxLoginGeneration ||
		(result.Phase != RefreshKeyRetirementActivePrevious && result.PreviousLiveFamilies != 0) {
		return RefreshKeyRetirementStatus{}, ErrInvalidRefreshKeyRetirementStatus
	}
	return result, nil
}

var _ RefreshKeyRetirementReader = (*Postgres)(nil)
