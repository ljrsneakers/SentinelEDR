package storage

// Refresh主密钥只以域分离后的非秘密稳定身份进入数据库。数据库状态机负责
// prepare/activate/finalize，应用配置中的active/previous槽位名不构成权威事实。

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
)

const refreshKeyIdentityBytes = 32

var ErrInvalidRefreshKeyIdentity = errors.New("storage: invalid refresh key identity state")

type RefreshKeyIdentityStatus int16

const (
	RefreshKeyIdentityMismatch RefreshKeyIdentityStatus = 0
	RefreshKeyIdentityVerified RefreshKeyIdentityStatus = 1
)

// CheckRefreshKeyring调用0047定义的PostgreSQL权威状态机。other在prepare
// 阶段表示next，在activate阶段表示previous；nil other只允许稳定单钥或全部
// 旧family依赖归零后的原子退役。
func (p *Postgres) CheckRefreshKeyring(
	ctx context.Context, activeIdentity, otherIdentity []byte,
) (RefreshKeyIdentityStatus, error) {
	if len(activeIdentity) != refreshKeyIdentityBytes ||
		(len(otherIdentity) != 0 && (len(otherIdentity) != refreshKeyIdentityBytes ||
			hmac.Equal(activeIdentity, otherIdentity))) {
		return RefreshKeyIdentityMismatch, ErrInvalidRefreshKeyIdentity
	}
	var other any
	if len(otherIdentity) != 0 {
		other = otherIdentity
	}
	var raw int16
	if err := p.pool.QueryRow(ctx, `
		SELECT public.sentineledr_check_or_bind_refresh_keyring($1::bytea,$2::bytea)`,
		activeIdentity, other,
	).Scan(&raw); err != nil {
		return RefreshKeyIdentityMismatch, fmt.Errorf("storage: check refresh keyring: %w", err)
	}
	status := RefreshKeyIdentityStatus(raw)
	if status != RefreshKeyIdentityMismatch && status != RefreshKeyIdentityVerified {
		return RefreshKeyIdentityMismatch, ErrInvalidRefreshKeyIdentity
	}
	return status, nil
}
