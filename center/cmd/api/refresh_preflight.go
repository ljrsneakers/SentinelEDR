package main

import (
	"context"
	"errors"

	"github.com/sentineledr/center/internal/storage"
)

var errRefreshKeyIdentityPreflight = errors.New("refresh key identity preflight failed")

type refreshKeyIdentityStore interface {
	CheckRefreshKeyring(context.Context, []byte, []byte) (storage.RefreshKeyIdentityStatus, error)
}

type refreshKeyIdentityService interface {
	ActiveKeyIdentity() ([]byte, error)
	PreviousKeyIdentity() ([]byte, error)
}

// preflightRefreshKeyIdentity在HTTP监听前把本副本配置与数据库权威状态机比较。
// 身份是非秘密摘要，但失败仍统一折叠为固定类别，避免轮换阶段进入启动日志。
func preflightRefreshKeyIdentity(
	ctx context.Context, store refreshKeyIdentityStore, service refreshKeyIdentityService,
) error {
	if ctx == nil || store == nil || service == nil {
		return errRefreshKeyIdentityPreflight
	}
	activeIdentity, completed := callRefreshActiveIdentity(service)
	if !completed {
		return errRefreshKeyIdentityPreflight
	}
	defer clear(activeIdentity)
	previousIdentity, completed := callRefreshPreviousIdentity(service)
	if !completed {
		return errRefreshKeyIdentityPreflight
	}
	defer clear(previousIdentity)
	status, completed := callRefreshKeyringCheck(ctx, store, activeIdentity, previousIdentity)
	if !completed || status != storage.RefreshKeyIdentityVerified {
		return errRefreshKeyIdentityPreflight
	}
	return nil
}

func callRefreshActiveIdentity(service refreshKeyIdentityService) (identity []byte, completed bool) {
	defer func() {
		if recover() != nil {
			clear(identity)
			identity = nil
			completed = false
		}
	}()
	identity, err := service.ActiveKeyIdentity()
	return identity, err == nil
}

func callRefreshPreviousIdentity(service refreshKeyIdentityService) (identity []byte, completed bool) {
	defer func() {
		if recover() != nil {
			clear(identity)
			identity = nil
			completed = false
		}
	}()
	identity, err := service.PreviousKeyIdentity()
	return identity, err == nil
}

func callRefreshKeyringCheck(
	ctx context.Context, store refreshKeyIdentityStore, activeIdentity, previousIdentity []byte,
) (status storage.RefreshKeyIdentityStatus, completed bool) {
	defer func() {
		if recover() != nil {
			status = storage.RefreshKeyIdentityMismatch
			completed = false
		}
	}()
	status, err := store.CheckRefreshKeyring(ctx, activeIdentity, previousIdentity)
	return status, err == nil
}
