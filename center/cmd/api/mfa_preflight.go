package main

import (
	"context"
	"errors"

	"github.com/sentineledr/center/internal/storage"
)

var errMFAKeyIdentityPreflight = errors.New("mfa key identity preflight failed")

const mfaPreflightPlainSecretBytes = 20

type mfaKeyIdentityStore interface {
	LoadMFAKeyProof(context.Context) (storage.MFAKeyProof, error)
	CheckMFAKeyring(context.Context, []byte, []byte, *storage.MFAKeyProof) (storage.MFAKeyIdentityStatus, error)
}

type mfaKeyIdentityService interface {
	KeyIdentity() ([]byte, error)
	PreviousKeyIdentity() ([]byte, error)
	OpenSecret(string, string, []byte, []byte) ([]byte, error)
}

// preflightMFAKeyIdentity 在HTTP监听前证明本副本的MFA主密钥与数据库绑定一致。
// legacy数据库只有在当前密钥成功认证一条既有AEAD密文后才能首次认领；所有错误
// 都折叠为固定类别，避免密钥身份、密文或数据库状态进入启动日志。
func preflightMFAKeyIdentity(
	ctx context.Context, store mfaKeyIdentityStore, service mfaKeyIdentityService,
) error {
	if ctx == nil || store == nil || service == nil {
		return errMFAKeyIdentityPreflight
	}
	identity, err := service.KeyIdentity()
	if err != nil {
		return errMFAKeyIdentityPreflight
	}
	defer clear(identity)
	otherIdentity, err := service.PreviousKeyIdentity()
	if err != nil {
		return errMFAKeyIdentityPreflight
	}
	defer clear(otherIdentity)
	status, err := store.CheckMFAKeyring(ctx, identity, otherIdentity, nil)
	if err != nil {
		return errMFAKeyIdentityPreflight
	}
	switch status {
	case storage.MFAKeyIdentityVerified:
		return nil
	case storage.MFAKeyIdentityMismatch:
		return errMFAKeyIdentityPreflight
	case storage.MFAKeyIdentityProofRequired:
		// Continue below.
	default:
		return errMFAKeyIdentityPreflight
	}

	proof, err := store.LoadMFAKeyProof(ctx)
	if err != nil {
		return errMFAKeyIdentityPreflight
	}
	defer clear(proof.Ciphertext)
	defer clear(proof.Nonce)
	plain, err := service.OpenSecret(proof.OrgID, proof.UserID, proof.Ciphertext, proof.Nonce)
	if err != nil || len(plain) != mfaPreflightPlainSecretBytes {
		clear(plain)
		return errMFAKeyIdentityPreflight
	}
	clear(plain)
	status, err = store.CheckMFAKeyring(ctx, identity, otherIdentity, &proof)
	if err != nil || status != storage.MFAKeyIdentityVerified {
		return errMFAKeyIdentityPreflight
	}
	return nil
}
