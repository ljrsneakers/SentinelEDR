package storage

// MFA主密钥的数据库身份绑定与双钥轮换。数据库只保存域分离的非秘密身份；
// 首次绑定若已存在MFA材料，API还必须先成功认证一条有界AEAD样本，再把同一行
// 事实交给受限函数作CAS。轮换状态由数据库的稳定身份决定，不持久化配置槽位名。

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

const (
	mfaKeyIdentityBytes = 32
	mfaProofCipherBytes = 36
	mfaProofNonceBytes  = 12
)

var ErrInvalidMFAKeyIdentity = errors.New("storage: invalid mfa key identity state")

type MFAKeyIdentityStatus int16

const (
	MFAKeyIdentityMismatch      MFAKeyIdentityStatus = 0
	MFAKeyIdentityVerified      MFAKeyIdentityStatus = 1
	MFAKeyIdentityProofRequired MFAKeyIdentityStatus = 2
)

// MFAKeyProof 是首次绑定legacy数据库时唯一允许物化的有界证明样本。Ciphertext
// 和Nonce仍是密文材料；调用方不得记录、响应或长期缓存它们。
type MFAKeyProof struct {
	OrgID      string
	UserID     string
	Ciphertext []byte
	Nonce      []byte
}

// LoadMFAKeyProof 只读取一条结构完整的MFA密文。没有候选不是成功绑定证明；受限
// 数据库函数会在同一事务锁下自行判断数据库是否确实没有任何MFA材料。
func (p *Postgres) LoadMFAKeyProof(ctx context.Context) (MFAKeyProof, error) {
	var proof MFAKeyProof
	err := p.pool.QueryRow(ctx, `
		SELECT org_id::text,id::text,mfa_secret_ciphertext,mfa_secret_nonce
		  FROM users
		 WHERE mfa_secret_ciphertext IS NOT NULL
		   AND mfa_secret_nonce IS NOT NULL
		   AND octet_length(mfa_secret_ciphertext)=36
		   AND octet_length(mfa_secret_nonce)=12
		 ORDER BY id
		 LIMIT 1`,
	).Scan(&proof.OrgID, &proof.UserID, &proof.Ciphertext, &proof.Nonce)
	if errors.Is(err, pgx.ErrNoRows) {
		return MFAKeyProof{}, nil
	}
	if err != nil {
		return MFAKeyProof{}, fmt.Errorf("storage: load mfa key proof: %w", err)
	}
	if !validMFAKeyProof(proof) {
		return MFAKeyProof{}, ErrInvalidMFAKeyIdentity
	}
	return proof, nil
}

// CheckMFAKeyIdentity 调用迁移0041定义的受限函数。nil proof用于普通比较或空库
// 首绑；非nil proof只能在调用方已经成功认证其AEAD后使用。
func (p *Postgres) CheckMFAKeyIdentity(
	ctx context.Context, identity []byte, proof *MFAKeyProof,
) (MFAKeyIdentityStatus, error) {
	if len(identity) != mfaKeyIdentityBytes {
		return MFAKeyIdentityMismatch, ErrInvalidMFAKeyIdentity
	}
	var orgID, userID, ciphertext, nonce any
	if proof != nil {
		if !validMFAKeyProof(*proof) {
			return MFAKeyIdentityMismatch, ErrInvalidMFAKeyIdentity
		}
		orgID = proof.OrgID
		userID = proof.UserID
		ciphertext = proof.Ciphertext
		nonce = proof.Nonce
	}
	var raw int16
	if err := p.pool.QueryRow(ctx, `
		SELECT public.sentineledr_check_or_bind_mfa_key_identity(
		  $1::bytea,$2::uuid,$3::uuid,$4::bytea,$5::bytea)`,
		identity, orgID, userID, ciphertext, nonce,
	).Scan(&raw); err != nil {
		return MFAKeyIdentityMismatch, fmt.Errorf("storage: check mfa key identity: %w", err)
	}
	status := MFAKeyIdentityStatus(raw)
	if status != MFAKeyIdentityMismatch && status != MFAKeyIdentityVerified &&
		status != MFAKeyIdentityProofRequired {
		return MFAKeyIdentityMismatch, ErrInvalidMFAKeyIdentity
	}
	return status, nil
}

// CheckMFAKeyring调用0044的prepare/activate/finalize状态机。other在prepare
// 阶段表示next，在activate阶段表示previous；数据库状态而不是槽位名称决定
// 唯一合法转换。nil other只允许稳定单钥或旧依赖已归零后的原子退役。
func (p *Postgres) CheckMFAKeyring(
	ctx context.Context, activeIdentity, otherIdentity []byte, proof *MFAKeyProof,
) (MFAKeyIdentityStatus, error) {
	if len(activeIdentity) != mfaKeyIdentityBytes ||
		(len(otherIdentity) != 0 && (len(otherIdentity) != mfaKeyIdentityBytes ||
			hmac.Equal(activeIdentity, otherIdentity))) {
		return MFAKeyIdentityMismatch, ErrInvalidMFAKeyIdentity
	}
	var other, orgID, userID, ciphertext, nonce any
	if len(otherIdentity) != 0 {
		other = otherIdentity
	}
	if proof != nil {
		if !validMFAKeyProof(*proof) {
			return MFAKeyIdentityMismatch, ErrInvalidMFAKeyIdentity
		}
		orgID, userID = proof.OrgID, proof.UserID
		ciphertext, nonce = proof.Ciphertext, proof.Nonce
	}
	var raw int16
	if err := p.pool.QueryRow(ctx, `
		SELECT public.sentineledr_check_or_bind_mfa_keyring(
		  $1::bytea,$2::bytea,$3::uuid,$4::uuid,$5::bytea,$6::bytea)`,
		activeIdentity, other, orgID, userID, ciphertext, nonce,
	).Scan(&raw); err != nil {
		return MFAKeyIdentityMismatch, fmt.Errorf("storage: check mfa keyring: %w", err)
	}
	status := MFAKeyIdentityStatus(raw)
	if status != MFAKeyIdentityMismatch && status != MFAKeyIdentityVerified &&
		status != MFAKeyIdentityProofRequired {
		return MFAKeyIdentityMismatch, ErrInvalidMFAKeyIdentity
	}
	return status, nil
}

func validMFAKeyProof(proof MFAKeyProof) bool {
	return validFindingUUID(proof.OrgID) && validFindingUUID(proof.UserID) &&
		len(proof.Ciphertext) == mfaProofCipherBytes && len(proof.Nonce) == mfaProofNonceBytes
}
