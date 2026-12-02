package storage

func ValidateAlertChannelCredential(value AlertChannelCredential) error {
	if !ValidLoginUUID(value.OrgID) ||
		(value.Kind != AlertChannelTelegram && value.Kind != AlertChannelWebhook && value.Kind != AlertChannelEmail) ||
		value.Version < 1 || value.Version > MaxAlertPolicyVersion ||
		len(value.Ciphertext) > MaxAlertCredentialCiphertext ||
		len(value.Nonce) > MaxAlertCredentialNonceBytes ||
		(len(value.Ciphertext) == 0) != (len(value.Nonce) == 0) ||
		!value.Managed && len(value.Ciphertext) != 0 {
		return ErrInvalidAlertChannelCredentialResult
	}
	if !value.UpdatedAt.IsZero() {
		if _, err := value.UpdatedAt.MarshalJSON(); err != nil {
			return ErrInvalidAlertChannelCredentialResult
		}
	}
	return nil
}

func validateAlertChannelCredentialWrite(in AlertChannelCredentialWrite) error {
	value := AlertChannelCredential{OrgID: in.OrgID, Kind: in.Kind, Managed: true,
		Ciphertext: in.Ciphertext, Nonce: in.Nonce, Version: in.ExpectedVersion}
	if in.ExpectedVersion < 1 || in.ExpectedVersion >= MaxAlertPolicyVersion ||
		!ValidLoginUUID(in.ActorUserID) {
		return ErrInvalidAlertChannelCredentialResult
	}
	return ValidateAlertChannelCredential(value)
}
