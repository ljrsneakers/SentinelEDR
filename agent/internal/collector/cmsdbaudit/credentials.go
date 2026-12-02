package cmsdbaudit

import (
	"bytes"
	"encoding/json"
	"io"
	"unicode/utf8"
)

type credentialDocument struct {
	CMS                   string   `json:"cms"`
	SiteRoot              string   `json:"site_root"`
	Socket                string   `json:"socket"`
	Database              string   `json:"database"`
	Username              string   `json:"username"`
	Password              string   `json:"password"`
	TablePrefix           string   `json:"table_prefix"`
	ExpectedAdmins        []string `json:"expected_admins"`
	ExpectedActivePlugins []string `json:"expected_active_plugins"`
}

func loadTarget(filename string) (target, error) {
	raw, err := readCredentialFile(filename, maxCredentialBytes)
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		return target{}, errInvalidCredential
	}
	var document credentialDocument
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return target{}, errInvalidCredential
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return target{}, errInvalidCredential
	}
	return validateAndFreezeTarget(target(document))
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var extra any
	err := decoder.Decode(&extra)
	if err == io.EOF {
		return nil
	}
	return errInvalidCredential
}
