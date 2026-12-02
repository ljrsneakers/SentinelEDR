package storage

import (
	"errors"
	"testing"
	"time"
)

func TestValidateLoginHistoryRejectsBadSuccessPages(t *testing.T) {
	now := time.Date(2026, 8, 21, 1, 2, 3, 0, time.UTC)
	valid := LoginHistoryEntry{OrgID: testLoginOrgID, UserID: testLoginUserID,
		Generation: 2, Method: LoginMethodPassword,
		SessionKind: LoginSessionFull, OccurredAt: now}
	for _, entries := range [][]LoginHistoryEntry{
		{{OrgID: valid.OrgID, UserID: valid.UserID, Generation: 0, Method: valid.Method, SessionKind: valid.SessionKind, OccurredAt: now}},
		{{OrgID: valid.OrgID, UserID: valid.UserID, Generation: 2, Method: "totp", SessionKind: valid.SessionKind, OccurredAt: now}},
		{{OrgID: valid.OrgID, UserID: valid.UserID, Generation: 2, Method: valid.Method, SessionKind: "device", OccurredAt: now}},
		{{OrgID: valid.OrgID, UserID: valid.UserID, Generation: 2, Method: valid.Method, SessionKind: valid.SessionKind}},
		{valid, valid},
		{valid, {OrgID: valid.OrgID, UserID: valid.UserID, Generation: 3, Method: valid.Method, SessionKind: valid.SessionKind, OccurredAt: now}},
	} {
		if err := ValidateLoginHistory(entries, 2); !errors.Is(err, ErrInvalidLoginHistory) {
			t.Fatalf("entries=%#v error=%v", entries, err)
		}
	}
	wrongIdentity := valid
	wrongIdentity.UserID = "99999999-9999-4999-8999-999999999999"
	if err := ValidateLoginHistoryPage([]LoginHistoryEntry{wrongIdentity}, testLoginOrgID, testLoginUserID, 0, 1); !errors.Is(err, ErrInvalidLoginHistory) {
		t.Fatalf("wrong identity error=%v", err)
	}
}
