package storage

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
	"github.com/sentineledr/center/internal/auth"
)

const validUserWriteHash = "$argon2id$v=19$m=65536,t=1,p=4$" +
	"AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func validUserWriteInput() UpsertUserInput {
	return UpsertUserInput{
		OrgID:        testLoginOrgID,
		Username:     "admin",
		PasswordHash: validUserWriteHash,
		Role:         "owner",
	}
}

func TestValidateUpsertUserInput(t *testing.T) {
	if !auth.ValidPasswordHash(validUserWriteHash) {
		t.Fatal("test PHC must satisfy the production password-hash boundary")
	}
	if err := ValidateUpsertUserInput(validUserWriteInput()); err != nil {
		t.Fatalf("valid input: %v", err)
	}
	exact := validUserWriteInput()
	exact.Username = strings.Repeat("u", MaxLoginUsernameBytes)
	if err := ValidateUpsertUserInput(exact); err != nil {
		t.Fatalf("exact username boundary: %v", err)
	}

	tests := []struct {
		name string
		edit func(*UpsertUserInput)
	}{
		{name: "empty org", edit: func(v *UpsertUserInput) { v.OrgID = "" }},
		{name: "uppercase org", edit: func(v *UpsertUserInput) { v.OrgID = "F1450000-0000-4000-8000-000000000001" }},
		{name: "empty username", edit: func(v *UpsertUserInput) { v.Username = "" }},
		{name: "edge whitespace username", edit: func(v *UpsertUserInput) { v.Username = " admin" }},
		{name: "oversized username", edit: func(v *UpsertUserInput) { v.Username = strings.Repeat("u", MaxLoginUsernameBytes+1) }},
		{name: "invalid utf8 username", edit: func(v *UpsertUserInput) { v.Username = string([]byte{0xff}) }},
		{name: "empty hash", edit: func(v *UpsertUserInput) { v.PasswordHash = "" }},
		{name: "malformed hash", edit: func(v *UpsertUserInput) { v.PasswordHash = "not-a-phc" }},
		{name: "empty role", edit: func(v *UpsertUserInput) { v.Role = "" }},
		{name: "unknown role", edit: func(v *UpsertUserInput) { v.Role = "root" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := validUserWriteInput()
			tt.edit(&input)
			if err := ValidateUpsertUserInput(input); !errors.Is(err, ErrInvalidUserWrite) {
				t.Fatalf("error=%v, want ErrInvalidUserWrite", err)
			}
		})
	}
}

func TestValidateResetUserMFAInput(t *testing.T) {
	valid := ResetUserMFAInput{OrgID: testLoginOrgID, Username: "admin", Approved: true}
	if err := ValidateResetUserMFAInput(valid); err != nil {
		t.Fatalf("valid reset: %v", err)
	}
	tests := []ResetUserMFAInput{
		{},
		{OrgID: "F1450000-0000-4000-8000-000000000001", Username: "admin", Approved: true},
		{OrgID: testLoginOrgID, Username: "", Approved: true},
		{OrgID: testLoginOrgID, Username: " admin", Approved: true},
		{OrgID: testLoginOrgID, Username: strings.Repeat("u", MaxLoginUsernameBytes+1), Approved: true},
		{OrgID: testLoginOrgID, Username: "admin"},
	}
	for _, input := range tests {
		if err := ValidateResetUserMFAInput(input); !errors.Is(err, ErrInvalidAdminMFAReset) {
			t.Fatalf("input=%+v error=%v", input, err)
		}
	}
}

func TestUpsertUserValidatesBeforeBegin(t *testing.T) {
	mock, store := newMock(t)
	input := validUserWriteInput()
	input.Role = ""
	if id, err := store.UpsertUser(context.Background(), input); id != "" || !errors.Is(err, ErrInvalidUserWrite) {
		t.Fatalf("UpsertUser invalid=(%q,%v)", id, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected database call: %v", err)
	}
}

func TestUpsertUserCommitsOnlyCanonicalID(t *testing.T) {
	mock, store := newMock(t)
	input := validUserWriteInput()
	mock.ExpectBegin()
	mock.ExpectExec("INSERT INTO organizations").WithArgs(input.OrgID).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectQuery(`sentineledr_admin_upsert_user`).
		WithArgs(input.OrgID, input.Username, input.PasswordHash, input.Role, false).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(testLoginUserID))
	mock.ExpectCommit()

	id, err := store.UpsertUser(context.Background(), input)
	if err != nil || id != testLoginUserID {
		t.Fatalf("UpsertUser=(%q,%v)", id, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestUpsertUserRejectsMalformedReturningIDBeforeCommit(t *testing.T) {
	mock, store := newMock(t)
	input := validUserWriteInput()
	mock.ExpectBegin()
	mock.ExpectExec("INSERT INTO organizations").WithArgs(input.OrgID).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectQuery(`sentineledr_admin_upsert_user`).
		WithArgs(input.OrgID, input.Username, input.PasswordHash, input.Role, false).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow("user-1"))
	mock.ExpectRollback()

	if id, err := store.UpsertUser(context.Background(), input); id != "" || !errors.Is(err, ErrInvalidUserWrite) {
		t.Fatalf("UpsertUser malformed id=(%q,%v)", id, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestUpsertUserRequiresExplicitReactivation(t *testing.T) {
	mock, store := newMock(t)
	input := validUserWriteInput()
	mock.ExpectBegin()
	mock.ExpectExec("INSERT INTO organizations").WithArgs(input.OrgID).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectQuery(`sentineledr_admin_upsert_user`).
		WithArgs(input.OrgID, input.Username, input.PasswordHash, input.Role, false).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectRollback()

	if id, err := store.UpsertUser(context.Background(), input); id != "" ||
		!errors.Is(err, ErrUserReactivationRequired) {
		t.Fatalf("UpsertUser inactive=(%q,%v)", id, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestUpsertUserExplicitReactivationCommits(t *testing.T) {
	mock, store := newMock(t)
	input := validUserWriteInput()
	input.Reactivate = true
	mock.ExpectBegin()
	mock.ExpectExec("INSERT INTO organizations").WithArgs(input.OrgID).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectQuery(`sentineledr_admin_upsert_user`).
		WithArgs(input.OrgID, input.Username, input.PasswordHash, input.Role, true).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(testLoginUserID))
	mock.ExpectCommit()

	id, err := store.UpsertUser(context.Background(), input)
	if err != nil || id != testLoginUserID {
		t.Fatalf("UpsertUser reactivate=(%q,%v)", id, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestResetUserMFAValidatesBeforeQuery(t *testing.T) {
	mock, store := newMock(t)
	result, err := store.ResetUserMFA(context.Background(), ResetUserMFAInput{
		OrgID: testLoginOrgID, Username: "admin",
	})
	if result != (UserMFAResetResult{}) || !errors.Is(err, ErrInvalidAdminMFAReset) {
		t.Fatalf("ResetUserMFA invalid=(%+v,%v)", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected database call: %v", err)
	}
}

func TestResetUserMFAAcceptsChangedAndReplayResults(t *testing.T) {
	for _, changed := range []bool{true, false} {
		t.Run(map[bool]string{true: "changed", false: "replay"}[changed], func(t *testing.T) {
			mock, store := newMock(t)
			input := ResetUserMFAInput{OrgID: testLoginOrgID, Username: "admin", Approved: true}
			mock.ExpectQuery(`sentineledr_admin_reset_user_mfa\(\$1::uuid,\$2::text,\$3::boolean\)`).
				WithArgs(input.OrgID, input.Username, true).
				WillReturnRows(pgxmock.NewRows([]string{"user_id", "auth_version", "changed"}).
					AddRow(testLoginUserID, int64(9), changed))

			result, err := store.ResetUserMFA(context.Background(), input)
			if err != nil || result.ID != testLoginUserID || result.AuthVersion != 9 || result.Changed != changed {
				t.Fatalf("ResetUserMFA=(%+v,%v)", result, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("expectations: %v", err)
			}
		})
	}
}

func TestResetUserMFARejectsMalformedSuccess(t *testing.T) {
	tests := []struct {
		name    string
		id      string
		version int64
	}{
		{name: "bad id", id: "user-1", version: 9},
		{name: "zero version", id: testLoginUserID, version: 0},
		{name: "oversized version", id: testLoginUserID, version: MaxLoginAuthVersion + 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock, store := newMock(t)
			input := ResetUserMFAInput{OrgID: testLoginOrgID, Username: "admin", Approved: true}
			mock.ExpectQuery(`sentineledr_admin_reset_user_mfa`).
				WithArgs(input.OrgID, input.Username, true).
				WillReturnRows(pgxmock.NewRows([]string{"user_id", "auth_version", "changed"}).
					AddRow(tt.id, tt.version, true))
			result, err := store.ResetUserMFA(context.Background(), input)
			if result != (UserMFAResetResult{}) || !errors.Is(err, ErrInvalidAdminMFAReset) {
				t.Fatalf("ResetUserMFA malformed=(%+v,%v)", result, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("expectations: %v", err)
			}
		})
	}
}
