package hostaction

import (
	"errors"
	"strings"
	"testing"
)

const (
	testRequestID           = "11111111-1111-4111-8111-111111111111"
	testEventID             = "22222222-2222-4222-8222-222222222222"
	testBootID              = "33333333-3333-4333-8333-333333333333"
	testQuarantineRequestID = "44444444-4444-4444-8444-444444444444"
)

func filePolicy() Policy {
	return Policy{
		FileQuarantineEnabled: true,
		MaxFileBytes:          16 << 20,
		AgentPID:              900,
		AllowedRootIDs:        map[string]struct{}{"site-main": {}},
	}
}

func restorePolicy() Policy {
	return Policy{
		FileRestoreEnabled: true,
		AllowedRootIDs:     map[string]struct{}{"site-main": {}},
	}
}

func validRestoreFileRequest() RestoreFileRequest {
	return RestoreFileRequest{
		RequestID:           testRequestID,
		QuarantineRequestID: testQuarantineRequestID,
		Action:              ActionRestoreFile,
		RootID:              "site-main",
	}
}

func TestValidateRestoreFileRequest(t *testing.T) {
	if err := ValidateRestoreFileRequest(validRestoreFileRequest(), restorePolicy()); err != nil {
		t.Fatalf("ValidateRestoreFileRequest() error = %v", err)
	}
}

func TestValidateRestoreFileRequestFailsClosed(t *testing.T) {
	tests := []struct {
		name string
		edit func(*RestoreFileRequest, *Policy)
		want error
	}{
		{name: "disabled", edit: func(_ *RestoreFileRequest, p *Policy) { p.FileRestoreEnabled = false }, want: ErrActionDisabled},
		{name: "missing roots", edit: func(_ *RestoreFileRequest, p *Policy) { p.AllowedRootIDs = nil }, want: ErrInvalidPolicy},
		{name: "invalid request id", edit: func(r *RestoreFileRequest, _ *Policy) { r.RequestID = "not-a-uuid" }, want: ErrInvalidRequest},
		{name: "invalid quarantine id", edit: func(r *RestoreFileRequest, _ *Policy) { r.QuarantineRequestID = "not-a-uuid" }, want: ErrInvalidRequest},
		{name: "same request identities", edit: func(r *RestoreFileRequest, _ *Policy) { r.QuarantineRequestID = r.RequestID }, want: ErrInvalidRequest},
		{name: "wrong action", edit: func(r *RestoreFileRequest, _ *Policy) { r.Action = ActionQuarantineFile }, want: ErrInvalidRequest},
		{name: "invalid root", edit: func(r *RestoreFileRequest, _ *Policy) { r.RootID = "Site/Main" }, want: ErrInvalidRequest},
		{name: "unknown root", edit: func(r *RestoreFileRequest, _ *Policy) { r.RootID = "other" }, want: ErrUnsafeTarget},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, policy := validRestoreFileRequest(), restorePolicy()
			tc.edit(&req, &policy)
			if err := ValidateRestoreFileRequest(req, policy); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

func validFileRequest() FileRequest {
	return FileRequest{
		RequestID:      testRequestID,
		SourceEventID:  testEventID,
		Action:         ActionQuarantineFile,
		RootID:         "site-main",
		RelativePath:   "public/uploads/shell.php",
		ExpectedDevice: 2049,
		ExpectedInode:  77,
		ExpectedNlink:  1,
		ExpectedSize:   4096,
		ExpectedSHA256: strings.Repeat("a", 64),
	}
}

func TestValidateFileRequest(t *testing.T) {
	if err := ValidateFileRequest(validFileRequest(), filePolicy()); err != nil {
		t.Fatalf("ValidateFileRequest() error = %v", err)
	}
}

func TestValidateFileRequestFailsClosed(t *testing.T) {
	tests := []struct {
		name string
		edit func(*FileRequest, *Policy)
		want error
	}{
		{name: "disabled", edit: func(_ *FileRequest, p *Policy) { p.FileQuarantineEnabled = false }, want: ErrActionDisabled},
		{name: "invalid policy max", edit: func(_ *FileRequest, p *Policy) { p.MaxFileBytes = HardMaxFileBytes + 1 }, want: ErrInvalidPolicy},
		{name: "unknown root", edit: func(r *FileRequest, _ *Policy) { r.RootID = "other" }, want: ErrUnsafeTarget},
		{name: "absolute", edit: func(r *FileRequest, _ *Policy) { r.RelativePath = "/etc/passwd" }, want: ErrInvalidRequest},
		{name: "traversal", edit: func(r *FileRequest, _ *Policy) { r.RelativePath = "public/../secret" }, want: ErrInvalidRequest},
		{name: "backslash", edit: func(r *FileRequest, _ *Policy) { r.RelativePath = `public\shell.php` }, want: ErrInvalidRequest},
		{name: "control", edit: func(r *FileRequest, _ *Policy) { r.RelativePath = "public/secret\n.php" }, want: ErrInvalidRequest},
		{name: "hard link", edit: func(r *FileRequest, _ *Policy) { r.ExpectedNlink = 2 }, want: ErrInvalidRequest},
		{name: "zero inode", edit: func(r *FileRequest, _ *Policy) { r.ExpectedInode = 0 }, want: ErrInvalidRequest},
		{name: "oversize", edit: func(r *FileRequest, p *Policy) { r.ExpectedSize = p.MaxFileBytes + 1 }, want: ErrInvalidRequest},
		{name: "uppercase digest", edit: func(r *FileRequest, _ *Policy) { r.ExpectedSHA256 = strings.Repeat("A", 64) }, want: ErrInvalidRequest},
		{name: "uppercase uuid", edit: func(r *FileRequest, _ *Policy) { r.RequestID = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA" }, want: ErrInvalidRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, policy := validFileRequest(), filePolicy()
			tc.edit(&req, &policy)
			if err := ValidateFileRequest(req, policy); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

func processPolicy() Policy {
	return Policy{
		ProcessTerminationEnabled: true,
		AgentPID:                  900,
		ProtectedPIDs:             map[int]struct{}{901: {}},
	}
}

func validProcessRequest() ProcessRequest {
	return ProcessRequest{
		RequestID:                testRequestID,
		SourceEventID:            testEventID,
		Action:                   ActionTerminateProcess,
		BootID:                   testBootID,
		PID:                      4242,
		ExpectedStartTicks:       900001,
		ExpectedExecutableDevice: 2049,
		ExpectedExecutableInode:  88,
		ExpectedUID:              1000,
	}
}

func TestValidateProcessRequest(t *testing.T) {
	if err := ValidateProcessRequest(validProcessRequest(), processPolicy()); err != nil {
		t.Fatalf("ValidateProcessRequest() error = %v", err)
	}
}

func TestValidateProcessRequestFailsClosed(t *testing.T) {
	tests := []struct {
		name string
		edit func(*ProcessRequest, *Policy)
		want error
	}{
		{name: "disabled", edit: func(_ *ProcessRequest, p *Policy) { p.ProcessTerminationEnabled = false }, want: ErrActionDisabled},
		{name: "invalid policy", edit: func(_ *ProcessRequest, p *Policy) { p.AgentPID = 1 }, want: ErrInvalidPolicy},
		{name: "pid one", edit: func(r *ProcessRequest, _ *Policy) { r.PID = 1 }, want: ErrInvalidRequest},
		{name: "agent pid", edit: func(r *ProcessRequest, p *Policy) { r.PID = p.AgentPID }, want: ErrUnsafeTarget},
		{name: "protected pid", edit: func(r *ProcessRequest, _ *Policy) { r.PID = 901 }, want: ErrUnsafeTarget},
		{name: "missing start ticks", edit: func(r *ProcessRequest, _ *Policy) { r.ExpectedStartTicks = 0 }, want: ErrInvalidRequest},
		{name: "missing exe identity", edit: func(r *ProcessRequest, _ *Policy) { r.ExpectedExecutableInode = 0 }, want: ErrInvalidRequest},
		{name: "root process", edit: func(r *ProcessRequest, _ *Policy) { r.ExpectedUID = 0 }, want: ErrUnsafeTarget},
		{name: "unapproved escalation", edit: func(r *ProcessRequest, _ *Policy) { r.Escalate = true }, want: ErrUnsafeTarget},
		{name: "wrong action", edit: func(r *ProcessRequest, _ *Policy) { r.Action = ActionQuarantineFile }, want: ErrInvalidRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, policy := validProcessRequest(), processPolicy()
			tc.edit(&req, &policy)
			if err := ValidateProcessRequest(req, policy); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestValidateProcessRequestAllowsExplicitLocalOverrides(t *testing.T) {
	req := validProcessRequest()
	req.ExpectedUID = 0
	req.Escalate = true
	policy := processPolicy()
	policy.AllowRootProcessTermination = true
	policy.AllowKillEscalation = true
	if err := ValidateProcessRequest(req, policy); err != nil {
		t.Fatalf("ValidateProcessRequest() error = %v", err)
	}
}
