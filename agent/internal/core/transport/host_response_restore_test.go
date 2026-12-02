package transport

import "testing"

func validRestoreHostResponseCommand() HostResponseCommand {
	return HostResponseCommand{
		RequestID:           "00000000-0000-4000-8000-000000000004",
		QuarantineRequestID: "00000000-0000-4000-8000-000000000001",
		Action:              "restore_file",
		RootID:              "fim-0123456789abcdef0123456789abcdef",
	}
}

func TestValidHostResponseCommandAcceptsOnlyMinimalRestoreIdentity(t *testing.T) {
	if !ValidHostResponseCommand(validRestoreHostResponseCommand()) {
		t.Fatal("valid restore command rejected")
	}
	for _, tc := range []struct {
		name string
		edit func(*HostResponseCommand)
	}{
		{name: "missing quarantine id", edit: func(c *HostResponseCommand) { c.QuarantineRequestID = "" }},
		{name: "same request id", edit: func(c *HostResponseCommand) { c.QuarantineRequestID = c.RequestID }},
		{name: "source event", edit: func(c *HostResponseCommand) { c.SourceEventID = "00000000-0000-4000-8000-000000000002" }},
		{name: "path", edit: func(c *HostResponseCommand) { c.RelativePath = "public/shell.php" }},
		{name: "digest", edit: func(c *HostResponseCommand) {
			c.ExpectedSHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		}},
		{name: "process identity", edit: func(c *HostResponseCommand) { c.PID = 42 }},
		{name: "escalation", edit: func(c *HostResponseCommand) { c.Escalate = true }},
		{name: "unknown root", edit: func(c *HostResponseCommand) { c.RootID = "site-main" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			command := validRestoreHostResponseCommand()
			tc.edit(&command)
			if ValidHostResponseCommand(command) {
				t.Fatal("unsafe restore command accepted")
			}
		})
	}
}

func TestOtherHostResponseActionsRejectRestoreIdentity(t *testing.T) {
	file := HostResponseCommand{
		RequestID: "00000000-0000-4000-8000-000000000001", SourceEventID: "00000000-0000-4000-8000-000000000002",
		Action: "quarantine_file", RootID: "fim-0123456789abcdef0123456789abcdef",
		RelativePath: "public/shell.php", ExpectedDevice: 1, ExpectedInode: 2, ExpectedNlink: 1,
		ExpectedSize: 3, ExpectedSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		QuarantineRequestID: "00000000-0000-4000-8000-000000000003",
	}
	if ValidHostResponseCommand(file) {
		t.Fatal("quarantine command accepted restore identity")
	}
	process := HostResponseCommand{
		RequestID: "00000000-0000-4000-8000-000000000001", SourceEventID: "00000000-0000-4000-8000-000000000002",
		Action: "terminate_process", BootID: "00000000-0000-4000-8000-000000000003",
		PID: 42, ExpectedStartTicks: 3, ExpectedExecutableDevice: 4, ExpectedExecutableInode: 5,
		QuarantineRequestID: "00000000-0000-4000-8000-000000000004",
	}
	if ValidHostResponseCommand(process) {
		t.Fatal("process command accepted restore identity")
	}
}
