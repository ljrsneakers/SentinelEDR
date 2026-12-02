package storage

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestValidateMaintenanceReleaseFreezesToolAndBounds(t *testing.T) {
	valid := MaintenanceRelease{ID: "quarantinekeyctl-m4404a", Version: "m4.404a",
		Tool: MaintenanceToolQuarantineKeyctl, Architecture: "amd64", SHA256: strings.Repeat("a", 64),
		Size: 1024, Signature: base64.RawStdEncoding.EncodeToString(make([]byte, 64))}
	if err := ValidateMaintenanceRelease(valid); err != nil {
		t.Fatalf("valid release rejected: %v", err)
	}
	for _, mutate := range []func(*MaintenanceRelease){
		func(v *MaintenanceRelease) { v.Tool = "retentionctl" },
		func(v *MaintenanceRelease) { v.ID = "unsafe\nrelease" },
		func(v *MaintenanceRelease) { v.Version = "../bad" },
		func(v *MaintenanceRelease) { v.Architecture = "386" },
		func(v *MaintenanceRelease) { v.SHA256 = strings.Repeat("A", 64) },
		func(v *MaintenanceRelease) { v.Size = MaxMaintenanceReleaseBytes + 1 },
		func(v *MaintenanceRelease) { v.Signature = "bad" },
	} {
		candidate := valid
		mutate(&candidate)
		if err := ValidateMaintenanceRelease(candidate); err == nil {
			t.Fatalf("unsafe release accepted: %+v", candidate)
		}
	}
}
