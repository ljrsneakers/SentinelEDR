package email

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/sentineledr/center/internal/alerting/egress"
)

func TestNewValidatesCompleteSTARTTLSConfiguration(t *testing.T) {
	client, err := New("smtp.example.com:587", "alerts@example.com", "secret-value",
		"alerts@example.com", "soc@example.com,oncall@example.com")
	if err != nil || !client.Enabled() || len(client.to) != 2 {
		t.Fatalf("client=%+v err=%v", client, err)
	}
	for _, input := range [][5]string{
		{"smtp.example.com", "u", "p", "from@example.com", "to@example.com"},
		{"smtp.example.com:0", "u", "p", "from@example.com", "to@example.com"},
		{"smtp.example.com:587", "", "p", "from@example.com", "to@example.com"},
		{"smtp.example.com:587", "u", "p", "From <from@example.com>", "to@example.com"},
		{"smtp.example.com:587", "u", "p", "from@example.com", "to@example.com,to@example.com"},
		{"smtp.example.com:587", "u\nsecret", "p", "from@example.com", "to@example.com"},
	} {
		if got, gotErr := New(input[0], input[1], input[2], input[3], input[4]); gotErr == nil || got != nil {
			t.Fatalf("accepted unsafe SMTP configuration: %#v", input)
		}
	}
}

func TestDisabledAndFailuresAreSynthetic(t *testing.T) {
	disabled, err := New("", "", "", "", "")
	if err != nil || disabled.Enabled() {
		t.Fatalf("disabled client err=%v enabled=%v", err, disabled.Enabled())
	}
	if err := disabled.Send(context.Background(), "test"); !errors.Is(err, errUnavailable) {
		t.Fatalf("disabled Send error=%v", err)
	}
	client, err := New("127.0.0.1:1", "user@example.com", "super-secret",
		"from@example.com", "to@example.com")
	if err != nil {
		t.Fatal(err)
	}
	sendErr := client.Send(context.Background(), "test")
	if !errors.Is(sendErr, errUnavailable) || strings.Contains(sendErr.Error(), "127.0.0.1") ||
		strings.Contains(sendErr.Error(), "super-secret") {
		t.Fatalf("unsafe send error: %v", sendErr)
	}
}

// TestClientDialGuardsMetadataTarget proves Send's dial path runs through the egress guard: a
// dial to the cloud-metadata address aborts with egress.ErrBlocked before any connection is made
// (unwrapped from net.OpError via errors.Is). This pins that a tenant-controlled SMTP host cannot
// be pointed at IMDS to steal operator cloud credentials.
func TestClientDialGuardsMetadataTarget(t *testing.T) {
	client, err := New("169.254.169.254:25", "alerts@example.com", "super-secret",
		"from@example.com", "to@example.com")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	_, dialErr := client.dial(context.Background())
	if !errors.Is(dialErr, egress.ErrBlocked) {
		t.Fatalf("dial to metadata IP = %v, want egress.ErrBlocked", dialErr)
	}
}

func TestBuildMessageUsesFixedHeadersAndCRLF(t *testing.T) {
	message := buildMessage("from@example.com", []string{"to@example.com"}, "line1\nline2")
	if !strings.Contains(message, "Subject: [SentinelEDR] Security alert\r\n") ||
		!strings.HasSuffix(message, "line1\r\nline2\r\n") || strings.Contains(message, "\nline2\n") {
		t.Fatalf("unexpected message: %q", message)
	}
}
