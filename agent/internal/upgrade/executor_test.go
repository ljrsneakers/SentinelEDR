package upgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

type testFetcher struct {
	body  []byte
	calls int
	panic bool
}

func (f *testFetcher) FetchRelease(_ context.Context, _ string, _ int64, consume func(io.Reader) error) error {
	f.calls++
	if f.panic {
		panic("secret")
	}
	return consume(bytes.NewReader(f.body))
}

func TestExecutorStagesAndReplaysWithoutRedownload(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("ELF upgrade transaction test")
	}
	trustTestKeyOwner(t)
	body, _ := os.ReadFile("/proc/self/exe")
	root := filepath.Join(t.TempDir(), "update")
	_ = os.Mkdir(root, 0o700)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keyPath := filepath.Join(t.TempDir(), "pub")
	_ = os.WriteFile(keyPath, []byte(SchemaV1+" "+base64.RawStdEncoding.EncodeToString(pub)+"\n"), 0o600)
	sum := sha256.Sum256(body)
	release := Release{ID: "release", Version: "v2", Architecture: runtime.GOARCH,
		SHA256: hex.EncodeToString(sum[:]), Size: int64(len(body))}
	message, _ := SignMessage(release)
	release.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(priv, message))
	fetcher := &testFetcher{body: body}
	exec := &Executor{Manager: Manager{Root: root, BinaryPath: filepath.Join(t.TempDir(), "agent"),
		PublicKeyPath: keyPath, Version: "v1"}, Fetcher: fetcher}
	ack := exec.Run(context.Background(), Command{JobID: testJobID, ClaimEpoch: testClaimEpoch, Release: release})
	if ack.Status != StatusStaged || !ack.Restart || !ack.Report || ack.ClaimEpoch != testClaimEpoch ||
		ack.SHA256 != release.SHA256 || fetcher.calls != 1 {
		t.Fatalf("first ack=%+v calls=%d", ack, fetcher.calls)
	}
	ack = exec.Run(context.Background(), Command{JobID: testJobID, ClaimEpoch: testClaimEpoch, Release: release})
	if ack.Status != StatusStaged || !ack.Restart || fetcher.calls != 1 {
		t.Fatalf("replay ack=%+v calls=%d", ack, fetcher.calls)
	}
	ack = exec.Run(context.Background(), Command{JobID: testJobID, ClaimEpoch: testClaimEpoch + 1, Release: release})
	if ack.Status != StatusFailed || ack.Restart || !ack.Report || fetcher.calls != 2 {
		t.Fatalf("stale-epoch ack=%+v calls=%d", ack, fetcher.calls)
	}
	state, ok := exec.Manager.StateFor(testJobID, testClaimEpoch)
	if !ok {
		t.Fatal("stale epoch altered the exact local state")
	}
	state.Schema = SchemaV1
	state.ClaimEpoch = 0
	if err := writeState(root, state); err != nil {
		t.Fatal(err)
	}
	ack = exec.Run(context.Background(), Command{JobID: testJobID, ClaimEpoch: testClaimEpoch + 1, Release: release})
	if ack.Report || ack.Restart || fetcher.calls != 2 {
		t.Fatalf("legacy state was adopted or acknowledged: ack=%+v calls=%d", ack, fetcher.calls)
	}
}

func TestExecutorContainsFetcherPanic(t *testing.T) {
	exec := &Executor{Manager: Manager{Architecture: "amd64"}, Fetcher: &testFetcher{panic: true}}
	release := Release{ID: "release", Version: "v2", Architecture: "amd64",
		SHA256: string(bytes.Repeat([]byte{'0'}, 64)), Size: 1,
		Signature: base64.RawStdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))}
	ack := exec.Run(context.Background(), Command{JobID: testJobID, ClaimEpoch: testClaimEpoch, Release: release})
	if ack.Status != StatusFailed {
		t.Fatalf("ack=%+v", ack)
	}
}
