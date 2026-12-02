//go:build linux

package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestObserverEmitsBoundedFixedFactsWithoutContent(t *testing.T) {
	paths, release, state := observationFixture(t)
	if err := os.Remove(paths.state); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(paths.staged); err != nil {
		t.Fatal(err)
	}
	observed, err := observePathsAt(paths, time.Unix(1_700_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if observed.Outcome != "no_durable_state" || observed.StateSchema != "none" ||
		observed.StateStatus != "none" || observed.Staged.Present || observed.Previous.Present {
		t.Fatalf("unexpected no-state observation: %+v", observed)
	}
	body, err := MarshalObservation(observed)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{paths.current, paths.state, "current-sensitive-bytes", state.FromVersion} {
		if strings.Contains(string(body), forbidden) {
			t.Fatalf("observation leaked forbidden value %q: %s", forbidden, body)
		}
	}
	if len(body) > 8<<10 || !strings.Contains(string(body), fmt.Sprintf(`"uid":%d`, os.Geteuid())) ||
		!strings.Contains(string(body), `"staged":{"present":false}`) {
		t.Fatalf("unexpected bounded observation: %s", body)
	}
	_ = release
}

func TestObserverValidatesSignedEpochStateAndRejectsSymlink(t *testing.T) {
	paths, release, state := observationFixture(t)
	observed, err := observePathsAt(paths, time.Unix(1_700_000_001, 0))
	if err != nil {
		t.Fatal(err)
	}
	if observed.Outcome != "pending" || observed.StateSchema != StateSchemaV2 ||
		observed.StateJobID != state.JobID || observed.StateClaimEpoch != state.ClaimEpoch ||
		observed.StateReleaseSHA256 != release.SHA256 || observed.StateFromVersion != state.FromVersion {
		t.Fatalf("unexpected epoch observation: %+v", observed)
	}
	if err := os.Remove(paths.current); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(paths.updater, paths.current); err != nil {
		t.Fatal(err)
	}
	if _, err := observePathsAt(paths, time.Now()); err == nil {
		t.Fatal("symlinked current binary was accepted")
	}
}

// TestObservationBytesAreStableForStreamedBinaries locks the observer output
// byte for byte: field order, explicit and omitted fact members, and every
// digest. The current binary spans many read chunks and is not chunk-aligned,
// so streamed hashing must reproduce the whole-file digest exactly.
func TestObservationBytesAreStableForStreamedBinaries(t *testing.T) {
	paths, release, state := observationFixture(t)
	const currentSize = 2<<20 + 12345
	currentDigest := writePatternFile(t, paths.current, currentSize)
	keyBytes, err := os.ReadFile(paths.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := observePathsAt(paths, time.Unix(1_700_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	body, err := MarshalObservation(observed)
	if err != nil {
		t.Fatal(err)
	}

	uid := os.Geteuid()
	fact := func(digest string, size int) string {
		return fmt.Sprintf(`{"present":true,"regular":true,"sha256":"%s","size":%d,"uid":%d,"mode":384,"nlink":1}`,
			digest, size, uid)
	}
	contentFact := func(content []byte) string { return fact(hexDigest(content), len(content)) }
	canonical := `{"schema":"sentineledr-agent-upgrade-observation-v1","outcome":"pending",` +
		`"state_schema":"sentineledr-agent-release-state-v2","state_status":"pending",` +
		`"state_job_id":"` + state.JobID + `","state_claim_epoch":1,` +
		`"state_release_sha256":"` + release.SHA256 + `","state_from_version":"known-good",` +
		`"current":` + fact(currentDigest, currentSize) +
		`,"staged":` + contentFact([]byte("candidate-sensitive-bytes")) +
		`,"previous":{"present":false}` +
		`,"updater":` + contentFact([]byte("updater-sensitive-bytes")) +
		`,"unit":` + contentFact([]byte("unit-sensitive-bytes")) +
		`,"public_key":` + contentFact(keyBytes) +
		`,"captured_at":"2023-11-14T22:13:20Z"}`
	want := strings.TrimSuffix(canonical, "}") + `,"evidence_sha256":"` + hexDigest([]byte(canonical)) + `"}`
	if string(body) != want {
		t.Fatalf("observation bytes changed:\n got %s\nwant %s", body, want)
	}
}

// TestReadObservedFileStreamsLargeBinaryWithBoundedMemory proves a daemon-size
// binary is hashed as a stream: memory stays flat instead of growing with the
// file, no content is returned, and the digest still covers every byte.
func TestReadObservedFileStreamsLargeBinaryWithBoundedMemory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "security-agent")
	const size = 64<<20 + 4097
	want := writePatternFile(t, path, size)
	var (
		data []byte
		fact FileFact
		err  error
	)
	allocated := allocatedDuring(func() { data, fact, _, err = readObservedFile(path, MaxReleaseBytes, false, false) })
	if err != nil || data != nil || !fact.Present || !fact.Regular || fact.SHA256 != want || fact.Size != size {
		t.Fatalf("streamed observation: data=%d fact=%+v err=%v", len(data), fact, err)
	}
	if allocated > 4<<20 {
		t.Fatalf("observing a %d-byte binary allocated %d bytes", size, allocated)
	}
}

func TestReadObservedFileKeepsOnlyBoundedContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	content := []byte(`{"bounded":"content"}`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	data, fact, _, err := readObservedFile(path, 8<<10, false, true)
	if err != nil || !bytes.Equal(data, content) || fact.SHA256 != hexDigest(content) {
		t.Fatalf("kept content=%q fact=%+v err=%v", data, fact, err)
	}
	if _, _, _, err := readObservedFile(path, maxObservedContentBytes+1, false, true); err == nil {
		t.Fatal("content retention above the bounded buffer was allowed")
	}
}

// TestReadObservedFileRejectsFIFOAndMissingDirectory pins the rooted-open
// contract: a FIFO is rejected without blocking, a missing final entry is the
// only "absent" result, and a missing parent directory is a failure.
func TestReadObservedFileRejectsFIFOAndMissingDirectory(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "staged")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	runWithWatchdog(t, "readObservedFile", func() {
		if _, _, _, err := readObservedFile(fifo, MaxReleaseBytes, true, false); err == nil {
			t.Error("FIFO observation was accepted")
		}
	})
	_, fact, missing, err := readObservedFile(filepath.Join(dir, "previous"), MaxReleaseBytes, true, false)
	if err != nil || !missing || fact.Present {
		t.Fatalf("absent file: fact=%+v missing=%v err=%v", fact, missing, err)
	}
	if _, _, _, err := readObservedFile(filepath.Join(dir, "absent-dir", "previous"), MaxReleaseBytes, true, false); err == nil {
		t.Fatal("a missing parent directory was reported as an absent file")
	}
}

// writePatternFile writes size patterned bytes in 1 MiB chunks, varying each
// chunk, and returns their SHA-256 without holding the whole file in memory.
func writePatternFile(t *testing.T, path string, size int64) string {
	t.Helper()
	chunk := make([]byte, 1<<20)
	for i := range chunk {
		chunk[i] = byte(i*31 + 7)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	for remaining := size; remaining > 0; {
		n := int64(len(chunk))
		if remaining < n {
			n = remaining
		}
		chunk[0] = byte(remaining)
		if _, err := f.Write(chunk[:n]); err != nil {
			t.Fatal(err)
		}
		h.Write(chunk[:n])
		remaining -= n
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func observationFixture(t *testing.T) (observationPaths, Release, State) {
	t.Helper()
	root := t.TempDir()
	paths := observationPaths{
		state: filepath.Join(root, "state.json"), current: filepath.Join(root, "current"),
		staged: filepath.Join(root, "staged"), previous: filepath.Join(root, "previous"),
		updater: filepath.Join(root, "updater"), unit: filepath.Join(root, "unit"),
		publicKey: filepath.Join(root, "release-signing.pub"),
	}
	stagedBytes := []byte("candidate-sensitive-bytes")
	sum := sha256.Sum256(stagedBytes)
	release := Release{ID: "candidate", Version: "v2", Architecture: "amd64",
		SHA256: hex.EncodeToString(sum[:]), Size: int64(len(stagedBytes))}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	message, err := SignMessage(release)
	if err != nil {
		t.Fatal(err)
	}
	release.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(privateKey, message))
	state := State{Schema: StateSchemaV2, JobID: testJobID, ClaimEpoch: testClaimEpoch,
		Release: release, FromVersion: "known-good", Status: "pending"}
	stateBytes, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		paths.state: stateBytes, paths.current: []byte("current-sensitive-bytes"),
		paths.staged: stagedBytes, paths.updater: []byte("updater-sensitive-bytes"),
		paths.unit:      []byte("unit-sensitive-bytes"),
		paths.publicKey: []byte(SchemaV1 + " " + base64.RawStdEncoding.EncodeToString(publicKey) + "\n"),
	}
	for path, content := range files {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return paths, release, state
}
