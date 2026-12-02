// Command coremanifest creates a SentinelEDR CMS core checksum manifest from a
// trusted, already-extracted official release tree. It never downloads releases.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/sentineledr/agent/internal/collector/corecheck"
)

var (
	errUsage          = errors.New("usage: coremanifest -product wordpress|eyoucms -version VERSION -source DIR -output FILE")
	errManifestBuild  = errors.New("manifest build failed")
	errManifestOutput = errors.New("manifest output failed")
	errStatusOutput   = errors.New("manifest written but status output failed")
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fail(err.Error())
	}
}

func run(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("coremanifest", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	product := flags.String("product", "", "wordpress or eyoucms")
	version := flags.String("version", "", "exact CMS release version")
	source := flags.String("source", "", "path to an extracted trusted release root")
	output := flags.String("output", "", "new manifest JSON path (must not already exist)")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errUsage
	}

	scope, ok := corecheck.ScopeForProduct(strings.ToLower(strings.TrimSpace(*product)))
	if !ok || strings.TrimSpace(*version) == "" || strings.TrimSpace(*source) == "" || strings.TrimSpace(*output) == "" {
		return errUsage
	}
	manifest, err := corecheck.BuildManifest(scope, strings.TrimSpace(*version), *source)
	if err != nil {
		return errManifestBuild
	}
	data, err := corecheck.EncodeManifest(manifest)
	if err != nil {
		return errManifestBuild
	}
	if err := writeNewFileAtomic(*output, data); err != nil {
		return errManifestOutput
	}
	if _, err := fmt.Fprintf(stdout, "wrote %s %s manifest with %d files\n", manifest.Product, manifest.Version, len(manifest.Files)); err != nil {
		return errStatusOutput
	}
	return nil
}

// writeNewFileAtomic durably prepares a same-directory temporary file, then
// hard-links it into place. Link is atomic and refuses an existing destination,
// preserving the immutable-version contract without exposing partial JSON.
func writeNewFileAtomic(output string, data []byte) error {
	dir := filepath.Dir(output)
	f, err := os.CreateTemp(dir, "."+filepath.Base(output)+".tmp-*")
	if err != nil {
		return err
	}
	temporary := f.Name()
	defer func() { _ = os.Remove(temporary) }()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if err := writeAll(f, data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Link(temporary, output); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(data) {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func fail(message string) {
	_, _ = fmt.Fprintln(os.Stderr, message)
	os.Exit(1)
}
