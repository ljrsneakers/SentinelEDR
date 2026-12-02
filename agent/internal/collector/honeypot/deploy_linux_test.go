//go:build linux

package honeypot

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDeployRejectsSymlinkDirectory(t *testing.T) {
	outside := t.TempDir()
	link := filepath.Join(t.TempDir(), "honeypot")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if got := deployDecoys([]string{link}, depQuietLogger()); got != 0 {
		t.Fatalf("created %d decoys through symlink", got)
	}
	for _, tpl := range depTemplates {
		if _, err := os.Lstat(filepath.Join(outside, tpl.name)); !os.IsNotExist(err) {
			t.Fatalf("outside target created: %s", tpl.name)
		}
	}
}

func TestDeployRejectsIntermediateSymlink(t *testing.T) {
	outside := t.TempDir()
	parent := t.TempDir()
	link := filepath.Join(parent, "linked")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(link, "honeypot")
	if got := deployDecoys([]string{target}, depQuietLogger()); got != 0 {
		t.Fatalf("created %d decoys through intermediate symlink", got)
	}
	if _, err := os.Lstat(filepath.Join(outside, "honeypot")); !os.IsNotExist(err) {
		t.Fatal("outside directory was created")
	}
}

func TestDeployRejectsUnsafeTemplateName(t *testing.T) {
	root, err := depOpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.close()
	if depPlant(root, depTemplate{name: "../escape", content: "x"}, depQuietLogger()) {
		t.Fatal("unsafe template planted")
	}
}
