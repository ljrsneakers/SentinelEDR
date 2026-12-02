// Package cmsinventory shapes bounded CMS version facts for offline matching by
// the operator-controlled Center. It contains no network client and never reads
// CMS databases, credentials, plugin contents, or user data.
package cmsinventory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sentineledr/agent/internal/model"
)

const (
	SchemaVersion            = 1
	MaxComponents            = 256
	MaxExtensionComponents   = 4096
	MaxComponentNameBytes    = 191
	MaxInstanceKeyBytes      = 1024
	MaxVersionBytes          = 512
	WordPressCoreEcosystem   = "SentinelEDR CMS:wordpress-core"
	WordPressPluginEcosystem = "SentinelEDR CMS:wordpress-plugin"
	WordPressThemeEcosystem  = "SentinelEDR CMS:wordpress-theme"
	EyouCMSCoreEcosystem     = "SentinelEDR CMS:eyoucms-core"
	EyouCMSWeappEcosystem    = "SentinelEDR CMS:eyoucms-weapp"
)

// Component is one versioned CMS installation. InstanceKey and SiteRoot are the
// installation root; Center uses them to keep identical versions on two sites as
// separate vulnerability facts and to resolve the existing site census id.
type Component struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Kind        string `json:"kind"`
	InstanceKey string `json:"instance_key"`
	SiteRoot    string `json:"site_root"`
}

// Snapshot is one complete or explicitly incomplete census for exactly one CMS
// ecosystem. Complete=false prevents Center from closing facts absent from it.
type Snapshot struct {
	Ecosystem  string      `json:"ecosystem"`
	Components []Component `json:"components"`
	Complete   bool        `json:"complete"`
}

// Event returns a deterministic, metadata-only inventory event and its digest.
func Event(snapshot Snapshot) (model.Event, string, error) {
	expectedName := ""
	expectedKind := ""
	maxComponents := MaxComponents
	switch snapshot.Ecosystem {
	case WordPressCoreEcosystem:
		expectedName = "wordpress"
		expectedKind = "core"
	case WordPressPluginEcosystem:
		expectedKind = "plugin"
		maxComponents = MaxExtensionComponents
	case WordPressThemeEcosystem:
		expectedKind = "theme"
		maxComponents = MaxExtensionComponents
	case EyouCMSCoreEcosystem:
		expectedName = "eyoucms"
		expectedKind = "core"
	case EyouCMSWeappEcosystem:
		expectedKind = "plugin"
		maxComponents = MaxExtensionComponents
	default:
		return model.Event{}, "", errors.New("cms inventory: unsupported ecosystem")
	}
	if len(snapshot.Components) > maxComponents {
		return model.Event{}, "", errors.New("cms inventory: component bound exceeded")
	}
	snapshot.Components = append([]Component(nil), snapshot.Components...)
	for _, component := range snapshot.Components {
		if (expectedName != "" && component.Name != expectedName) || component.Kind != expectedKind || !ValidComponent(component) {
			return model.Event{}, "", errors.New("cms inventory: invalid component")
		}
	}
	sort.Slice(snapshot.Components, func(i, j int) bool {
		if snapshot.Components[i].InstanceKey == snapshot.Components[j].InstanceKey {
			return snapshot.Components[i].Name < snapshot.Components[j].Name
		}
		return snapshot.Components[i].InstanceKey < snapshot.Components[j].InstanceKey
	})
	b, err := json.Marshal(snapshot)
	if err != nil {
		return model.Event{}, "", err
	}
	sum := sha256.Sum256(b)
	digest := hex.EncodeToString(sum[:])
	return model.Event{
		Type:     model.EventVuln,
		Severity: model.SevInfo,
		Score:    0,
		Title:    "CMS version inventory updated",
		Message:  fmt.Sprintf("Collected %d CMS component versions for local vulnerability matching", len(snapshot.Components)),
		TraceKey: "inventory:" + snapshot.Ecosystem,
		Data: map[string]any{
			"attack_type":     "cms_inventory",
			"schema_version":  SchemaVersion,
			"ecosystem":       snapshot.Ecosystem,
			"components":      snapshot.Components,
			"component_count": len(snapshot.Components),
			"complete":        snapshot.Complete,
			"digest":          digest,
		},
	}, digest, nil
}

// ValidComponent applies the Agent-side half of Center's untrusted event
// boundary. It deliberately accepts only Linux canonical absolute site roots.
//
// Version and root identities mirror the Center CMS snapshot contract
// (M4.221a/M4.225a): a version is valid UTF-8 made only of visible, non-space
// runes, and a root may additionally contain plain ASCII spaces. Plugin, theme
// and weapp headers are site-writable, so a version such as "1.0\t2" or
// "2.0 beta" used to pass here and then made Center reject the whole
// multi-site snapshot (and fail its evidence read closed); rejecting the one
// component instead lets the caller drop it and mark the census incomplete.
func ValidComponent(component Component) bool {
	validIdentity := false
	switch component.Kind {
	case "core":
		validIdentity = component.Name == "wordpress" || component.Name == "eyoucms"
	case "plugin", "theme":
		validIdentity = ValidCMSComponentSlug(component.Name)
	}
	return validIdentity && validComponentVersion(component.Version) &&
		component.InstanceKey == component.SiteRoot && len(component.InstanceKey) <= MaxInstanceKeyBytes &&
		path.IsAbs(component.InstanceKey) && path.Clean(component.InstanceKey) == component.InstanceKey &&
		component.InstanceKey != "/" && !strings.ContainsAny(component.InstanceKey, "\\\x00\r\n") &&
		visibleRootIdentity(component.InstanceKey)
}

// validComponentVersion is the Center's CMS version boundary: non-empty, at
// most MaxVersionBytes of valid UTF-8, and only visible non-space runes (which
// also excludes NUL/CR/LF and leading/trailing whitespace).
func validComponentVersion(value string) bool {
	if value == "" || len(value) > MaxVersionBytes || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if !unicode.IsGraphic(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// visibleRootIdentity admits plain ASCII spaces (real directory names carry
// them) but no other whitespace, control, format, zero-width or bidi rune, and
// no invalid UTF-8: encoding/json would turn each invalid byte into a 3-byte
// U+FFFD, silently changing the identity, possibly colliding two roots and
// pushing a 1 KiB root past Center's byte bound for the whole snapshot.
func visibleRootIdentity(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r == ' ' {
			continue
		}
		if !unicode.IsGraphic(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// ValidCMSComponentSlug accepts the canonical, filesystem-derived package
// identity used by private CMS extension ecosystems. Keeping it lowercase ASCII
// avoids case-folding ambiguity between Linux filesystems and feed keys.
func ValidCMSComponentSlug(value string) bool {
	if value == "" || len(value) > MaxComponentNameBytes || value != strings.ToLower(value) {
		return false
	}
	for i, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || (i > 0 && (r == '-' || r == '_' || r == '.')) {
			continue
		}
		return false
	}
	return true
}
