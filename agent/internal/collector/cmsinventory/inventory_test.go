package cmsinventory

import "testing"

func TestEventDeterministicAndMetadataOnly(t *testing.T) {
	snapshot := Snapshot{
		Ecosystem: WordPressCoreEcosystem,
		Complete:  true,
		Components: []Component{
			{Name: "wordpress", Version: "6.8.1", Kind: "core", InstanceKey: "/www/b", SiteRoot: "/www/b"},
			{Name: "wordpress", Version: "6.7.2", Kind: "core", InstanceKey: "/www/a", SiteRoot: "/www/a"},
		},
	}
	first, firstDigest, err := Event(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	second, secondDigest, err := Event(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if firstDigest == "" || firstDigest != secondDigest {
		t.Fatalf("digests = %q, %q", firstDigest, secondDigest)
	}
	components, ok := first.Data["components"].([]Component)
	if !ok || len(components) != 2 || components[0].SiteRoot != "/www/a" {
		t.Fatalf("components = %#v", first.Data["components"])
	}
	if second.Data["digest"] != firstDigest || first.Data["attack_type"] != "cms_inventory" {
		t.Fatalf("events = %#v %#v", first.Data, second.Data)
	}
}

func TestEventRejectsCrossEcosystemAndUnsafeRoot(t *testing.T) {
	tests := []Snapshot{
		{
			Ecosystem:  WordPressCoreEcosystem,
			Components: []Component{{Name: "eyoucms", Version: "1.6.7", Kind: "core", InstanceKey: "/www/a", SiteRoot: "/www/a"}},
		},
		{
			Ecosystem:  WordPressCoreEcosystem,
			Components: []Component{{Name: "wordpress", Version: "6.8.1", Kind: "core", InstanceKey: "/www/a/../secret", SiteRoot: "/www/a/../secret"}},
		},
	}
	for i, snapshot := range tests {
		if _, _, err := Event(snapshot); err == nil {
			t.Fatalf("case %d unexpectedly accepted", i)
		}
	}
}

func TestEventAcceptsBoundedCMSExtensionSlugs(t *testing.T) {
	snapshots := []Snapshot{
		{
			Ecosystem:  WordPressPluginEcosystem,
			Components: []Component{{Name: "wordfence", Version: "8.0.3", Kind: "plugin", InstanceKey: "/www/a", SiteRoot: "/www/a"}},
		},
		{
			Ecosystem:  WordPressThemeEcosystem,
			Components: []Component{{Name: "twenty-twenty-six", Version: "1.2", Kind: "theme", InstanceKey: "/www/a", SiteRoot: "/www/a"}},
		},
		{
			Ecosystem:  EyouCMSWeappEcosystem,
			Components: []Component{{Name: "demo0001", Version: "v1.0.0", Kind: "plugin", InstanceKey: "/www/a", SiteRoot: "/www/a"}},
		},
	}
	for _, snapshot := range snapshots {
		if _, _, err := Event(snapshot); err != nil {
			t.Fatalf("ecosystem %q rejected: %v", snapshot.Ecosystem, err)
		}
	}

	bad := Snapshot{
		Ecosystem:  WordPressPluginEcosystem,
		Components: []Component{{Name: "../escape", Version: "1", Kind: "plugin", InstanceKey: "/www/a", SiteRoot: "/www/a"}},
	}
	if _, _, err := Event(bad); err == nil {
		t.Fatal("unsafe plugin slug accepted")
	}
}
