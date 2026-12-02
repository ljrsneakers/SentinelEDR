package cmsinventory

import (
	"strings"
	"testing"
)

// TestValidComponentMirrorsCenterVisibleIdentity pins the M4.504a contract: the
// Agent rejects exactly the versions and roots Center's CMS snapshot parser
// rejects (M4.221a/M4.225a), so one site-writable header can no longer make
// Center drop the whole multi-site snapshot or fail its evidence read closed.
func TestValidComponentMirrorsCenterVisibleIdentity(t *testing.T) {
	component := func(version, root string) Component {
		return Component{Name: "hello", Version: version, Kind: "plugin", InstanceKey: root, SiteRoot: root}
	}
	r := func(code rune) string { return string(code) }
	accepted := []Component{
		component("1.7.2", "/www/a"),
		component("v1.0.0-rc.1+build.5", "/www/a"),
		component("1.0"+r(0x2026), "/www/a"),
		component(r(0x7248)+r(0x672c)+"1", "/www/a"),
		component(strings.Repeat("9", MaxVersionBytes), "/www/a"),
		component("1.0", "/www/wwwroot/my site"),
		component("1.0", "/www/wwwroot/"+r(0x7ad9)+r(0x70b9)),
	}
	for _, c := range accepted {
		if !ValidComponent(c) {
			t.Errorf("valid component rejected: version=%q root=%q", c.Version, c.InstanceKey)
		}
	}
	rejected := []Component{
		component("1.0\t2", "/www/a"),
		component("2.0 beta", "/www/a"),
		component("3.0\x7f", "/www/a"),
		component("4.0"+r(0x00a0)+"x", "/www/a"), // no-break space
		component("5.0"+r(0x200b)+"x", "/www/a"), // zero-width space
		component("6.0"+r(0x2028), "/www/a"),     // line separator
		component("7.0"+r(0x202e), "/www/a"),     // bidi override
		component("8.0"+r(0x0085)+"x", "/www/a"), // C1 next line
		component("\xff1.0", "/www/a"),           // invalid UTF-8
		component(" 1.0", "/www/a"),
		component(strings.Repeat("9", MaxVersionBytes+1), "/www/a"),
		component("1.0", "/www/a\tb"),
		component("1.0", "/www/a\x01b"),
		component("1.0", "/www/a"+r(0x00a0)+"b"),
		component("1.0", "/www/a"+r(0x200b)+"b"),
		component("1.0", "/www/a"+r(0x0085)+"b"),
		component("1.0", "/www/a\xffb"), // invalid UTF-8 root
	}
	for _, c := range rejected {
		if ValidComponent(c) {
			t.Errorf("invisible identity accepted: version=%q root=%q", c.Version, c.InstanceKey)
		}
	}
}
