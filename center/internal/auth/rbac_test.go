package auth

import "testing"

func TestRoleRank(t *testing.T) {
	cases := []struct {
		role string
		want int
	}{
		{string(RoleOwner), 4},
		{string(RoleAdmin), 3},
		{string(RoleAnalyst), 2},
		{string(RoleViewer), 1},
		{"", 0},      // 空串:未知
		{"root", 0},  // 拼写/枚举外
		{"OWNER", 0}, // 大小写敏感,大写不匹配
	}
	for _, c := range cases {
		if got := RoleRank(c.role); got != c.want {
			t.Errorf("RoleRank(%q) = %d, want %d", c.role, got, c.want)
		}
	}
}

func TestAtLeast(t *testing.T) {
	cases := []struct {
		have, min string
		want      bool
	}{
		// 同级通过
		{"admin", "admin", true},
		{"viewer", "viewer", true},
		// 高于门槛通过
		{"owner", "admin", true},
		{"admin", "analyst", true},
		{"analyst", "viewer", true},
		// 低于门槛拒绝
		{"viewer", "admin", false},
		{"analyst", "owner", false},
		// min 未知 -> 一律拒绝(即便 have 是最高角色),防止误传门槛导致越权
		{"owner", "", false},
		{"owner", "superuser", false},
		// have 未知 -> rank 0,拒绝
		{"", "viewer", false},
		{"bogus", "viewer", false},
		// 两者皆未知 -> 拒绝
		{"", "", false},
	}
	for _, c := range cases {
		if got := AtLeast(c.have, c.min); got != c.want {
			t.Errorf("AtLeast(%q, %q) = %v, want %v", c.have, c.min, got, c.want)
		}
	}
}
