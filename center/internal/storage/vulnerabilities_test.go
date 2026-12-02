package storage

import "testing"

func TestClampVulnerabilityLimit(t *testing.T) {
	for _, test := range []struct{ in, want int }{
		{0, DefaultVulnerabilityLimit}, {-1, DefaultVulnerabilityLimit},
		{25, 25}, {MaxVulnerabilityLimit + 1, MaxVulnerabilityLimit},
	} {
		if got := ClampVulnerabilityLimit(test.in); got != test.want {
			t.Errorf("ClampVulnerabilityLimit(%d)=%d, want %d", test.in, got, test.want)
		}
	}
}
