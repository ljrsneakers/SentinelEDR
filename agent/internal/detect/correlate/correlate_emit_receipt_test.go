package correlate

import (
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

// M4.517a: the chain dedup key (emitted) is written only after the pipeline
// accepts the correlation event, so a rejected chain is raised again by the
// next matching command instead of being suppressed for 2×Window.
func TestRejectedChainIsRaisedAgain(t *testing.T) {
	for _, rejection := range []error{collector.ErrQueueFull, collector.ErrStopping} {
		t.Run(rejection.Error(), func(t *testing.T) {
			base := time.Date(2026, 10, 14, 3, 0, 0, 0, time.UTC)
			cur := base
			m := newTestManager(t, Config{}, &cur, map[string]int{"root": 0})
			m.Observe(sshAccepted("45.9.148.99", "root", 1, cur), func(model.Event) error {
				t.Fatal("a login must not emit")
				return nil
			})
			cur = base.Add(10 * time.Second)
			p := procEvent(0, "reverse_shell", "reverse_shell", 95, model.SevCritical, 2, cur)

			offers := 0
			m.Observe(p, func(model.Event) error { offers++; return rejection })
			if offers != 1 || len(m.emitted) != 0 {
				t.Fatalf("offers=%d emitted=%d, want one rejected chain and no dedup key", offers, len(m.emitted))
			}

			var got []model.Event
			accept := func(e model.Event) error { got = append(got, e); return nil }
			m.Observe(p, accept)
			if len(got) != 1 || got[0].Type != model.EventCorrelation || len(m.emitted) != 1 {
				t.Fatalf("retry chains=%d emitted=%d, want one accepted chain committed", len(got), len(m.emitted))
			}
			m.Observe(p, accept)
			if len(got) != 1 {
				t.Fatalf("accepted chain not deduplicated: %d", len(got))
			}
		})
	}
}
