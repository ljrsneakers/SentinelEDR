//go:build postgresintegration

package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// alertDeliveryRaceOutcome 把一次并发调用的结果归入固定类别，便于跨轮统计失败率。
type alertDeliveryRaceOutcome int

const (
	alertDeliveryRaceOK alertDeliveryRaceOutcome = iota
	alertDeliveryRaceInvalid
	alertDeliveryRaceUnique
	alertDeliveryRaceOther
)

func classifyAlertDeliveryRace(err error) alertDeliveryRaceOutcome {
	var pgErr *pgconn.PgError
	switch {
	case err == nil:
		return alertDeliveryRaceOK
	case errors.Is(err, ErrInvalidAlertDeliveryHistory):
		return alertDeliveryRaceInvalid
	case errors.As(err, &pgErr) && pgErr.Code == "23505":
		return alertDeliveryRaceUnique
	default:
		return alertDeliveryRaceOther
	}
}

// raceAlertDelivery 让每个独立连接（各自 MaxConns=1 的池）在同一闸门释放后同时执行
// call，最大化同 id 首写同时越过主键预检的窗口。
func raceAlertDelivery(stores []*Postgres, call func(i int, store *Postgres) error) []error {
	errs := make([]error, len(stores))
	gate := make(chan struct{})
	var ready, done sync.WaitGroup
	for i, store := range stores {
		ready.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			ready.Done()
			<-gate
			errs[i] = call(i, store)
		}()
	}
	ready.Wait()
	close(gate)
	done.Wait()
	return errs
}

// TestAlertDeliveryHistoryConcurrentSameIDIntegration 是 M4.495a（D-34）的确定性回归：
// 以真实 Worker LOGIN 槽的多个独立连接反复并发写同一投递 id。修复前，同组织并发首写
// 会在非仲裁的 alert_delivery_attempts_id_org_unique 上报 23505；修复后必须零 23505、
// 恰好一行且全部按既有幂等语义返回 nil。跨组织同 id 时，只有先提交者的组织能成功，
// 另一组织全部得到 ErrInvalidAlertDeliveryHistory，且既不能改写也不能读到对方的行。
func TestAlertDeliveryHistoryConcurrentSameIDIntegration(t *testing.T) {
	ownerURL := os.Getenv("TEST_DATABASE_URL")
	apiURL := os.Getenv("TEST_API_DATABASE_URL")
	workerURL := os.Getenv("TEST_WORKER_DATABASE_URL")
	if ownerURL == "" || apiURL == "" || workerURL == "" {
		t.Fatal("TEST_DATABASE_URL, TEST_API_DATABASE_URL and TEST_WORKER_DATABASE_URL are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	owner := openRuntimeIntegrationPool(t, ctx, ownerURL)
	defer ClosePool(owner)
	apiPool := openRuntimeIntegrationPool(t, ctx, apiURL)
	defer ClosePool(apiPool)
	const workers = 8
	stores := make([]*Postgres, 0, workers)
	for range workers {
		pool := openRuntimeIntegrationPool(t, ctx, workerURL)
		defer ClosePool(pool)
		stores = append(stores, NewWithPool(pool, nil))
	}
	apiStore := NewWithPool(apiPool, nil)

	const (
		orgA     = "58495000-0000-4000-8000-00000000000a"
		orgB     = "58495000-0000-4000-8000-00000000000b"
		serverA  = "58495001-0000-4000-8000-00000000000a"
		serverB  = "58495001-0000-4000-8000-00000000000b"
		findingA = "58495002-0000-4000-8000-00000000000a"
		findingB = "58495002-0000-4000-8000-00000000000b"
		rounds   = 100
	)
	cleanup := func() {
		c, stop := context.WithTimeout(context.Background(), 20*time.Second)
		defer stop()
		_, _ = owner.Exec(c, `DELETE FROM alert_delivery_attempts WHERE org_id IN ($1::uuid,$2::uuid)`, orgA, orgB)
		_, _ = owner.Exec(c, `DELETE FROM findings WHERE org_id IN ($1::uuid,$2::uuid)`, orgA, orgB)
		_, _ = owner.Exec(c, `DELETE FROM servers WHERE id IN ($1::uuid,$2::uuid)`, serverA, serverB)
		_, _ = owner.Exec(c, `DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`, orgA, orgB)
	}
	cleanup()
	defer cleanup()
	if _, err := owner.Exec(ctx, `INSERT INTO organizations(id,name) VALUES
      ($1::uuid,'M4.495a org A'),($2::uuid,'M4.495a org B')`, orgA, orgB); err != nil {
		t.Fatalf("insert organizations: %v", err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO servers(id,org_id,hostname,status) VALUES
      ($1::uuid,$2::uuid,'m4495-a','online'),($3::uuid,$4::uuid,'m4495-b','online')`,
		serverA, orgA, serverB, orgB); err != nil {
		t.Fatalf("insert servers: %v", err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO findings(id,org_id,server_id,type,title) VALUES
      ($1::uuid,$2::uuid,$3::uuid,'process','M4.495a A'),
      ($4::uuid,$5::uuid,$6::uuid,'process','M4.495a B')`,
		findingA, orgA, serverA, findingB, orgB, serverB); err != nil {
		t.Fatalf("insert findings: %v", err)
	}

	type rowFact struct {
		count     int
		orgID     string
		findingID string
		kind      string
		status    string
		completed bool
	}
	readRow := func(id string) rowFact {
		t.Helper()
		var fact rowFact
		if err := owner.QueryRow(ctx, `SELECT count(*)::int,
          COALESCE(min(org_id::text),''),COALESCE(min(finding_id::text),''),
          COALESCE(min(kind),''),COALESCE(min(status),''),COALESCE(bool_and(completed_at IS NOT NULL),false)
        FROM alert_delivery_attempts WHERE id=$1::uuid`, id).Scan(
			&fact.count, &fact.orgID, &fact.findingID, &fact.kind, &fact.status, &fact.completed); err != nil {
			t.Fatalf("read attempt row: %v", err)
		}
		return fact
	}

	type phaseTally struct {
		badRounds int
		calls     [4]int
		firstBad  string
	}
	report := func(name string, tally phaseTally) {
		t.Helper()
		t.Logf("phase %s: bad rounds %d/%d; calls ok=%d invalid=%d unique23505=%d other=%d",
			name, tally.badRounds, rounds, tally.calls[alertDeliveryRaceOK], tally.calls[alertDeliveryRaceInvalid],
			tally.calls[alertDeliveryRaceUnique], tally.calls[alertDeliveryRaceOther])
		if tally.badRounds != 0 {
			t.Errorf("phase %s: %d/%d rounds violated idempotent convergence (unique23505 calls=%d, other calls=%d); first: %s",
				name, tally.badRounds, rounds, tally.calls[alertDeliveryRaceUnique],
				tally.calls[alertDeliveryRaceOther], tally.firstBad)
		}
	}
	attemptID := func(phase, round int) string {
		return fmt.Sprintf("5849510%d-%04x-4000-8000-000000000000", phase, round)
	}

	// 阶段 1/2：同组织同 id 并发 start / 并发 complete（补建终态），全部必须为 nil。
	sameOrg := []struct {
		phase    int
		name     string
		call     func(*Postgres, AlertDeliveryAttempt) error
		status   string
		complete bool
	}{
		{phase: 1, name: "same-org-start", status: AlertDeliveryRunning,
			call: func(s *Postgres, a AlertDeliveryAttempt) error { return s.StartAlertDelivery(ctx, a) }},
		{phase: 2, name: "same-org-complete", status: AlertDeliveryAccepted, complete: true,
			call: func(s *Postgres, a AlertDeliveryAttempt) error {
				return s.CompleteAlertDelivery(ctx, AlertDeliveryCompletion{AlertDeliveryAttempt: a, Status: AlertDeliveryAccepted})
			}},
	}
	for _, phase := range sameOrg {
		var tally phaseTally
		for round := range rounds {
			attempt := AlertDeliveryAttempt{ID: attemptID(phase.phase, round), OrgID: orgA,
				FindingID: findingA, Kind: AlertChannelTelegram}
			errs := raceAlertDelivery(stores, func(_ int, s *Postgres) error { return phase.call(s, attempt) })
			bad := ""
			for _, err := range errs {
				outcome := classifyAlertDeliveryRace(err)
				tally.calls[outcome]++
				if outcome != alertDeliveryRaceOK && bad == "" {
					bad = err.Error()
				}
			}
			if fact := readRow(attempt.ID); fact.count != 1 || fact.orgID != orgA || fact.findingID != findingA ||
				fact.kind != AlertChannelTelegram || fact.status != phase.status || fact.completed != phase.complete {
				if bad == "" {
					bad = fmt.Sprintf("row=%+v", fact)
				}
			}
			if bad != "" {
				tally.badRounds++
				if tally.firstBad == "" {
					tally.firstBad = bad
				}
			}
		}
		report(phase.name, tally)
	}

	// 阶段 3/4：两个组织以同一 id 并发写。前四个连接代表组织 A，后四个代表组织 B。
	won := map[string]int{}
	crossOrg := []struct {
		phase int
		name  string
		call  func(*Postgres, AlertDeliveryAttempt, string) error
		// status 返回某组织获胜时行内应有的状态。
		status func(org string) string
	}{
		{phase: 3, name: "cross-org-start",
			call:   func(s *Postgres, a AlertDeliveryAttempt, _ string) error { return s.StartAlertDelivery(ctx, a) },
			status: func(string) string { return AlertDeliveryRunning }},
		{phase: 4, name: "cross-org-complete",
			call: func(s *Postgres, a AlertDeliveryAttempt, status string) error {
				return s.CompleteAlertDelivery(ctx, AlertDeliveryCompletion{AlertDeliveryAttempt: a, Status: status})
			},
			status: func(org string) string {
				if org == orgA {
					return AlertDeliveryAccepted
				}
				return AlertDeliveryUnknown
			}},
	}
	for _, phase := range crossOrg {
		var tally phaseTally
		for round := range rounds {
			id := attemptID(phase.phase, round)
			attempts := map[string]AlertDeliveryAttempt{
				orgA: {ID: id, OrgID: orgA, FindingID: findingA, Kind: AlertChannelWebhook},
				orgB: {ID: id, OrgID: orgB, FindingID: findingB, Kind: AlertChannelWebhook},
			}
			orgOf := func(i int) string {
				if i < workers/2 {
					return orgA
				}
				return orgB
			}
			errs := raceAlertDelivery(stores, func(i int, s *Postgres) error {
				org := orgOf(i)
				return phase.call(s, attempts[org], phase.status(org))
			})
			fact := readRow(id)
			bad := ""
			if fact.count != 1 || (fact.orgID != orgA && fact.orgID != orgB) {
				bad = fmt.Sprintf("row=%+v", fact)
			} else if fact.findingID != attempts[fact.orgID].FindingID || fact.status != phase.status(fact.orgID) {
				bad = fmt.Sprintf("winner row mismatched its own org: %+v", fact)
			}
			for i, err := range errs {
				outcome := classifyAlertDeliveryRace(err)
				tally.calls[outcome]++
				want := alertDeliveryRaceInvalid
				if orgOf(i) == fact.orgID {
					want = alertDeliveryRaceOK
				}
				if outcome != want && bad == "" {
					bad = fmt.Sprintf("worker org=%s winner=%s outcome=%d err=%v", orgOf(i), fact.orgID, outcome, err)
				}
			}
			if bad != "" {
				tally.badRounds++
				if tally.firstBad == "" {
					tally.firstBad = bad
				}
			} else {
				won[fact.orgID]++
			}
		}
		report(phase.name, tally)
	}

	// 租户读面：每个组织只能列出本组织 finding 的行，且行数与本组织实际获胜轮次一致。
	listAll := func(org string) []AlertDeliveryHistoryItem {
		t.Helper()
		var all []AlertDeliveryHistoryItem
		query := AlertDeliveryHistoryQuery{OrgID: org, Limit: MaxAlertDeliveryHistoryLimit}
		for page := 0; page < 16; page++ {
			items, err := apiStore.ListAlertDeliveryHistory(ctx, query)
			if err != nil {
				t.Fatalf("list org history: %v", err)
			}
			all = append(all, items...)
			if len(items) < MaxAlertDeliveryHistoryLimit {
				return all
			}
			last := items[len(items)-1]
			query.Before, query.BeforeID = last.AttemptedAt, last.ID
		}
		t.Fatal("org history pagination did not terminate")
		return nil
	}
	if t.Failed() {
		return
	}
	for org, finding := range map[string]string{orgA: findingA, orgB: findingB} {
		items := listAll(org)
		want := won[org]
		if org == orgA {
			want += 2 * rounds
		}
		if len(items) != want {
			t.Fatalf("org %s history rows=%d, want %d", org, len(items), want)
		}
		for _, item := range items {
			if item.FindingID != finding {
				t.Fatalf("org %s listed foreign finding %s for attempt %s", org, item.FindingID, item.ID)
			}
		}
	}
	t.Logf("cross-org winners: A=%d B=%d", won[orgA], won[orgB])
}
