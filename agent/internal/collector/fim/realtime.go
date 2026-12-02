package fim

import (
	"errors"
	"time"
)

const (
	defaultRealtimeDebounce   = 500 * time.Millisecond
	defaultRealtimeMinScan    = 5 * time.Second
	defaultRealtimeMaxWatches = 16_384
	hardRealtimeMaxWatches    = 65_536
)

var errRealtimeUnavailable = errors.New("fim realtime monitor unavailable")

type realtimeNotice struct {
	rebuild bool
}

type realtimeSession struct {
	notices  <-chan realtimeNotice
	failures <-chan struct{}
	close    func() error
}

type realtimeOpenFunc func([]string, int) (realtimeSession, error)

func callOpenRealtime(open realtimeOpenFunc, roots []string, limit int) (session realtimeSession, failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			session = realtimeSession{}
			failed = true
		}
	}()
	if open == nil {
		return realtimeSession{}, true
	}
	session, err := open(append([]string(nil), roots...), limit)
	if err != nil || session.notices == nil || session.failures == nil || session.close == nil {
		return realtimeSession{}, true
	}
	return session, false
}

func callCloseRealtime(close func() error) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return close == nil || close() != nil
}
