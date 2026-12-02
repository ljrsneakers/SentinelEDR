//go:build !linux

package fim

func openRealtimeMonitor([]string, int) (realtimeSession, error) {
	return realtimeSession{}, errRealtimeUnavailable
}
