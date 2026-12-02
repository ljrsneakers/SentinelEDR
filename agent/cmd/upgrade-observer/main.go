// Command upgrade-observer emits one bounded, read-only daemon-upgrade
// observation for the fixed SentinelEDR installation paths.
package main

import (
	"os"

	"github.com/sentineledr/agent/internal/upgrade"
)

func main() {
	if len(os.Args) != 1 {
		fixedFailure()
	}
	observation, err := upgrade.ObserveFixed()
	if err != nil {
		fixedFailure()
	}
	body, err := upgrade.MarshalObservation(observation)
	if err != nil {
		fixedFailure()
	}
	body = append(body, '\n')
	if n, err := os.Stdout.Write(body); err != nil || n != len(body) {
		fixedFailure()
	}
}

func fixedFailure() {
	_, _ = os.Stderr.WriteString("status=unknown reason=observation_failed\n")
	os.Exit(1)
}
