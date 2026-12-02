package honeypot

import "context"

type hpDiscoverState uint8

const (
	hpDiscoverOK hpDiscoverState = iota
	hpDiscoverFailed
	hpDiscoverBudget
)

func hpDiscoverCanceled(ctx context.Context) bool { return ctx.Err() != nil }
