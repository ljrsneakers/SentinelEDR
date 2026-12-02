package ingest

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/sentineledr/center/internal/pipeline"
)

func TestIndependentServersShareAtomicRedisCursor(t *testing.T) {
	mini, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	defer mini.Close()
	firstClient := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	secondClient := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	defer func() { _ = firstClient.Close() }()
	defer func() { _ = secondClient.Close() }()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	first := &Server{sink: pipeline.NewProducer(firstClient, ""), log: log}
	second := &Server{sink: pipeline.NewProducer(secondClient, ""), log: log}
	events := []Event{{Seq: 1, Type: "ssh"}, {Seq: 2, Type: "fim"}, {Seq: 3, Type: "weblog"}}
	type result struct {
		response  BatchResponse
		completed bool
	}
	results := make(chan result, 2)
	var start sync.WaitGroup
	start.Add(1)
	for _, server := range []*Server{first, second} {
		go func(current *Server) {
			start.Wait()
			response, completed := current.acceptBatch(context.Background(),
				"aaaaaaaa-1111-4a11-8b11-111111111111", events, 3)
			results <- result{response: response, completed: completed}
		}(server)
	}
	start.Done()

	accepted := 0
	for range 2 {
		outcome := <-results
		if !outcome.completed || outcome.response.AckedSeq != 3 {
			t.Fatalf("server outcome = %+v", outcome)
		}
		accepted += outcome.response.Accepted
	}
	if accepted != 3 || firstClient.XLen(context.Background(), pipeline.DefaultStream).Val() != 3 {
		t.Fatalf("accepted=%d stream=%d, want 3/3", accepted,
			firstClient.XLen(context.Background(), pipeline.DefaultStream).Val())
	}
}
