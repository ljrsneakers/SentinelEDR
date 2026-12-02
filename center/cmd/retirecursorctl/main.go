// Command retirecursorctl 对单个已永久退役 Agent 的 Redis ingest cursor 执行带外回收。
//
// 工具不负责吊销 Agent 或停止 ingest；运维必须先完成这两项并显式确认。数据库只把
// Agent 自身 revoked tombstone + 精确证书指纹视为授权，随后才允许一次性 Redis I/O。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/sentineledr/center/internal/pipeline"
	"github.com/sentineledr/center/internal/storage"
)

var errCursorRetirementFailed = errors.New("cursor retirement failed")

type retirementVerifier interface {
	VerifyRetiredAgent(context.Context, string, string) error
	Close()
}

type retirementExecutor interface {
	Retire(context.Context, string) (pipeline.CursorRetirementResult, error)
	Close() error
}

type retirementDependencies struct {
	openStore   func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (retirementVerifier, error)
	openRetirer func(context.Context, string, string, pipeline.RedisDialConfig) (retirementExecutor, error)
}

func productionRetirementDependencies() retirementDependencies {
	return retirementDependencies{
		openStore: func(ctx context.Context, databaseURL string, log *slog.Logger,
			dialConfig storage.PostgresDialConfig,
		) (retirementVerifier, error) {
			return storage.New(ctx, databaseURL, log, dialConfig)
		},
		openRetirer: func(ctx context.Context, redisURL, stream string,
			dialConfig pipeline.RedisDialConfig,
		) (retirementExecutor, error) {
			return pipeline.NewCursorRetirerFromURL(ctx, redisURL, stream, dialConfig)
		},
	}
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, agentID, err := run(ctx, os.Args[1:], os.Getenv, log, productionRetirementDependencies())
	if err != nil {
		log.Error("cursor retirement failed")
		os.Exit(1)
	}
	log.Info("cursor retirement completed",
		"agent_id", agentID,
		"cursor_deleted", result.Deleted,
		"last_sequence", result.LastSequence,
		"retirement_confirmation", "permanent-and-ingest-quiesced",
	)
	if result.Deleted {
		fmt.Println("deleted")
	} else {
		fmt.Println("already-absent")
	}
}

func run(ctx context.Context, args []string, getenv func(string) string, log *slog.Logger,
	deps retirementDependencies,
) (pipeline.CursorRetirementResult, string, error) {
	if ctx == nil || ctx.Err() != nil || getenv == nil || log == nil ||
		deps.openStore == nil || deps.openRetirer == nil {
		return pipeline.CursorRetirementResult{}, "", errCursorRetirementFailed
	}
	flags := flag.NewFlagSet("retirecursorctl", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	agentID := flags.String("agent", "", "canonical retired Agent UUID")
	fingerprint := flags.String("fingerprint", "", "retired certificate SHA-256 DER fingerprint")
	approvePermanent := flags.Bool("approve-permanent-retirement", false,
		"confirm the Agent identity will never be reused")
	approveQuiesced := flags.Bool("approve-ingest-quiesced", false,
		"confirm all ingest traffic for this Agent is stopped")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !*approvePermanent || !*approveQuiesced ||
		pipeline.ValidateCursorRetirementInput(*agentID) != nil ||
		!storage.ValidCertificateFingerprint(*fingerprint) {
		return pipeline.CursorRetirementResult{}, "", errCursorRetirementFailed
	}

	databaseURL := getenv("DATABASE_URL")
	redisURL := getenv("REDIS_URL")
	if databaseURL == "" || strings.TrimSpace(databaseURL) != databaseURL ||
		redisURL == "" || strings.TrimSpace(redisURL) != redisURL {
		return pipeline.CursorRetirementResult{}, "", errCursorRetirementFailed
	}

	store, ok := callOpenRetirementStore(ctx, deps.openStore, databaseURL, log, storage.PostgresDialConfig{
		AllowPlaintext: getenv("POSTGRES_ALLOW_PLAINTEXT") == "1",
	})
	if !ok {
		return pipeline.CursorRetirementResult{}, "", errCursorRetirementFailed
	}
	defer safeCloseRetirementStore(store)
	if !callVerifyRetirement(ctx, store, *agentID, *fingerprint) {
		return pipeline.CursorRetirementResult{}, "", errCursorRetirementFailed
	}

	retirer, ok := callOpenCursorRetirer(ctx, deps.openRetirer, redisURL, getenv("EVENTS_STREAM"),
		pipeline.RedisDialConfig{AllowPlaintext: getenv("REDIS_ALLOW_PLAINTEXT") == "1"})
	if !ok {
		return pipeline.CursorRetirementResult{}, "", errCursorRetirementFailed
	}
	defer safeCloseCursorRetirer(retirer)
	result, ok := callRetireCursor(ctx, retirer, *agentID)
	if !ok {
		return pipeline.CursorRetirementResult{}, "", errCursorRetirementFailed
	}
	return result, *agentID, nil
}

func callOpenRetirementStore(ctx context.Context,
	opener func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (retirementVerifier, error),
	databaseURL string, log *slog.Logger, dialConfig storage.PostgresDialConfig,
) (store retirementVerifier, completed bool) {
	defer func() {
		if recover() != nil {
			store = nil
			completed = false
		}
	}()
	store, err := opener(ctx, databaseURL, log, dialConfig)
	return store, err == nil && store != nil
}

func callVerifyRetirement(ctx context.Context, store retirementVerifier,
	agentID, fingerprint string,
) (verified bool) {
	defer func() {
		if recover() != nil {
			verified = false
		}
	}()
	return store != nil && store.VerifyRetiredAgent(ctx, agentID, fingerprint) == nil
}

func callOpenCursorRetirer(ctx context.Context,
	opener func(context.Context, string, string, pipeline.RedisDialConfig) (retirementExecutor, error),
	redisURL, stream string, dialConfig pipeline.RedisDialConfig,
) (retirer retirementExecutor, completed bool) {
	defer func() {
		if recover() != nil {
			retirer = nil
			completed = false
		}
	}()
	retirer, err := opener(ctx, redisURL, stream, dialConfig)
	return retirer, err == nil && retirer != nil
}

func callRetireCursor(ctx context.Context, retirer retirementExecutor,
	agentID string,
) (result pipeline.CursorRetirementResult, completed bool) {
	defer func() {
		if recover() != nil {
			result = pipeline.CursorRetirementResult{}
			completed = false
		}
	}()
	if retirer == nil {
		return pipeline.CursorRetirementResult{}, false
	}
	result, err := retirer.Retire(ctx, agentID)
	return result, err == nil && pipeline.ValidCursorRetirementResult(result)
}

func safeCloseRetirementStore(store retirementVerifier) {
	defer func() { _ = recover() }()
	if store != nil {
		store.Close()
	}
}

func safeCloseCursorRetirer(retirer retirementExecutor) {
	defer func() { _ = recover() }()
	if retirer != nil {
		_ = retirer.Close()
	}
}
