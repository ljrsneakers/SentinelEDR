// Command quarantinectl 对单条未知 Agent quarantine 证据执行带外授权回放。
//
// 现存 quarantine 不保存原 TLS 证书指纹，因此工具要求运维显式提供当前证书
// SHA-256 DER 指纹并确认“旧来源无法追溯绑定”。它只证明当前 Agent/Server/证书获准，
// 复验旧 ingest HMAC 后以 active key 重签；不自动扫描、不删除原证据。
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

var errReplayFailed = errors.New("quarantine replay failed")

type replayAuthorizer interface {
	AuthorizeAgent(context.Context, string, string) error
	Close()
}

type replayExecutor interface {
	Replay(context.Context, string, string) (pipeline.QuarantineReplayResult, error)
	Close() error
}

type replayDependencies struct {
	openStore    func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (replayAuthorizer, error)
	openReplayer func(context.Context, string, pipeline.QuarantineReplayConfig, pipeline.RedisDialConfig) (replayExecutor, error)
}

func productionReplayDependencies() replayDependencies {
	return replayDependencies{
		openStore: func(ctx context.Context, databaseURL string, log *slog.Logger,
			dialConfig storage.PostgresDialConfig,
		) (replayAuthorizer, error) {
			return storage.New(ctx, databaseURL, log, dialConfig)
		},
		openReplayer: func(ctx context.Context, redisURL string, cfg pipeline.QuarantineReplayConfig,
			dialConfig pipeline.RedisDialConfig,
		) (replayExecutor, error) {
			return pipeline.NewQuarantineReplayerFromURL(ctx, redisURL, cfg, dialConfig)
		},
	}
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, sourceID, err := run(ctx, os.Args[1:], os.Getenv, log, productionReplayDependencies())
	if err != nil {
		log.Error("quarantine replay failed")
		os.Exit(1)
	}
	log.Info("quarantine replay completed",
		"source_id", sourceID,
		"raw_id", result.StreamID,
		"already_replayed", result.AlreadyReplayed,
		"source_certificate_binding", "operator-approved-unbound",
	)
	fmt.Println(result.StreamID)
}

func run(ctx context.Context, args []string, getenv func(string) string, log *slog.Logger,
	deps replayDependencies,
) (pipeline.QuarantineReplayResult, string, error) {
	if ctx == nil || ctx.Err() != nil || getenv == nil || log == nil ||
		deps.openStore == nil || deps.openReplayer == nil {
		return pipeline.QuarantineReplayResult{}, "", errReplayFailed
	}
	flags := flag.NewFlagSet("quarantinectl", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	quarantineID := flags.String("id", "", "quarantine Stream ID")
	agentID := flags.String("agent", "", "expected canonical Agent UUID")
	fingerprint := flags.String("fingerprint", "", "current certificate SHA-256 DER fingerprint")
	approveUnbound := flags.Bool("approve-unbound-source", false,
		"confirm legacy evidence has no historical certificate binding")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !*approveUnbound ||
		pipeline.ValidateQuarantineReplayInput(*quarantineID, *agentID) != nil ||
		!storage.ValidCertificateFingerprint(*fingerprint) {
		return pipeline.QuarantineReplayResult{}, "", errReplayFailed
	}

	databaseURL := getenv("DATABASE_URL")
	redisURL := getenv("REDIS_URL")
	if databaseURL == "" || strings.TrimSpace(databaseURL) != databaseURL ||
		redisURL == "" || strings.TrimSpace(redisURL) != redisURL {
		return pipeline.QuarantineReplayResult{}, "", errReplayFailed
	}
	auth, err := pipeline.NewEnvelopeAuth(getenv("EVENTS_HMAC_ACTIVE_KID"), getenv("EVENTS_HMAC_KEYS"))
	if err != nil {
		return pipeline.QuarantineReplayResult{}, "", errReplayFailed
	}

	store, ok := callOpenReplayStore(ctx, deps.openStore, databaseURL, log, storage.PostgresDialConfig{
		AllowPlaintext: getenv("POSTGRES_ALLOW_PLAINTEXT") == "1",
	})
	if !ok {
		return pipeline.QuarantineReplayResult{}, "", errReplayFailed
	}
	defer safeCloseReplayStore(store)
	if !callAuthorizeReplay(ctx, store, *agentID, *fingerprint) {
		return pipeline.QuarantineReplayResult{}, "", errReplayFailed
	}

	replayer, ok := callOpenReplayer(ctx, deps.openReplayer, redisURL, pipeline.QuarantineReplayConfig{
		Stream:           getenv("EVENTS_STREAM"),
		QuarantineStream: pipeline.DefaultQuarantineStream,
		SourceGroup:      getenv("EVENTS_GROUP"),
		EnvelopeAuth:     auth,
	}, pipeline.RedisDialConfig{AllowPlaintext: getenv("REDIS_ALLOW_PLAINTEXT") == "1"})
	if !ok {
		return pipeline.QuarantineReplayResult{}, "", errReplayFailed
	}
	defer safeCloseReplayer(replayer)
	result, ok := callReplay(ctx, replayer, *quarantineID, *agentID)
	if !ok {
		return pipeline.QuarantineReplayResult{}, "", errReplayFailed
	}
	return result, *quarantineID, nil
}

func callOpenReplayStore(ctx context.Context,
	opener func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (replayAuthorizer, error),
	databaseURL string, log *slog.Logger, dialConfig storage.PostgresDialConfig,
) (store replayAuthorizer, completed bool) {
	defer func() {
		if recover() != nil {
			store = nil
			completed = false
		}
	}()
	store, err := opener(ctx, databaseURL, log, dialConfig)
	return store, err == nil && store != nil
}

func callAuthorizeReplay(ctx context.Context, store replayAuthorizer, agentID, fingerprint string) (authorized bool) {
	defer func() {
		if recover() != nil {
			authorized = false
		}
	}()
	return store != nil && store.AuthorizeAgent(ctx, agentID, fingerprint) == nil
}

func callOpenReplayer(ctx context.Context,
	opener func(context.Context, string, pipeline.QuarantineReplayConfig, pipeline.RedisDialConfig) (replayExecutor, error),
	redisURL string, cfg pipeline.QuarantineReplayConfig, dialConfig pipeline.RedisDialConfig,
) (replayer replayExecutor, completed bool) {
	defer func() {
		if recover() != nil {
			replayer = nil
			completed = false
		}
	}()
	replayer, err := opener(ctx, redisURL, cfg, dialConfig)
	return replayer, err == nil && replayer != nil
}

func callReplay(ctx context.Context, replayer replayExecutor, quarantineID, agentID string) (
	result pipeline.QuarantineReplayResult, completed bool,
) {
	defer func() {
		if recover() != nil {
			result = pipeline.QuarantineReplayResult{}
			completed = false
		}
	}()
	if replayer == nil {
		return pipeline.QuarantineReplayResult{}, false
	}
	result, err := replayer.Replay(ctx, quarantineID, agentID)
	return result, err == nil && pipeline.ValidQuarantineReplayResult(result)
}

func safeCloseReplayStore(store replayAuthorizer) {
	defer func() { _ = recover() }()
	if store != nil {
		store.Close()
	}
}

func safeCloseReplayer(replayer replayExecutor) {
	defer func() { _ = recover() }()
	if replayer != nil {
		_ = replayer.Close()
	}
}
