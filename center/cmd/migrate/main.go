// Command migrate 将 center 内嵌的正向数据库迁移应用到 DATABASE_URL 指向的库。
//
// 它作为独立入口存在,便于在部署流水线中(init 容器 / CI 步骤 / 手动运维)先于
// api、worker 运行,确保 schema 就绪后业务进程再启动。迁移器自身用 advisory lock
// 串行化,故多副本并发执行本命令也是安全的。
//
// 用法:
//
//	DATABASE_URL=postgres://user:pass@host:5432/db  center-migrate
package main

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/sentineledr/center/internal/migrate"
	"github.com/sentineledr/center/internal/storage"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	dbURL := os.Getenv("DATABASE_URL")
	if strings.TrimSpace(dbURL) == "" {
		log.Error("DATABASE_URL 未设置")
		os.Exit(1)
	}

	// 迁移可能包含建表 / 建索引等较重 DDL,给一个宽松但有界的总超时,避免流水线卡死。
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	pool, err := storage.OpenPool(ctx, dbURL, storage.PostgresDialConfig{
		AllowPlaintext: os.Getenv("POSTGRES_ALLOW_PLAINTEXT") == "1",
	})
	if err != nil {
		log.Error("连接数据库失败")
		os.Exit(1)
	}
	defer storage.ClosePool(pool)

	applied, err := migrate.Run(ctx, pool, log)
	if err != nil {
		log.Error("迁移失败", "err", err)
		os.Exit(1)
	}
	log.Info("迁移完成", "applied", applied)
}
