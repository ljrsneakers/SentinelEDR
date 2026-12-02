module github.com/sentineledr/agent

go 1.25.0

require (
	github.com/fsnotify/fsnotify v1.10.1
	go.etcd.io/bbolt v1.5.0
	gopkg.in/natefinch/lumberjack.v2 v2.2.1
	gopkg.in/yaml.v3 v3.0.1
)

require filippo.io/edwards25519 v1.2.0 // indirect

require (
	github.com/go-sql-driver/mysql v1.11.0
	golang.org/x/sys v0.45.0
)
