module github.com/sentineledr/agent

go 1.22

require (
	github.com/fsnotify/fsnotify v1.7.0
	go.etcd.io/bbolt v1.3.11
	gopkg.in/natefinch/lumberjack.v2 v2.2.1
	gopkg.in/yaml.v3 v3.0.1
)

require filippo.io/edwards25519 v1.1.0 // indirect

require (
	github.com/go-sql-driver/mysql v1.9.3
	golang.org/x/sys v0.4.0
)
