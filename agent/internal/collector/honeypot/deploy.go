package honeypot

import (
	"log/slog"
	"path/filepath"
)

// depTemplate is one built-in decoy definition planted by deployDecoys. name is
// the on-disk filename (joined onto each honeypot dir), kind mirrors the Kind*
// vocabulary, and content is the plausible-but-non-functional file body.
type depTemplate struct {
	name    string
	kind    string
	content string
}

// depTemplates is the fixed set of built-in decoys planted into every honeypot
// directory. Each file is shaped like the juicy loot an intruder hunts for after
// a foothold, but every credential value is deliberately non-functional: hosts
// point at the unroutable .invalid TLD and secrets are obvious placeholders, so a
// stolen decoy can never authenticate against a real service. The body must only
// look convincing — it never has to work.
var depTemplates = []depTemplate{
	{
		name: ".env",
		kind: KindCredentials,
		content: "APP_ENV=production\n" +
			"APP_KEY=base64:Zm9vYmFyYmF6cXV4MDAwMDAwMDAwMDAwMDAwMDA=\n" +
			"DB_CONNECTION=mysql\n" +
			"DB_HOST=db-internal.invalid\n" +
			"DB_PORT=3306\n" +
			"DB_DATABASE=app_prod\n" +
			"DB_USERNAME=app_admin\n" +
			"DB_PASSWORD=Xk3Rf9Qm2Lp7Ws0Zt\n" +
			"REDIS_HOST=cache-internal.invalid\n" +
			"MAIL_PASSWORD=Pq8Nv4Hb1Yc6Dr\n",
	},
	{
		name: "wp-config.php.bak",
		kind: KindBackup,
		content: "<?php\n" +
			"define('DB_NAME', 'wp_prod');\n" +
			"define('DB_USER', 'wp_admin');\n" +
			"define('DB_PASSWORD', 'Wp7Rq2Tn9Vb3Xs');\n" +
			"define('DB_HOST', 'localhostdb.invalid');\n" +
			"define('AUTH_KEY', 'placeholder-auth-key-0000000000');\n" +
			"$table_prefix = 'wp_';\n",
	},
	{
		name: "config.php",
		kind: KindConfig,
		content: "<?php\n" +
			"return [\n" +
			"    'db' => [\n" +
			"        'host' => 'db.internal.invalid',\n" +
			"        'user' => 'svc_app',\n" +
			"        'pass' => 'Sv9Cf4Mk1Db6Rt',\n" +
			"    ],\n" +
			"];\n",
	},
	{
		name: "db_backup.sql",
		kind: KindDBDump,
		content: "-- MySQL dump\n" +
			"INSERT INTO users (user,pass) VALUES ('admin','$2y$10$abcdefghijklmnopqrstuv');\n",
	},
}

// deployDecoys idempotently plants the built-in decoy templates into each of the
// given honeypot directories. It is the ONLY sanctioned write path in the whole
// collector: it creates regular files exclusively inside a listed dir, never
// overwrites an existing file (O_EXCL), and never deletes, chmods or truncates
// anything. It returns the number of files it actually created — files that were
// already present are skipped and NOT counted, which is what makes repeated calls
// converge to zero new writes.
//
// When dirs is empty, Deploy still plants into the agent-owned defaultDecoyDir so
// enabling Deploy without configuring Dirs is not a silent no-op. A nil log falls
// back to slog.Default().
func deployDecoys(dirs []string, log *slog.Logger) int {
	if log == nil {
		log = slog.Default()
	}
	if len(dirs) == 0 {
		dirs = []string{defaultDecoyDir}
	}

	created := 0
	for _, dir := range dirs {
		dir = filepath.Clean(dir)
		root, err := depOpenRoot(dir)
		if err != nil {
			hpLog(log, slog.LevelDebug, "honeypot: deploy root unavailable")
			continue
		}
		for _, t := range depTemplates {
			if depPlant(root, t, log) {
				created++
			}
		}
		root.close()
	}
	return created
}

// depPlant writes a single decoy template into dir, returning true only when it
// creates a brand-new file. The write is bounded three ways: the path is built
// with filepath.Join(dir, name) so it cannot leave dir by construction, hpWithin
// re-asserts containment defensively, and O_EXCL guarantees an existing file
// (operator- or attacker-placed) is never clobbered. Any error other than "file
// already exists" is logged at Debug and the file is skipped.
func depPlant(root *depRoot, t depTemplate, log *slog.Logger) bool {
	if root == nil || !depSafeName(t.name) {
		hpLog(log, slog.LevelDebug, "honeypot: deploy target refused")
		return false
	}
	f, err := root.create(t.name)
	if err != nil {
		if depExists(err) {
			return false // already present => idempotent skip, not an error
		}
		hpLog(log, slog.LevelDebug, "honeypot: plant failed")
		return false
	}

	if n, err := f.WriteString(t.content); err != nil || n != len(t.content) {
		hpLog(log, slog.LevelDebug, "honeypot: write failed")
		_ = f.Close()
		return false
	}
	if err := f.Sync(); err != nil {
		hpLog(log, slog.LevelDebug, "honeypot: sync failed")
		_ = f.Close()
		return false
	}
	if err := f.Close(); err != nil {
		hpLog(log, slog.LevelDebug, "honeypot: close failed")
		return false
	}
	return true
}
