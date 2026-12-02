package cmsdbaudit

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/go-sql-driver/mysql"
)

const auditTimeout = 10 * time.Second

func auditMySQL(ctx context.Context, value target) (snapshot, error) {
	target, err := validateAndFreezeTarget(value)
	if err != nil || ctx == nil {
		return snapshot{}, errInvalidCredential
	}
	deadlineCtx, cancel := context.WithTimeout(ctx, auditTimeout)
	defer cancel()

	cfg := mysql.NewConfig()
	cfg.User = target.Username
	cfg.Passwd = target.Password
	cfg.Net = "unix"
	cfg.Addr = target.Socket
	cfg.DBName = target.Database
	cfg.Collation = "utf8mb4_unicode_ci"
	cfg.Timeout = 5 * time.Second
	cfg.ReadTimeout = auditTimeout
	cfg.WriteTimeout = 5 * time.Second
	cfg.MaxAllowedPacket = 1 << 20
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return snapshot{}, errDatabaseAudit
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)
	db.SetConnMaxLifetime(auditTimeout)
	defer func() { _ = db.Close() }()
	if err := db.PingContext(deadlineCtx); err != nil {
		return snapshot{}, errDatabaseAudit
	}

	var result snapshot
	switch target.CMS {
	case "wordpress":
		result, err = auditWordPress(deadlineCtx, db, target)
	case "eyoucms":
		result, err = auditEyouCMS(deadlineCtx, db, target)
	default:
		return snapshot{}, errInvalidCredential
	}
	if err != nil {
		return snapshot{}, err
	}
	return validateAndFreezeSnapshot(result)
}

func auditWordPress(ctx context.Context, db *sql.DB, target target) (snapshot, error) {
	users := quoteTable(target.TablePrefix + "users")
	usermeta := quoteTable(target.TablePrefix + "usermeta")
	query := fmt.Sprintf(`SELECT u.ID,
CASE WHEN OCTET_LENGTH(u.user_login) BETWEEN 1 AND 256 THEN u.user_login ELSE '' END,
(OCTET_LENGTH(u.user_login) BETWEEN 1 AND 256) AS fields_ok
FROM %s u INNER JOIN %s m ON m.user_id=u.ID
WHERE m.meta_key=? AND m.meta_value LIKE '%%s:13:"administrator";b:1%%'
ORDER BY u.ID ASC LIMIT ?`, users, usermeta)
	rows, err := db.QueryContext(ctx, query, target.TablePrefix+"capabilities", maxAccounts+1)
	if err != nil {
		return snapshot{}, errDatabaseAudit
	}
	accounts := make([]account, 0, 8)
	for rows.Next() {
		var item account
		var fieldsOK bool
		if err := rows.Scan(&item.ID, &item.Name, &fieldsOK); err != nil || !fieldsOK || len(accounts) >= maxAccounts {
			_ = rows.Close()
			return snapshot{}, errInvalidSnapshot
		}
		item.Role = "administrator"
		item.Enabled = true
		accounts = append(accounts, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return snapshot{}, errDatabaseAudit
	}
	if err := rows.Close(); err != nil {
		return snapshot{}, errDatabaseAudit
	}

	options := quoteTable(target.TablePrefix + "options")
	optionQuery := fmt.Sprintf(`SELECT
CASE WHEN OCTET_LENGTH(option_value)<=? THEN option_value ELSE '' END,
(OCTET_LENGTH(option_value)<=?) AS fields_ok
FROM %s WHERE option_name='active_plugins' LIMIT 2`, options)
	optionRows, err := db.QueryContext(ctx, optionQuery, maxPluginOption, maxPluginOption)
	if err != nil {
		return snapshot{}, errDatabaseAudit
	}
	defer func() { _ = optionRows.Close() }()
	plugins := []string{}
	count := 0
	for optionRows.Next() {
		count++
		var raw string
		var fieldsOK bool
		if count > 1 || optionRows.Scan(&raw, &fieldsOK) != nil || !fieldsOK {
			return snapshot{}, errInvalidSnapshot
		}
		plugins, err = parseActivePlugins(raw)
		if err != nil {
			return snapshot{}, errInvalidSnapshot
		}
	}
	if err := optionRows.Err(); err != nil {
		return snapshot{}, errDatabaseAudit
	}
	return snapshot{Accounts: accounts, ActivePlugins: plugins}, nil
}

func auditEyouCMS(ctx context.Context, db *sql.DB, target target) (snapshot, error) {
	admins := quoteTable(target.TablePrefix + "admin")
	query := fmt.Sprintf(`SELECT admin_id,
CASE WHEN OCTET_LENGTH(user_name) BETWEEN 1 AND 256 THEN user_name ELSE '' END,
role_id,status,(OCTET_LENGTH(user_name) BETWEEN 1 AND 256) AS fields_ok
FROM %s ORDER BY admin_id ASC LIMIT ?`, admins)
	rows, err := db.QueryContext(ctx, query, maxAccounts+1)
	if err != nil {
		return snapshot{}, errDatabaseAudit
	}
	defer func() { _ = rows.Close() }()
	accounts := make([]account, 0, 8)
	for rows.Next() {
		var item account
		var roleID int64
		var status int
		var fieldsOK bool
		if err := rows.Scan(&item.ID, &item.Name, &roleID, &status, &fieldsOK); err != nil ||
			!fieldsOK || len(accounts) >= maxAccounts || roleID < -1 || status < 0 || status > 1 {
			return snapshot{}, errInvalidSnapshot
		}
		if roleID == -1 {
			item.Role = "super_admin"
		} else {
			item.Role = fmt.Sprintf("role:%d", roleID)
		}
		item.Enabled = status == 1
		accounts = append(accounts, item)
	}
	if err := rows.Err(); err != nil {
		return snapshot{}, errDatabaseAudit
	}
	return snapshot{Accounts: accounts}, nil
}

func quoteTable(value string) string { return "`" + value + "`" }
