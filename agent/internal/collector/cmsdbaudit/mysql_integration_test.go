package cmsdbaudit

import (
	"context"
	"errors"
	"os"
	"testing"
)

func TestMySQLAuditIntegration(t *testing.T) {
	socket := os.Getenv("SENTINELEDR_CMSDB_TEST_SOCKET")
	password := os.Getenv("SENTINELEDR_CMSDB_TEST_PASSWORD")
	if socket == "" || password == "" {
		t.Skip("set SENTINELEDR_CMSDB_TEST_SOCKET and SENTINELEDR_CMSDB_TEST_PASSWORD")
	}
	common := target{
		SiteRoot: "/www/wwwroot/integration.test", Socket: socket, Database: "cmsaudit",
		Username: "sentineledr_audit", Password: password,
	}
	wordpress := common
	wordpress.CMS = "wordpress"
	wordpress.TablePrefix = "wp_"
	wp, err := auditMySQL(context.Background(), wordpress)
	if err != nil {
		t.Fatalf("WordPress audit error = %v", err)
	}
	if len(wp.Accounts) != 1 || wp.Accounts[0].Name != "wp-owner" || len(wp.ActivePlugins) != 2 {
		t.Fatalf("WordPress snapshot = %+v", wp)
	}

	eyou := common
	eyou.CMS = "eyoucms"
	eyou.TablePrefix = "ey_"
	ey, err := auditMySQL(context.Background(), eyou)
	if err != nil {
		t.Fatalf("EyouCMS audit error = %v", err)
	}
	if len(ey.Accounts) != 2 || ey.Accounts[0].Role != "super_admin" || ey.Accounts[1].Enabled {
		t.Fatalf("EyouCMS snapshot = %+v", ey)
	}

	malformed := common
	malformed.CMS = "wordpress"
	malformed.TablePrefix = "bad_"
	if _, err := auditMySQL(context.Background(), malformed); !errors.Is(err, errInvalidSnapshot) {
		t.Fatalf("oversized SQL success value error = %v, want fixed invalid snapshot", err)
	}
}
