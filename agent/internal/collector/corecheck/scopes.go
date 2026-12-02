package corecheck

// WordPressScope returns the immutable release-owned WordPress surface. The live
// wp-config.php and all wp-content data are deliberately absent.
func WordPressScope() Scope {
	return Scope{
		Product:    "wordpress",
		ExactRoots: []string{"wp-admin", "wp-includes"},
		RootFiles: []string{
			"index.php", "license.txt", "readme.html", "wp-activate.php",
			"wp-blog-header.php", "wp-comments-post.php", "wp-config-sample.php",
			"wp-cron.php", "wp-links-opml.php", "wp-load.php", "wp-login.php",
			"wp-mail.php", "wp-settings.php", "wp-signup.php", "wp-trackback.php",
			"xmlrpc.php",
		},
	}
}

// EyouCMSScope returns the release-owned ThinkPHP framework surface. Mutable
// application/, data/, uploads/ and database credentials are deliberately absent.
func EyouCMSScope() Scope {
	return Scope{Product: "eyoucms", ExactRoots: []string{"core"}}
}

// ScopeForProduct is the manifest tool's product allowlist.
func ScopeForProduct(product string) (Scope, bool) {
	switch product {
	case "wordpress":
		return WordPressScope(), true
	case "eyoucms":
		return EyouCMSScope(), true
	default:
		return Scope{}, false
	}
}
