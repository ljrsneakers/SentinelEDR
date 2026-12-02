//go:build postgresintegration

package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// M4.509a：专项证据 View 与 Agent 当前合法 producer 形态对齐（0107）的真实 PostgreSQL 证明。
// 夹具由 bootstrap owner 写入；被测 Store、View 的 fields_ok 与主机响应候选函数一律经部署的
// API LOGIN 槽读取，并覆盖 auto（同一连接重复 6 次）与 force_generic_plan 两种计划模式，从而同时
// 证明 View 语义、Go 读侧边界与 API capability 的 ACL；pgxmock 无法证伪其中任何一项。

// m4509aProducerEvents 是在一次性 Linux 容器内调用 Agent 采集器真实构造路径（FIM 冷/暖扫描、
// 蜜罐预算耗尽事件、SSH 解析器、persist/sshkeys/vulnscan/wordpress/eyoucms/siteguard 检查器
// 加 stampSite、weblog handleLine、RPM 清册 collect、privesc capAudit）后，按 Center
// eventData 投影导出的事件正文（FIM 监控根改名为 /www/wwwroot/m4509 并按同一算法重算
// root_id）。它们是 M4.509a 修复前被 View 判 fields_ok=false 的真实 producer 形态及对照组。
var m4509aProducerEvents = []string{
	`{"data":{"detail":{"method":"keyboard-interactive/pam","port":50022},"entities":{"ip":"45.9.148.99"},"message":"SSH login accepted from 45.9.148.99 via keyboard-interactive/pam","score":10,"severity":"info","title":"SSH login accepted"},"name":"ssh.keyboard_interactive_pam","trace_key":"45.9.148.99","type":"ssh"}`,
	`{"data":{"detail":{"method":"keyboard-interactive","port":50023},"entities":{"ip":"45.9.148.99"},"message":"SSH login accepted from 45.9.148.99 via keyboard-interactive","score":10,"severity":"info","title":"SSH login accepted"},"name":"ssh.keyboard_interactive","trace_key":"45.9.148.99","type":"ssh"}`,
	`{"data":{"detail":{"method":"publickey","port":50024},"entities":{"ip":"45.9.148.99"},"message":"SSH login accepted from 45.9.148.99 via publickey","score":10,"severity":"info","title":"SSH login accepted"},"name":"ssh.publickey","trace_key":"45.9.148.99","type":"ssh"}`,
	`{"data":{"detail":{"attack_type":"honeypot_tripwire","category":"operational","dirs":["/opt/hp","/srv/decoys"],"max_decoys":256,"max_entries":4096,"rule":"hp_capacity_exceeded"},"message":"honeypot discovery exceeded its traversal budget (max 4096 entries / 256 decoys) before completing; a decoy directory may be flooded — tripwire visibility is degraded this scan","score":50,"severity":"medium","title":"Honeypot discovery capacity exceeded"},"name":"honeypot.capacity_default","trace_key":"","type":"honeypot"}`,
	`{"data":{"detail":{"attack_type":"honeypot_tripwire","category":"operational","dirs":["/srv/decoys"],"max_decoys":16,"max_entries":4096,"rule":"hp_capacity_exceeded"},"message":"honeypot discovery exceeded its traversal budget (max 4096 entries / 16 decoys) before completing; a decoy directory may be flooded — tripwire visibility is degraded this scan","score":50,"severity":"medium","title":"Honeypot discovery capacity exceeded"},"name":"honeypot.capacity_small","trace_key":"","type":"honeypot"}`,
	`{"data":{"detail":{"attack_type":"honeypot_tripwire","carried_forward":3,"category":"operational","rule":"hp_root_unreadable","unreadable_dirs":["/srv/decoys"]},"message":"1 honeypot directory unreadable this scan; 3 baselined decoy(s) carried forward (not reported deleted)","score":50,"severity":"medium","title":"Honeypot directory unreadable"},"name":"honeypot.unreadable","trace_key":"","type":"honeypot"}`,
	`{"data":{"detail":{"attack_type":"capability_escalation","caps":["cap_kill","cap_net_raw","cap_sys_module","cap_sys_rawio","cap_syslog"],"category":"capability","dangerous_caps":["cap_sys_module","cap_sys_rawio","cap_syslog"],"detail":"file carries Linux capabilities: cap_kill, cap_net_raw, cap_sys_module, cap_sys_rawio, cap_syslog","evidence":"cap_kill, cap_net_raw, cap_sys_module, cap_sys_rawio, cap_syslog","mode":"0755","rule":"cap_dangerous","target":"/usr/local/bin/logtool","unexpected_caps":["cap_kill"]},"entities":{"file":"/usr/local/bin/logtool"},"message":"File carries privileged capabilities: file carries Linux capabilities: cap_kill, cap_net_raw, cap_sys_module, cap_sys_rawio, cap_syslog","score":80,"severity":"high","title":"File carries privileged capabilities"},"name":"privilege.caps_syslog_sys_module","trace_key":"vuln:/usr/local/bin/logtool","type":"vuln"}`,
	`{"data":{"detail":{"attack_type":"capability_escalation","caps":["cap_sys_ptrace","cap_sys_admin"],"category":"capability","dangerous_caps":["cap_sys_admin","cap_sys_ptrace"],"detail":"file carries Linux capabilities: cap_sys_ptrace, cap_sys_admin","evidence":"cap_sys_ptrace, cap_sys_admin","mode":"0755","rule":"cap_dangerous","target":"/usr/local/bin/plaincap"},"entities":{"file":"/usr/local/bin/plaincap"},"message":"File carries privileged capabilities: file carries Linux capabilities: cap_sys_ptrace, cap_sys_admin","score":80,"severity":"high","title":"File carries privileged capabilities"},"name":"privilege.caps_sys_admin_ptrace","trace_key":"vuln:/usr/local/bin/plaincap","type":"vuln"}`,
	`{"data":{"detail":{"gained_setid":true,"gid":0,"hash":"bf664cf84f00f6ed76164c8457fdeaf8e4dee547226e9ffcf8274e2d2246fed9","inode":1347120,"mode":8389101,"mtime":1791892692,"old_gid":0,"old_mode":493,"old_uid":0,"op":"attributes","size":20,"uid":0},"entities":{"file":"/www/wwwroot/m4509/bin/tool","gid":"0","uid":"0"},"message":"/www/wwwroot/m4509/bin/tool permissions/ownership changed","score":75,"severity":"high","title":"File gained setuid/setgid bit"},"name":"fim.attributes_setid","trace_key":"/www/wwwroot/m4509/bin/tool","type":"fim"}`,
	`{"data":{"detail":{"gained_setid":true,"gid":0,"hash":"8f44045ed34fa252829504812a09fdbf879eaa73bf76edba36c6c5f9184f4652","inode":1347121,"mode":4194797,"mtime":1791892692,"old_gid":0,"old_mode":493,"old_uid":0,"op":"attributes","sensitive":true,"size":19,"uid":0},"entities":{"file":"/www/wwwroot/m4509/bin/tool.php","gid":"0","uid":"0"},"message":"/www/wwwroot/m4509/bin/tool.php permissions/ownership changed","score":75,"severity":"high","title":"File gained setuid/setgid bit"},"name":"fim.attributes_setid_sensitive","trace_key":"/www/wwwroot/m4509/bin/tool.php","type":"fim"}`,
	`{"data":{"detail":{"gained_setid":true,"gid":0,"hash":"29307444fe891f6d4657da7ae0f64216663afa59eddca7f12a797c8f0e6bdbd8","inode":1347122,"mode":8389101,"mtime":1791892692,"old_gid":0,"old_hash":"667f61a069b75f1f57fc561623da00e013e144221e8ea54de2803da9dd8aa952","old_mode":493,"old_uid":0,"op":"modified","response_identity_v1":{"device":"92","inode":"1347122","nlink":"1","relative_path":"bin/tool2","root_id":"fim-41e3d06f6a8761ab135ff2769104fbf2","sha256":"29307444fe891f6d4657da7ae0f64216663afa59eddca7f12a797c8f0e6bdbd8","size":"26"},"size":26,"uid":0},"entities":{"file":"/www/wwwroot/m4509/bin/tool2","gid":"0","uid":"0"},"message":"/www/wwwroot/m4509/bin/tool2 modified","score":75,"severity":"high","title":"File modified and gained setuid/setgid bit"},"name":"fim.modified_setid","trace_key":"/www/wwwroot/m4509/bin/tool2","type":"fim"}`,
	`{"data":{"detail":{"gained_setid":true,"gid":0,"hash":"a6792b77489fe473cb5e99fdf084750110cbeca46c84f4ad0a10a93b60d641cc","inode":1347123,"mode":4194797,"mtime":1791892692,"old_gid":0,"old_hash":"cdd6c8e65e13bad495a78275d26344682045ef4e730a9f2a9b05a7476244f06d","old_mode":493,"old_uid":0,"op":"modified","response_identity_v1":{"device":"92","inode":"1347123","nlink":"1","relative_path":"bin/tool3.php","root_id":"fim-41e3d06f6a8761ab135ff2769104fbf2","sha256":"a6792b77489fe473cb5e99fdf084750110cbeca46c84f4ad0a10a93b60d641cc","size":"25"},"sensitive":true,"size":25,"uid":0},"entities":{"file":"/www/wwwroot/m4509/bin/tool3.php","gid":"0","uid":"0"},"message":"/www/wwwroot/m4509/bin/tool3.php modified","score":75,"severity":"high","title":"File modified and gained setuid/setgid bit"},"name":"fim.modified_setid_sensitive","trace_key":"/www/wwwroot/m4509/bin/tool3.php","type":"fim"}`,
	`{"data":{"detail":{"gid":0,"hash":"b7b28a0e0ab3f5a6fd509bc23045da6f0a115134ed46c56849994a6d25741653","inode":1347118,"mode":420,"mtime":1791892692,"old_hash":"cdd6c8e65e13bad495a78275d26344682045ef4e730a9f2a9b05a7476244f06d","op":"modified","response_identity_v1":{"device":"92","inode":"1347118","nlink":"1","relative_path":"index.php","root_id":"fim-41e3d06f6a8761ab135ff2769104fbf2","sha256":"b7b28a0e0ab3f5a6fd509bc23045da6f0a115134ed46c56849994a6d25741653","size":"25"},"sensitive":true,"size":25,"uid":0},"entities":{"file":"/www/wwwroot/m4509/index.php","gid":"0","uid":"0"},"message":"/www/wwwroot/m4509/index.php modified","score":70,"severity":"high","title":"Sensitive file modified"},"name":"fim.modified_sensitive","trace_key":"/www/wwwroot/m4509/index.php","type":"fim"}`,
	`{"data":{"detail":{"gid":0,"hash":"e20a9ec905f98fa96e3d19d14834a5c5f8e7d5e92963b5717e71c7041e4ad66a","inode":1347125,"mode":420,"mtime":1791892692,"op":"added","response_identity_v1":{"device":"92","inode":"1347125","nlink":"1","relative_path":"up/ast.php","root_id":"fim-41e3d06f6a8761ab135ff2769104fbf2","sha256":"e20a9ec905f98fa96e3d19d14834a5c5f8e7d5e92963b5717e71c7041e4ad66a","size":"42"},"sensitive":true,"size":42,"uid":0},"entities":{"file":"/www/wwwroot/m4509/up/ast.php","gid":"0","uid":"0"},"message":"/www/wwwroot/m4509/up/ast.php created","score":80,"severity":"high","title":"New sensitive file created"},"name":"fim.added_ast","trace_key":"/www/wwwroot/m4509/up/ast.php","type":"fim"}`,
	`{"data":{"detail":{"attack_type":"php_webshell","evidence":"php_ast source=request_get sink=backtick hops=2","layers":0,"match_count":3,"obfuscated":false,"response_identity_v1":{"device":"92","inode":"1347125","nlink":"1","relative_path":"up/ast.php","root_id":"fim-41e3d06f6a8761ab135ff2769104fbf2","sha256":"e20a9ec905f98fa96e3d19d14834a5c5f8e7d5e92963b5717e71c7041e4ad66a","size":"42"},"rules":["ast_tainted_command","cmd_exec_user_input","backtick_exec"],"scanned_bytes":42},"entities":{"file":"/www/wwwroot/m4509/up/ast.php"},"message":"/www/wwwroot/m4509/up/ast.php scored 100 (php_webshell): PHP AST: request data flows into command execution","score":100,"severity":"critical","title":"PHP webshell detected"},"name":"webshell.ast_mixed","trace_key":"/www/wwwroot/m4509/up/ast.php","type":"webshell"}`,
	`{"data":{"detail":{"gid":0,"hash":"42fb53507275e50b3f8fd9a3d61206bb61b79aa1348ae3fd90bde6b4aa8de34c","inode":1347126,"mode":420,"mtime":1791892692,"op":"added","response_identity_v1":{"device":"92","inode":"1347126","nlink":"1","relative_path":"up/ast2.php","root_id":"fim-41e3d06f6a8761ab135ff2769104fbf2","sha256":"42fb53507275e50b3f8fd9a3d61206bb61b79aa1348ae3fd90bde6b4aa8de34c","size":"45"},"sensitive":true,"size":45,"uid":0},"entities":{"file":"/www/wwwroot/m4509/up/ast2.php","gid":"0","uid":"0"},"message":"/www/wwwroot/m4509/up/ast2.php created","score":80,"severity":"high","title":"New sensitive file created"},"name":"fim.added_ast_only","trace_key":"/www/wwwroot/m4509/up/ast2.php","type":"fim"}`,
	`{"data":{"detail":{"attack_type":"php_webshell","evidence":"php_ast source=request_post sink=include hops=2","layers":0,"match_count":1,"obfuscated":false,"response_identity_v1":{"device":"92","inode":"1347126","nlink":"1","relative_path":"up/ast2.php","root_id":"fim-41e3d06f6a8761ab135ff2769104fbf2","sha256":"42fb53507275e50b3f8fd9a3d61206bb61b79aa1348ae3fd90bde6b4aa8de34c","size":"45"},"rules":["ast_tainted_include"],"scanned_bytes":45},"entities":{"file":"/www/wwwroot/m4509/up/ast2.php"},"message":"/www/wwwroot/m4509/up/ast2.php scored 90 (php_webshell): PHP AST: request data flows into include/require","score":90,"severity":"critical","title":"PHP webshell detected"},"name":"webshell.ast_only","trace_key":"/www/wwwroot/m4509/up/ast2.php","type":"webshell"}`,
	`{"data":{"detail":{"gid":0,"hash":"dacf36547c7774a0a170806363b5d412991fbc0d6260b2c00b1d3a80a816c23f","inode":1347116,"mode":438,"mtime":1791892692,"old_gid":0,"old_mode":420,"old_uid":0,"op":"attributes","size":6,"uid":0,"world_writable":true},"entities":{"file":"/www/wwwroot/m4509/notes.txt","gid":"0","uid":"0"},"message":"/www/wwwroot/m4509/notes.txt permissions/ownership changed","score":15,"severity":"low","title":"File permissions or ownership changed"},"name":"fim.attributes","trace_key":"/www/wwwroot/m4509/notes.txt","type":"fim"}`,
	`{"data":{"detail":{"gid":0,"hash":"939991e874bf2bb8e22c379223273cd2b91f7369aa86836ecb43046569de591a","inode":1347117,"mode":416,"mtime":1791892692,"old_gid":0,"old_mode":420,"old_uid":0,"op":"attributes","sensitive":true,"size":14,"uid":0},"entities":{"file":"/www/wwwroot/m4509/secret.php","gid":"0","uid":"0"},"message":"/www/wwwroot/m4509/secret.php permissions/ownership changed","score":65,"severity":"high","title":"Sensitive file permissions or ownership changed"},"name":"fim.attributes_sensitive","trace_key":"/www/wwwroot/m4509/secret.php","type":"fim"}`,
	`{"data":{"detail":{"gid":0,"hash":"1f36535212976374af315daa2b3c0dca13981417323b9c422e8ab607f90542c1","inode":1347127,"mode":420,"mtime":1791892692,"op":"added","response_identity_v1":{"device":"92","inode":"1347127","nlink":"1","relative_path":"up/sig.php","root_id":"fim-41e3d06f6a8761ab135ff2769104fbf2","sha256":"1f36535212976374af315daa2b3c0dca13981417323b9c422e8ab607f90542c1","size":"29"},"sensitive":true,"size":29,"uid":0},"entities":{"file":"/www/wwwroot/m4509/up/sig.php","gid":"0","uid":"0"},"message":"/www/wwwroot/m4509/up/sig.php created","score":80,"severity":"high","title":"New sensitive file created"},"name":"fim.added_sig","trace_key":"/www/wwwroot/m4509/up/sig.php","type":"fim"}`,
	`{"data":{"detail":{"attack_type":"php_webshell","evidence":"php_ast source=request_post sink=eval hops=0","layers":0,"match_count":4,"obfuscated":false,"response_identity_v1":{"device":"92","inode":"1347127","nlink":"1","relative_path":"up/sig.php","root_id":"fim-41e3d06f6a8761ab135ff2769104fbf2","sha256":"1f36535212976374af315daa2b3c0dca13981417323b9c422e8ab607f90542c1","size":"29"},"rules":["ast_tainted_eval","eval_user_input","china_chopper","eval_call"],"scanned_bytes":29},"entities":{"file":"/www/wwwroot/m4509/up/sig.php"},"message":"/www/wwwroot/m4509/up/sig.php scored 100 (php_webshell): PHP AST: request data flows into code evaluation","score":100,"severity":"critical","title":"PHP webshell detected"},"name":"webshell.ast_eval_signature","trace_key":"/www/wwwroot/m4509/up/sig.php","type":"webshell"}`,
	`{"data":{"detail":{"attack_type":"rogue_account","category":"account","detail":"Account Root has UID 0 but is not root — a hidden root-privilege backdoor.","evidence":"Root: UID 0 (non-root), shell /bin/bash","rule":"rogue_uid0","target":"account:Root"},"entities":{"file":"/etc/passwd","user":"Root"},"message":"Root-equivalent account (UID 0): Account Root has UID 0 but is not root — a hidden root-privilege backdoor.","score":92,"severity":"critical","title":"Root-equivalent account (UID 0)"},"name":"persistence.rogue_uid0_upper","trace_key":"persist:account:Root","type":"integrity"}`,
	`{"data":{"detail":{"attack_type":"rogue_account","category":"account","detail":"Account 1backdoor has UID 0 but is not root — a hidden root-privilege backdoor.","evidence":"1backdoor: UID 0 (non-root), shell /bin/sh","rule":"rogue_uid0","target":"account:1backdoor"},"entities":{"file":"/etc/passwd","user":"1backdoor"},"message":"Root-equivalent account (UID 0): Account 1backdoor has UID 0 but is not root — a hidden root-privilege backdoor.","score":92,"severity":"critical","title":"Root-equivalent account (UID 0)"},"name":"persistence.rogue_uid0_digit","trace_key":"persist:account:1backdoor","type":"integrity"}`,
	`{"data":{"detail":{"attack_type":"rogue_account","category":"account","detail":"Account svc-ok has UID 0 but is not root — a hidden root-privilege backdoor.","evidence":"svc-ok: UID 0 (non-root), shell /bin/bash","rule":"rogue_uid0","target":"account:svc-ok"},"entities":{"file":"/etc/passwd","user":"svc-ok"},"message":"Root-equivalent account (UID 0): Account svc-ok has UID 0 but is not root — a hidden root-privilege backdoor.","score":92,"severity":"critical","title":"Root-equivalent account (UID 0)"},"name":"persistence.rogue_uid0_lower","trace_key":"persist:account:svc-ok","type":"integrity"}`,
	`{"data":{"detail":{"attack_type":"empty_password_account","category":"account","detail":"Account Root has an empty password field — anyone can log in as it without credentials.","evidence":"Root: \u003cempty password field\u003e","rule":"empty_password","target":"account:Root"},"entities":{"file":"/etc/shadow","user":"Root"},"message":"Account with empty password: Account Root has an empty password field — anyone can log in as it without credentials.","score":92,"severity":"critical","title":"Account with empty password"},"name":"persistence.empty_password_upper","trace_key":"persist:account:Root","type":"integrity"}`,
	`{"data":{"detail":{"attack_type":"empty_password_account","category":"account","detail":"Account 1backdoor has an empty password field — anyone can log in as it without credentials.","evidence":"1backdoor: \u003cempty password field\u003e","rule":"empty_password","target":"account:1backdoor"},"entities":{"file":"/etc/shadow","user":"1backdoor"},"message":"Account with empty password: Account 1backdoor has an empty password field — anyone can log in as it without credentials.","score":92,"severity":"critical","title":"Account with empty password"},"name":"persistence.empty_password_digit","trace_key":"persist:account:1backdoor","type":"integrity"}`,
	`{"data":{"detail":{"attack_type":"empty_password_account","category":"account","detail":"Account svc-ok has an empty password field — anyone can log in as it without credentials.","evidence":"svc-ok: \u003cempty password field\u003e","rule":"empty_password","target":"account:svc-ok"},"entities":{"file":"/etc/shadow","user":"svc-ok"},"message":"Account with empty password: Account svc-ok has an empty password field — anyone can log in as it without credentials.","score":92,"severity":"critical","title":"Account with empty password"},"name":"persistence.empty_password_lower","trace_key":"persist:account:svc-ok","type":"integrity"}`,
	`{"data":{"detail":{"attack_type":"pam_module_backdoor","category":"pam","detail":"PAM service login invokes an external program via pam_exec; inspect the local PAM configuration","directive_fingerprint":"2eb1c723a4c315344847e48f4320184ea539a4a0dd7b6defff8b48cbeca0f67f","evidence":"pam_exec module with arguments configured","rule":"pam_exec_module","service":"login","target":"/etc/pam.d/login#pam_exec:2eb1c723a4c315344847e48f4320184ea539a4a0dd7b6defff8b48cbeca0f67f","technique":"T1556.003"},"entities":{"file":"/etc/pam.d/login","module":"pam_exec"},"message":"pam_exec.so runs an external program: PAM service login invokes an external program via pam_exec; inspect the local PAM configuration","score":75,"severity":"high","title":"pam_exec.so runs an external program"},"name":"ssh_residency.pam_login","trace_key":"sshkeys:/etc/pam.d/login#pam_exec:2eb1c723a4c315344847e48f4320184ea539a4a0dd7b6defff8b48cbeca0f67f","type":"integrity"}`,
	`{"data":{"detail":{"attack_type":"pam_module_backdoor","category":"pam","detail":"PAM service sshd~ invokes an external program via pam_exec; inspect the local PAM configuration","directive_fingerprint":"b0995e7bf5a0ec84d6d1a3aa7d662d98e0bf24f606272212040e88574c1af15d","evidence":"pam_exec module with arguments configured","rule":"pam_exec_module","service":"sshd~","target":"/etc/pam.d/sshd~#pam_exec:b0995e7bf5a0ec84d6d1a3aa7d662d98e0bf24f606272212040e88574c1af15d","technique":"T1556.003"},"entities":{"file":"/etc/pam.d/sshd~","module":"pam_exec"},"message":"pam_exec.so runs an external program: PAM service sshd~ invokes an external program via pam_exec; inspect the local PAM configuration","score":75,"severity":"high","title":"pam_exec.so runs an external program"},"name":"ssh_residency.pam_tilde","trace_key":"sshkeys:/etc/pam.d/sshd~#pam_exec:b0995e7bf5a0ec84d6d1a3aa7d662d98e0bf24f606272212040e88574c1af15d","type":"integrity"}`,
	`{"data":{"detail":{"attack_type":"misconfig","category":"perms","detail":"A sudoers drop-in is world-accessible","evidence":"mode 0644","mode":"0644","rule":"sudoers_world_accessible","target":"/etc/sudoers.d/ops"},"entities":{"file":"/etc/sudoers.d/ops"},"message":"World-accessible sudoers drop-in: A sudoers drop-in is world-accessible","score":75,"severity":"high","title":"World-accessible sudoers drop-in"},"name":"baseline.sudoers_dropin","trace_key":"vuln:/etc/sudoers.d/ops","type":"vuln"}`,
	`{"data":{"detail":{"attack_type":"misconfig","category":"perms","detail":"A sudoers drop-in is world-accessible","evidence":"mode 0644","mode":"0644","rule":"sudoers_world_accessible","target":"/etc/sudoers.d/ops~"},"entities":{"file":"/etc/sudoers.d/ops~"},"message":"World-accessible sudoers drop-in: A sudoers drop-in is world-accessible","score":75,"severity":"high","title":"World-accessible sudoers drop-in"},"name":"baseline.sudoers_dropin_tilde","trace_key":"vuln:/etc/sudoers.d/ops~","type":"vuln"}`,
	`{"data":{"detail":{"attack_type":"misconfig","category":"perms","detail":"A cron drop-in is world-writable; arbitrary scheduled command execution is possible","evidence":"mode 0666","mode":"0666","rule":"crontab_world_writable","target":"/etc/cron.d/backup@nightly"},"entities":{"file":"/etc/cron.d/backup@nightly"},"message":"World-writable cron drop-in: A cron drop-in is world-writable; arbitrary scheduled command execution is possible","score":75,"severity":"high","title":"World-writable cron drop-in"},"name":"baseline.cron_dropin_at","trace_key":"vuln:/etc/cron.d/backup@nightly","type":"vuln"}`,
	`{"data":{"detail":{"attack_type":"misconfig","category":"perms","detail":"An SSH private host key is over-permissive","evidence":"mode 0644","mode":"0644","rule":"ssh_host_key_exposed","target":"/etc/ssh/ssh_host_ed25519_key"},"entities":{"file":"/etc/ssh/ssh_host_ed25519_key"},"message":"Over-permissive SSH host key: An SSH private host key is over-permissive","score":75,"severity":"high","title":"Over-permissive SSH host key"},"name":"baseline.ssh_host_ed25519_key","trace_key":"vuln:/etc/ssh/ssh_host_ed25519_key","type":"vuln"}`,
	`{"data":{"detail":{"attack_type":"misconfig","category":"perms","detail":"An SSH private host key is over-permissive","evidence":"mode 0644","mode":"0644","rule":"ssh_host_key_exposed","target":"/etc/ssh/ssh_host_key"},"entities":{"file":"/etc/ssh/ssh_host_key"},"message":"Over-permissive SSH host key: An SSH private host key is over-permissive","score":75,"severity":"high","title":"Over-permissive SSH host key"},"name":"baseline.ssh_host_key_v1","trace_key":"vuln:/etc/ssh/ssh_host_key","type":"vuln"}`,
	`{"data":{"detail":{"attack_type":"misconfig","category":"perms","detail":"/home/alice@corp.example/.ssh/authorized_keys is world-writable; attacker can add SSH keys (persistence)","evidence":"mode 0666","mode":"0666","rule":"authorized_keys_world_writable","target":"/home/alice@corp.example/.ssh/authorized_keys"},"entities":{"file":"/home/alice@corp.example/.ssh/authorized_keys"},"message":"World-writable authorized_keys: /home/alice@corp.example/.ssh/authorized_keys is world-writable; attacker can add SSH keys (persistence)","score":75,"severity":"high","title":"World-writable authorized_keys"},"name":"baseline.authorized_keys_at","trace_key":"vuln:/home/alice@corp.example/.ssh/authorized_keys","type":"vuln"}`,
	`{"data":{"detail":{"attack_type":"misconfig","category":"perms","detail":"/home/bob/.ssh/authorized_keys is world-writable; attacker can add SSH keys (persistence)","evidence":"mode 0666","mode":"0666","rule":"authorized_keys_world_writable","target":"/home/bob/.ssh/authorized_keys"},"entities":{"file":"/home/bob/.ssh/authorized_keys"},"message":"World-writable authorized_keys: /home/bob/.ssh/authorized_keys is world-writable; attacker can add SSH keys (persistence)","score":75,"severity":"high","title":"World-writable authorized_keys"},"name":"baseline.authorized_keys","trace_key":"vuln:/home/bob/.ssh/authorized_keys","type":"vuln"}`,
	`{"data":{"detail":{"attack_type":"cross_site_symlink","category":"isolation","detail":"a symlink in this site's tree points into another site's document root","domain":"a.example.com","evidence":"/www/a/ lead -\u003e /www/b/config.php","peer":"b.example.com","rule":"cross_site_symlink","target":"/www/a/ lead"},"entities":{"file":"/www/a/ lead"},"message":"Cross-site symlink: a symlink in this site's tree points into another site's document root","score":80,"severity":"high","title":"Cross-site symlink"},"name":"site_isolation.symlink_leading_space","trace_key":"site:/www/a/ lead","type":"vuln"}`,
	`{"data":{"detail":{"attack_type":"cross_site_symlink","category":"isolation","detail":"a symlink in this site's tree points into another site's document root","domain":"a.example.com","evidence":"/www/a/link  -\u003e /www/b/config.php","peer":"b.example.com","rule":"cross_site_symlink","target":"/www/a/link "},"entities":{"file":"/www/a/link "},"message":"Cross-site symlink: a symlink in this site's tree points into another site's document root","score":80,"severity":"high","title":"Cross-site symlink"},"name":"site_isolation.symlink_trailing_space","trace_key":"site:/www/a/link ","type":"vuln"}`,
	`{"data":{"detail":{"attack_type":"cross_site_symlink","category":"isolation","detail":"a symlink in this site's tree points into another site's document root","domain":"a.example.com","evidence":"/www/a/link  -\u003e /www/b/config.php","peer":"b.example.com","rule":"cross_site_symlink","target":"/www/a/link "},"entities":{"file":"/www/a/link "},"message":"Cross-site symlink: a symlink in this site's tree points into another site's document root","score":80,"severity":"high","title":"Cross-site symlink"},"name":"site_isolation.symlink_trailing_nbsp","trace_key":"site:/www/a/link ","type":"vuln"}`,
	`{"data":{"detail":{"attack_type":"cross_site_symlink","category":"isolation","detail":"a symlink in this site's tree points into another site's document root","domain":"a.example.com","evidence":"/www/a/plain -\u003e /www/b/config.php","peer":"b.example.com","rule":"cross_site_symlink","target":"/www/a/plain"},"entities":{"file":"/www/a/plain"},"message":"Cross-site symlink: a symlink in this site's tree points into another site's document root","score":80,"severity":"high","title":"Cross-site symlink"},"name":"site_isolation.symlink_plain","trace_key":"site:/www/a/plain","type":"vuln"}`,
	`{"data":{"detail":{"attack_type":"rce","bytes":512,"log_time":"2026-10-13T09:00:00Z","matched":["rce","lfi"],"proto":"HTTP/1.1","query":"cmd=;cat%20/etc/passwd","referer":"-"},"entities":{"ip":"unix:","method":"GET","status":"200","url":"/index.php?cmd=;cat%20/etc/passwd","user_agent":"curl/8.5.0"},"message":"GET /index.php?cmd=;cat%20/etc/passwd from unix: (HTTP 200)","score":95,"severity":"critical","title":"Web attack: rce"},"name":"weblog.unix_socket","trace_key":"unix:","type":"weblog"}`,
	`{"data":{"detail":{"attack_type":"lfi","bytes":0,"log_time":"2026-10-13T09:00:01Z","matched":["lfi"],"proto":"HTTP/1.1","query":"","referer":"-"},"entities":{"ip":"web01.internal","method":"GET","status":"404","url":"/../../etc/passwd","user_agent":"curl/8.5.0"},"message":"GET /../../etc/passwd from web01.internal (HTTP 404)","score":85,"severity":"high","title":"Web attack: lfi"},"name":"weblog.hostname","trace_key":"web01.internal","type":"weblog"}`,
	`{"data":{"detail":{"attack_type":"rce","bytes":64,"log_time":"2026-10-13T09:00:02Z","matched":["rce"],"proto":"HTTP/1.1","query":"cmd=;id","referer":"-"},"entities":{"ip":"45.9.148.99","method":"GET","status":"200","url":"/index.php?cmd=;id","user_agent":"curl/8.5.0"},"message":"GET /index.php?cmd=;id from 45.9.148.99 (HTTP 200)","score":95,"severity":"critical","title":"Web attack: rce"},"name":"weblog.ip","trace_key":"45.9.148.99","type":"weblog"}`,
	`{"data":{"detail":{"attack_type":"package_inventory","complete":true,"digest":"c9759e93060461989094060aedf79c25d0cdc916d0b6b10ff29e3779b4a77365","ecosystem":"Rocky Linux:9","os_id":"rocky","os_version":"9.4","package_count":4,"packages":[{"name":"caret-tool","version":"^20240101git-.el9_4"},{"name":"openssl","version":"1:3.0.7-27.el9"},{"name":"tilde-tool","version":"~beta1-1.el9"},{"name":"under-tool","version":"2:_1.0-1.el9"}],"schema_version":1},"message":"Collected 4 installed source packages for local vulnerability matching","score":0,"severity":"info","title":"Software package inventory updated"},"name":"inventory.rpm_evr","trace_key":"inventory:Rocky Linux:9","type":"vuln"}`,
	`{"data":{"detail":{"attack_type":"webshell","category":"content","detail":"Filename hides a PHP extension (.php7) behind a later one — a double-extension upload the final-extension check misses, which a mis-configured server may execute as PHP.","evidence":"a.php7.jpeg","php_token":".php7","rule":"uploads_disguised","site":"/srv/wp","target":"/srv/wp/wp-content/uploads/2026/10/a.php7.jpeg","wp_version":"6.8.2"},"entities":{"file":"/srv/wp/wp-content/uploads/2026/10/a.php7.jpeg"},"message":"Disguised PHP payload in a WordPress media directory: Filename hides a PHP extension (.php7) behind a later one — a double-extension upload the final-extension check misses, which a mis-configured server may execute as PHP.","score":75,"severity":"high","title":"Disguised PHP payload in a WordPress media directory"},"name":"wordpress.disguised_php7","trace_key":"wordpress:/srv/wp/wp-content/uploads/2026/10/a.php7.jpeg","type":"integrity"}`,
	`{"data":{"detail":{"attack_type":"webshell","category":"content","detail":"Filename hides a PHP extension (.php5) behind a later one — a double-extension upload the final-extension check misses, which a mis-configured server may execute as PHP.","evidence":"avatar.php5.jpg","php_token":".php5","rule":"uploads_disguised","site":"/srv/wp","target":"/srv/wp/wp-content/uploads/2026/10/avatar.php5.jpg","wp_version":"6.8.2"},"entities":{"file":"/srv/wp/wp-content/uploads/2026/10/avatar.php5.jpg"},"message":"Disguised PHP payload in a WordPress media directory: Filename hides a PHP extension (.php5) behind a later one — a double-extension upload the final-extension check misses, which a mis-configured server may execute as PHP.","score":75,"severity":"high","title":"Disguised PHP payload in a WordPress media directory"},"name":"wordpress.disguised_php5","trace_key":"wordpress:/srv/wp/wp-content/uploads/2026/10/avatar.php5.jpg","type":"integrity"}`,
	`{"data":{"detail":{"attack_type":"webshell","category":"content","detail":"Filename hides a PHP extension (.php4) behind a later one — a double-extension upload the final-extension check misses, which a mis-configured server may execute as PHP.","evidence":"b.php4.webp","php_token":".php4","rule":"uploads_disguised","site":"/srv/wp","target":"/srv/wp/wp-content/uploads/2026/10/b.php4.webp","wp_version":"6.8.2"},"entities":{"file":"/srv/wp/wp-content/uploads/2026/10/b.php4.webp"},"message":"Disguised PHP payload in a WordPress media directory: Filename hides a PHP extension (.php4) behind a later one — a double-extension upload the final-extension check misses, which a mis-configured server may execute as PHP.","score":75,"severity":"high","title":"Disguised PHP payload in a WordPress media directory"},"name":"wordpress.disguised_php4","trace_key":"wordpress:/srv/wp/wp-content/uploads/2026/10/b.php4.webp","type":"integrity"}`,
	`{"data":{"detail":{"attack_type":"webshell","category":"content","detail":"Filename hides a PHP extension (.php) behind a later one — a double-extension upload the final-extension check misses, which a mis-configured server may execute as PHP.","evidence":"c.php.jpg","php_token":".php","rule":"uploads_disguised","site":"/srv/wp","target":"/srv/wp/wp-content/uploads/2026/10/c.php.jpg","wp_version":"6.8.2"},"entities":{"file":"/srv/wp/wp-content/uploads/2026/10/c.php.jpg"},"message":"Disguised PHP payload in a WordPress media directory: Filename hides a PHP extension (.php) behind a later one — a double-extension upload the final-extension check misses, which a mis-configured server may execute as PHP.","score":75,"severity":"high","title":"Disguised PHP payload in a WordPress media directory"},"name":"wordpress.disguised_php","trace_key":"wordpress:/srv/wp/wp-content/uploads/2026/10/c.php.jpg","type":"integrity"}`,
	`{"data":{"detail":{"attack_type":"webshell","category":"content","detail":"Filename hides a PHP extension (.php3) behind a later one — a double-extension upload the final-extension check misses, which a mis-configured server may execute as PHP.","evidence":"logo.php3.png","php_token":".php3","rule":"uploads_disguised","site":"/srv/wp","target":"/srv/wp/wp-content/uploads/2026/10/logo.php3.png","wp_version":"6.8.2"},"entities":{"file":"/srv/wp/wp-content/uploads/2026/10/logo.php3.png"},"message":"Disguised PHP payload in a WordPress media directory: Filename hides a PHP extension (.php3) behind a later one — a double-extension upload the final-extension check misses, which a mis-configured server may execute as PHP.","score":75,"severity":"high","title":"Disguised PHP payload in a WordPress media directory"},"name":"wordpress.disguised_php3","trace_key":"wordpress:/srv/wp/wp-content/uploads/2026/10/logo.php3.png","type":"integrity"}`,
	`{"data":{"detail":{"attack_type":"webshell","category":"content","detail":"Filename hides a PHP extension (.phps) behind a later one — a double-extension upload the final-extension check misses, which a mis-configured server may execute as PHP.","evidence":"x.phps.gif","php_token":".phps","rule":"uploads_disguised","site":"/srv/wp","target":"/srv/wp/wp-content/uploads/2026/10/x.phps.gif","wp_version":"6.8.2"},"entities":{"file":"/srv/wp/wp-content/uploads/2026/10/x.phps.gif"},"message":"Disguised PHP payload in a WordPress media directory: Filename hides a PHP extension (.phps) behind a later one — a double-extension upload the final-extension check misses, which a mis-configured server may execute as PHP.","score":75,"severity":"high","title":"Disguised PHP payload in a WordPress media directory"},"name":"wordpress.disguised_phps","trace_key":"wordpress:/srv/wp/wp-content/uploads/2026/10/x.phps.gif","type":"integrity"}`,
	`{"data":{"detail":{"attack_type":"webshell","category":"content","detail":"uploads/public static directories must never contain executable PHP; this is a webshell by location — remove it and audit the upload path.","evidence":"executable PHP file in static upload dir (uploads)","eyou_version":"1.6.7","rule":"ey_uploads_php","site":"/srv/eyou","target":"/srv/eyou/uploads/allimg/b.php..."},"entities":{"file":"/srv/eyou/uploads/allimg/b.php..."},"message":"Executable PHP in static upload directory: uploads/public static directories must never contain executable PHP; this is a webshell by location — remove it and audit the upload path.","score":92,"severity":"critical","title":"Executable PHP in static upload directory"},"name":"eyoucms.uploads_php_dots","trace_key":"eyoucms:/srv/eyou/uploads/allimg/b.php...","type":"integrity"}`,
	`{"data":{"detail":{"attack_type":"webshell","category":"content","detail":"uploads/public static directories must never contain executable PHP; this is a webshell by location — remove it and audit the upload path.","evidence":"executable PHP file in static upload dir (uploads)","eyou_version":"1.6.7","rule":"ey_uploads_php","site":"/srv/eyou","target":"/srv/eyou/uploads/allimg/c.php "},"entities":{"file":"/srv/eyou/uploads/allimg/c.php "},"message":"Executable PHP in static upload directory: uploads/public static directories must never contain executable PHP; this is a webshell by location — remove it and audit the upload path.","score":92,"severity":"critical","title":"Executable PHP in static upload directory"},"name":"eyoucms.uploads_php_space","trace_key":"eyoucms:/srv/eyou/uploads/allimg/c.php ","type":"integrity"}`,
	`{"data":{"detail":{"attack_type":"webshell","category":"content","detail":"uploads/public static directories must never contain executable PHP; this is a webshell by location — remove it and audit the upload path.","evidence":"executable PHP file in static upload dir (uploads)","eyou_version":"1.6.7","rule":"ey_uploads_php","site":"/srv/eyou","target":"/srv/eyou/uploads/allimg/ok.php"},"entities":{"file":"/srv/eyou/uploads/allimg/ok.php"},"message":"Executable PHP in static upload directory: uploads/public static directories must never contain executable PHP; this is a webshell by location — remove it and audit the upload path.","score":92,"severity":"critical","title":"Executable PHP in static upload directory"},"name":"eyoucms.uploads_php","trace_key":"eyoucms:/srv/eyou/uploads/allimg/ok.php","type":"integrity"}`,
	`{"data":{"detail":{"attack_type":"webshell","category":"content","detail":"uploads/public static directories must never contain executable PHP; this is a webshell by location — remove it and audit the upload path.","evidence":"executable PHP file in static upload dir (uploads)","eyou_version":"1.6.7","rule":"ey_uploads_php","site":"/srv/eyou","target":"/srv/eyou/uploads/allimg/trail.php."},"entities":{"file":"/srv/eyou/uploads/allimg/trail.php."},"message":"Executable PHP in static upload directory: uploads/public static directories must never contain executable PHP; this is a webshell by location — remove it and audit the upload path.","score":92,"severity":"critical","title":"Executable PHP in static upload directory"},"name":"eyoucms.uploads_php_trailing_dot","trace_key":"eyoucms:/srv/eyou/uploads/allimg/trail.php.","type":"integrity"}`,
	`{"data":{"detail":{"attack_type":"webshell","category":"content","detail":"A double-extension file smuggles a PHP payload past an extension filter.","evidence":"disguised upload in uploads: double extension .php.jpg","eyou_version":"1.6.7","rule":"ey_uploads_disguised","site":"/srv/eyou","target":"/srv/eyou/uploads/allimg/x.php.jpg"},"entities":{"file":"/srv/eyou/uploads/allimg/x.php.jpg"},"message":"Disguised double-extension PHP in static upload directory: A double-extension file smuggles a PHP payload past an extension filter.","score":75,"severity":"high","title":"Disguised double-extension PHP in static upload directory"},"name":"eyoucms.uploads_disguised","trace_key":"eyoucms:/srv/eyou/uploads/allimg/x.php.jpg","type":"integrity"}`,
}

const (
	m4509aOrgID    = "45090000-0000-4000-8000-0000000000a1"
	m4509aServerID = "45090000-0000-4000-8000-0000000000a2"
	m4509aAgentID  = "45090000-0000-4000-8000-0000000000a3"
)

type m4509aFixture struct {
	Name     string          `json:"name"`
	Type     string          `json:"type"`
	TraceKey string          `json:"trace_key"`
	Data     json.RawMessage `json:"data"`
}

// m4509aCase 是一条待写入的事件；expectOK=false 表示 0107 前后都必须被 View 判 false。
type m4509aCase struct {
	name     string
	view     string
	fixture  m4509aFixture
	expectOK bool
}

// m4509aDeleteKey 作为 m4509aEdit 的值时删除对应键。
type m4509aDeleteKey struct{}

// m4509aEdit 按点分路径改写 data 对象；数字以 json.Number 保真往返。
func m4509aEdit(t *testing.T, raw json.RawMessage, edits map[string]any) json.RawMessage {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var doc map[string]any
	if err := decoder.Decode(&doc); err != nil {
		t.Fatalf("decode fixture data: %v", err)
	}
	for path, value := range edits {
		parts := strings.Split(path, ".")
		node := doc
		for _, part := range parts[:len(parts)-1] {
			child, ok := node[part].(map[string]any)
			if !ok {
				t.Fatalf("fixture path %q is not an object", path)
			}
			node = child
		}
		if _, drop := value.(m4509aDeleteKey); drop {
			delete(node, parts[len(parts)-1])
			continue
		}
		node[parts[len(parts)-1]] = value
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("encode fixture data: %v", err)
	}
	return out
}

// m4509aReplace 在整条夹具（data 与 trace_key）中做一致的字面替换，保持派生字段互相吻合。
func m4509aReplace(t *testing.T, f m4509aFixture, name, old, replacement string) m4509aFixture {
	t.Helper()
	data := string(f.Data)
	if !strings.Contains(data, old) {
		t.Fatalf("fixture %s does not contain %q", f.Name, old)
	}
	f.Name = name
	f.Data = json.RawMessage(strings.ReplaceAll(data, old, replacement))
	f.TraceKey = strings.ReplaceAll(f.TraceKey, old, replacement)
	return f
}

var m4509aViews = map[string]struct {
	table   string
	invalid error
}{
	"ssh":            {"api_event_ssh_evidence", ErrInvalidSSHEventEvidence},
	"fim":            {"api_event_fim_evidence", ErrInvalidFIMEventEvidence},
	"honeypot":       {"api_event_honeypot_evidence", ErrInvalidHoneypotEventEvidence},
	"webshell":       {"api_event_webshell_evidence", ErrInvalidWebShellEventEvidence},
	"weblog":         {"api_event_weblog_evidence", ErrInvalidWebLogEventEvidence},
	"persistence":    {"api_event_persistence_evidence", ErrInvalidPersistenceEventEvidence},
	"ssh_residency":  {"api_event_ssh_residency_evidence", ErrInvalidSSHResidencyEventEvidence},
	"baseline":       {"api_event_security_baseline_evidence", ErrInvalidSecurityBaselineEventEvidence},
	"site_isolation": {"api_event_site_isolation_evidence", ErrInvalidSiteIsolationEventEvidence},
	"privilege":      {"api_event_privilege_surface_evidence", ErrInvalidPrivilegeSurfaceEventEvidence},
	"inventory":      {"api_event_inventory_snapshot_evidence", ErrInvalidInventorySnapshotEventEvidence},
	"wordpress":      {"api_event_wordpress_integrity_evidence", ErrInvalidWordPressIntegrityEventEvidence},
	"eyoucms":        {"api_event_eyoucms_integrity_evidence", ErrInvalidEyouCMSIntegrityEventEvidence},
}

func m4509aRead(ctx context.Context, store *Postgres, view, id string, at time.Time) (any, error) {
	switch view {
	case "ssh":
		return store.GetSSHEventEvidence(ctx, m4509aOrgID, id, at)
	case "fim":
		return store.GetFIMEventEvidence(ctx, m4509aOrgID, id, at)
	case "honeypot":
		return store.GetHoneypotEventEvidence(ctx, m4509aOrgID, id, at)
	case "webshell":
		return store.GetWebShellEventEvidence(ctx, m4509aOrgID, id, at)
	case "weblog":
		return store.GetWebLogEventEvidence(ctx, m4509aOrgID, id, at)
	case "persistence":
		return store.GetPersistenceEventEvidence(ctx, m4509aOrgID, id, at)
	case "ssh_residency":
		return store.GetSSHResidencyEventEvidence(ctx, m4509aOrgID, id, at)
	case "baseline":
		return store.GetSecurityBaselineEventEvidence(ctx, m4509aOrgID, id, at)
	case "site_isolation":
		return store.GetSiteIsolationEventEvidence(ctx, m4509aOrgID, id, at)
	case "privilege":
		return store.GetPrivilegeSurfaceEventEvidence(ctx, m4509aOrgID, id, at)
	case "inventory":
		return store.GetInventorySnapshotEventEvidence(ctx, m4509aOrgID, id, at)
	case "wordpress":
		return store.GetWordPressIntegrityEventEvidence(ctx, m4509aOrgID, id, at)
	case "eyoucms":
		return store.GetEyouCMSIntegrityEventEvidence(ctx, m4509aOrgID, id, at)
	}
	return nil, fmt.Errorf("unknown view %q", view)
}

// m4509aExpect 锁定新接受形态的精确投影，防止“fields_ok=t 但投影被置空/错位”的假阳性。
var m4509aExpect = map[string]func(t *testing.T, item any){
	"ssh.keyboard_interactive_pam": func(t *testing.T, item any) {
		v, ok := item.(SSHEventEvidence)
		if !ok || v.Kind != SSHEventKindAcceptedLogin || v.Method != "keyboard-interactive/pam" ||
			v.SourceIP != "45.9.148.99" || v.SourcePort != 50022 {
			t.Fatalf("ssh evidence=%+v", item)
		}
	},
	"ssh.keyboard_interactive": func(t *testing.T, item any) {
		v, ok := item.(SSHEventEvidence)
		if !ok || v.Method != "keyboard-interactive" || v.SourcePort != 50023 {
			t.Fatalf("ssh evidence=%+v", item)
		}
	},
	"fim.attributes":                        m4509aFIMExpect(FIMOperationAttributes, false),
	"fim.attributes_sensitive":              m4509aFIMExpect(FIMOperationAttributes, true),
	"fim.attributes_setid":                  m4509aFIMExpect(FIMOperationAttributes, false),
	"fim.attributes_setid_sensitive":        m4509aFIMExpect(FIMOperationAttributes, true),
	"fim.modified_setid":                    m4509aFIMExpect(FIMOperationModified, false),
	"fim.modified_setid_sensitive":          m4509aFIMExpect(FIMOperationModified, true),
	"honeypot.capacity_default":             m4509aHoneypotExpect(4096, 256),
	"honeypot.capacity_small":               m4509aHoneypotExpect(4096, 16),
	"webshell.ast_only":                     m4509aWebShellExpect("ast_tainted_include"),
	"webshell.ast_mixed":                    m4509aWebShellExpect("ast_tainted_command", "cmd_exec_user_input", "backtick_exec"),
	"webshell.ast_eval_signature":           m4509aWebShellExpect("ast_tainted_eval", "eval_user_input", "china_chopper", "eval_call"),
	"webshell.all_rules":                    m4509aWebShellExpect(m4509aAllWebShellRules...),
	"persistence.rogue_uid0_upper":          m4509aAccountExpect("Root"),
	"persistence.rogue_uid0_digit":          m4509aAccountExpect("1backdoor"),
	"persistence.empty_password_upper":      m4509aAccountExpect("Root"),
	"persistence.empty_password_digit":      m4509aAccountExpect("1backdoor"),
	"baseline.sudoers_dropin_tilde":         m4509aBaselineExpect("/etc/sudoers.d/ops~", "0644"),
	"baseline.cron_dropin_at":               m4509aBaselineExpect("/etc/cron.d/backup@nightly", "0666"),
	"baseline.ssh_host_key_v1":              m4509aBaselineExpect("/etc/ssh/ssh_host_key", "0644"),
	"baseline.authorized_keys_at":           m4509aBaselineExpect("/home/alice@corp.example/.ssh/authorized_keys", "0666"),
	"site_isolation.symlink_trailing_space": m4509aSymlinkExpect("/www/a/link "),
	"site_isolation.symlink_trailing_nbsp":  m4509aSymlinkExpect("/www/a/link\u00a0"),
	"site_isolation.symlink_leading_space":  m4509aSymlinkExpect("/www/a/ lead"),
	"weblog.unix_socket":                    m4509aWebLogExpect("", "rce"),
	"weblog.hostname":                       m4509aWebLogExpect("", "lfi"),
	"weblog.ip":                             m4509aWebLogExpect("45.9.148.99", "rce"),
	"wordpress.disguised_php3":              m4509aWordPressExpect("logo.php3.png"),
	"wordpress.disguised_php4":              m4509aWordPressExpect("b.php4.webp"),
	"wordpress.disguised_php5":              m4509aWordPressExpect("avatar.php5.jpg"),
	"wordpress.disguised_php7":              m4509aWordPressExpect("a.php7.jpeg"),
	"wordpress.disguised_phps":              m4509aWordPressExpect("x.phps.gif"),
	"eyoucms.uploads_php_trailing_dot":      m4509aEyouCMSExpect("trail.php."),
	"eyoucms.uploads_php_space":             m4509aEyouCMSExpect("c.php "),
	"eyoucms.uploads_php_dots":              m4509aEyouCMSExpect("b.php..."),
	"ssh_residency.pam_tilde": func(t *testing.T, item any) {
		v, ok := item.(SSHResidencyEventEvidence)
		if !ok || v.Service != "sshd~" || v.FilePath != "/etc/pam.d/sshd~" || v.Rule != "pam_exec_module" {
			t.Fatalf("pam evidence=%+v", item)
		}
	},
	"privilege.caps_syslog_sys_module": func(t *testing.T, item any) {
		v, ok := item.(PrivilegeSurfaceEventEvidence)
		if !ok || v.Rule != "cap_dangerous" || strings.Join(v.Capabilities, ",") !=
			"cap_kill,cap_net_raw,cap_sys_module,cap_sys_rawio,cap_syslog" {
			t.Fatalf("privilege evidence=%+v", item)
		}
	},
	"inventory.rpm_evr": func(t *testing.T, item any) {
		v, ok := item.(InventorySnapshotEventEvidence)
		if !ok || v.Kind != "package" || v.Ecosystem != "Rocky Linux:9" || v.ItemCount != 4 || !v.Complete {
			t.Fatalf("inventory evidence=%+v", item)
		}
	},
	"inventory.large_rpm": func(t *testing.T, item any) {
		v, ok := item.(InventorySnapshotEventEvidence)
		if !ok || v.Kind != "package" || v.ItemCount != m4509aLargeInventory {
			t.Fatalf("inventory evidence=%+v", item)
		}
	},
}

func m4509aFIMExpect(operation string, sensitive bool) func(*testing.T, any) {
	return func(t *testing.T, item any) {
		v, ok := item.(FIMEventEvidence)
		if !ok || v.Kind != FIMEventKindChange || v.Operation != operation || v.Sensitive == nil ||
			*v.Sensitive != sensitive || !strings.HasPrefix(v.FilePath, "/www/wwwroot/m4509/") ||
			(operation == FIMOperationAttributes) != (v.PreviousHash == nil) {
			t.Fatalf("fim evidence=%+v", item)
		}
	}
}

func m4509aHoneypotExpect(entries, decoys int) func(*testing.T, any) {
	return func(t *testing.T, item any) {
		v, ok := item.(HoneypotEventEvidence)
		if !ok || v.Kind != HoneypotEventKindCapacityExceeded || v.MaxEntries == nil || *v.MaxEntries != entries ||
			v.MaxDecoys == nil || *v.MaxDecoys != decoys || v.Rule != "" || v.FilePath != "" {
			t.Fatalf("honeypot evidence=%+v", item)
		}
	}
}

func m4509aWebShellExpect(rules ...string) func(*testing.T, any) {
	return func(t *testing.T, item any) {
		v, ok := item.(WebShellEventEvidence)
		if !ok || strings.Join(v.RuleIDs, ",") != strings.Join(rules, ",") || v.MatchCount != len(rules) {
			t.Fatalf("webshell evidence=%+v", item)
		}
	}
}

func m4509aAccountExpect(account string) func(*testing.T, any) {
	return func(t *testing.T, item any) {
		v, ok := item.(PersistenceEventEvidence)
		if !ok || v.Account != account || v.Category != PersistenceCategoryAccount {
			t.Fatalf("persistence evidence=%+v", item)
		}
	}
}

func m4509aBaselineExpect(target, mode string) func(*testing.T, any) {
	return func(t *testing.T, item any) {
		v, ok := item.(SecurityBaselineEventEvidence)
		if !ok || v.TargetPath != target || v.Mode != mode || v.Category != SecurityBaselineCategoryPerms {
			t.Fatalf("baseline evidence=%+v", item)
		}
	}
}

func m4509aSymlinkExpect(target string) func(*testing.T, any) {
	return func(t *testing.T, item any) {
		v, ok := item.(SiteIsolationEventEvidence)
		if !ok || v.Rule != "cross_site_symlink" || v.TargetPath != target ||
			v.SiteDomain != "a.example.com" || v.PeerSite != "b.example.com" {
			t.Fatalf("site isolation evidence=%+v", item)
		}
	}
}

func m4509aWebLogExpect(source, attack string) func(*testing.T, any) {
	return func(t *testing.T, item any) {
		v, ok := item.(WebLogEventEvidence)
		if !ok || v.SourceIP != source || v.AttackType != attack {
			t.Fatalf("weblog evidence=%+v", item)
		}
	}
}

func m4509aWordPressExpect(name string) func(*testing.T, any) {
	return func(t *testing.T, item any) {
		v, ok := item.(WordPressIntegrityEventEvidence)
		if !ok || v.Rule != "uploads_disguised" || v.SiteRoot != "/srv/wp" ||
			v.ArtifactPath != "/srv/wp/wp-content/uploads/2026/10/"+name {
			t.Fatalf("wordpress evidence=%+v", item)
		}
	}
}

func m4509aEyouCMSExpect(name string) func(*testing.T, any) {
	return func(t *testing.T, item any) {
		v, ok := item.(EyouCMSIntegrityEventEvidence)
		if !ok || v.Rule != "ey_uploads_php" || v.ArtifactPath != "/srv/eyou/uploads/allimg/"+name {
			t.Fatalf("eyoucms evidence=%+v", item)
		}
	}
}

// m4509aAllWebShellRules 与 Agent detect/webshell 的 20 个签名规则和 4 个 AST 规则逐一对应。
var m4509aAllWebShellRules = []string{
	"eval_user_input", "cmd_exec_user_input", "china_chopper", "dynamic_call_user_input", "include_user_input",
	"encoded_payload_exec", "preg_replace_eval", "known_shell_marker", "packed_payload", "eval_call",
	"cmd_exec_call", "backtick_exec", "create_function", "drop_php_file", "char_obfuscated_call",
	"varvar_call", "variable_injection", "raw_input_read", "permissive_chmod", "silenced_errors",
	"ast_tainted_eval", "ast_tainted_command", "ast_tainted_include", "ast_user_callable",
}

const m4509aLargeInventory = 3500

// m4509aLargeRPMInventory 以 Agent snapshotEvent 的同一结构生成 detail 超过 1 MiB 的合法 RPM 清册。
func m4509aLargeRPMInventory(t *testing.T, base m4509aFixture) m4509aFixture {
	t.Helper()
	packages := make([]map[string]string, 0, m4509aLargeInventory)
	for i := 0; i < m4509aLargeInventory; i++ {
		packages = append(packages, map[string]string{
			"name":    fmt.Sprintf("pkg-%04d-%s", i, strings.Repeat("x", 240)),
			"version": fmt.Sprintf("%d.%s-1.el9", i, strings.Repeat("9", 100)),
		})
	}
	data := m4509aEdit(t, base.Data, map[string]any{
		"detail.packages":      packages,
		"detail.package_count": m4509aLargeInventory,
		"message":              fmt.Sprintf("Collected %d installed source packages for local vulnerability matching", m4509aLargeInventory),
	})
	if len(data) <= 1<<20 || len(data) >= 8<<20 {
		t.Fatalf("large inventory size=%d, want between 1 MiB and 8 MiB", len(data))
	}
	base.Name, base.Data = "inventory.large_rpm", data
	return base
}

// m4509aCases 返回全部真实夹具（全部应可读）以及由其派生、0107 前后都必须拒绝的伪造形态。
func m4509aCases(t *testing.T) []m4509aCase {
	t.Helper()
	fixtures := map[string]m4509aFixture{}
	var cases []m4509aCase
	for _, raw := range m4509aProducerEvents {
		var f m4509aFixture
		if err := json.Unmarshal([]byte(raw), &f); err != nil {
			t.Fatalf("decode producer fixture: %v", err)
		}
		fixtures[f.Name] = f
		cases = append(cases, m4509aCase{name: f.Name, view: strings.SplitN(f.Name, ".", 2)[0], fixture: f, expectOK: true})
	}
	get := func(name string) m4509aFixture {
		f, ok := fixtures[name]
		if !ok {
			t.Fatalf("missing producer fixture %s", name)
		}
		return f
	}
	edit := func(base, name string, edits map[string]any) m4509aFixture {
		f := get(base)
		f.Name, f.Data = name, m4509aEdit(t, f.Data, edits)
		return f
	}
	add := func(view string, f m4509aFixture, ok bool) {
		cases = append(cases, m4509aCase{name: f.Name, view: view, fixture: f, expectOK: ok})
	}
	// 0107 前后都合法的既有形态（对照组）。
	add("webshell", edit("webshell.ast_eval_signature", "webshell.signature_only", map[string]any{
		"detail.rules": []string{"eval_user_input", "china_chopper", "eval_call"}, "detail.match_count": 3,
	}), true)
	// 规则目录全集（20 个签名 + 4 个 AST）：0107 把规则数上限 20→24 的唯一可达正例。
	add("webshell", edit("webshell.ast_eval_signature", "webshell.all_rules", map[string]any{
		"detail.rules": m4509aAllWebShellRules, "detail.match_count": len(m4509aAllWebShellRules),
	}), true)
	debian := edit("inventory.rpm_evr", "inventory.debian_control", map[string]any{
		"detail.ecosystem": "Debian:12", "detail.os_id": "debian", "detail.os_version": "12",
		"detail.packages":      []map[string]string{{"name": "openssl", "version": "3.0.11-1~deb12u2"}},
		"detail.package_count": 1,
		"message":              "Collected 1 installed source packages for local vulnerability matching",
	})
	debian.TraceKey = "inventory:Debian:12"
	fixtures[debian.Name] = debian
	add("inventory", debian, true)
	add("inventory", m4509aLargeRPMInventory(t, get("inventory.rpm_evr")), true)

	// 伪造形态：每个 View 至少一组，0107 前后都必须 fields_ok=false。
	add("ssh", edit("ssh.keyboard_interactive_pam", "ssh.forged_upper_submethod",
		map[string]any{"detail.method": "keyboard-interactive/PAM"}), false)
	add("ssh", edit("ssh.keyboard_interactive_pam", "ssh.forged_long_submethod",
		map[string]any{"detail.method": "keyboard-interactive/p" + strings.Repeat("a", 32)}), false)
	add("ssh", edit("ssh.keyboard_interactive_pam", "ssh.forged_hostbased",
		map[string]any{"detail.method": "hostbased"}), false)
	// 以非 setid 标题为底：只有 gained_setid 的“仅 JSON true”校验能拒绝，映射本身仍会匹配。
	add("fim", edit("fim.attributes", "fim.forged_setid_string",
		map[string]any{"detail.gained_setid": "true"}), false)
	add("fim", edit("fim.attributes", "fim.forged_setid_false",
		map[string]any{"detail.gained_setid": false}), false)
	add("fim", edit("fim.attributes", "fim.forged_attributes_old_hash",
		map[string]any{"detail.old_hash": strings.Repeat("a", 64)}), false)
	add("fim", edit("fim.attributes", "fim.forged_attributes_no_old_mode",
		map[string]any{"detail.old_mode": m4509aDeleteKey{}}), false)
	add("fim", edit("fim.attributes", "fim.forged_attributes_wrong_title",
		map[string]any{"title": "File gained setuid/setgid bit", "severity": "high", "score": 75}), false)
	add("fim", edit("fim.modified_setid", "fim.forged_setid_without_old_mode",
		map[string]any{"detail.old_mode": m4509aDeleteKey{}}), false)
	add("honeypot", edit("honeypot.capacity_default", "honeypot.forged_entries_cap",
		map[string]any{"detail.max_entries": 4097}), false)
	add("honeypot", edit("honeypot.capacity_default", "honeypot.forged_decoys_zero",
		map[string]any{"detail.max_decoys": 0}), false)
	add("honeypot", edit("honeypot.capacity_default", "honeypot.forged_extra_key",
		map[string]any{"detail.carried_forward": 1}), false)
	add("honeypot", edit("honeypot.capacity_default", "honeypot.forged_rule",
		map[string]any{"detail.rule": "hp_root_unreadable"}), false)
	add("honeypot", edit("honeypot.capacity_default", "honeypot.forged_entities",
		map[string]any{"entities": map[string]string{"file": "/srv/decoys/.env"}}), false)
	add("webshell", edit("webshell.ast_only", "webshell.forged_unknown_ast",
		map[string]any{"detail.rules": []string{"ast_tainted_include", "ast_future_sink"}, "detail.match_count": 2}), false)
	add("webshell", edit("webshell.ast_only", "webshell.forged_duplicate_ast",
		map[string]any{"detail.rules": []string{"ast_tainted_include", "ast_tainted_include"}, "detail.match_count": 2}), false)
	add("persistence", m4509aReplace(t, get("persistence.rogue_uid0_upper"),
		"persistence.forged_leading_dash", "Root", "-Root"), false)
	add("persistence", m4509aReplace(t, get("persistence.rogue_uid0_upper"),
		"persistence.forged_dollar_middle", "Root", "Ro$ot"), false)
	add("ssh_residency", m4509aReplace(t, get("ssh_residency.pam_tilde"),
		"ssh_residency.forged_space_service", "sshd~", "ssh d~"), false)
	add("ssh_residency", m4509aReplace(t, get("ssh_residency.pam_tilde"),
		"ssh_residency.forged_hash_service", "sshd~", "sshd#"), false)
	add("baseline", m4509aReplace(t, get("baseline.sudoers_dropin_tilde"),
		"baseline.forged_hash_segment", "ops~", "ops#"), false)
	add("baseline", m4509aReplace(t, get("baseline.authorized_keys_at"),
		"baseline.forged_colon_user", "alice@corp.example", "alice:corp"), false)
	add("site_isolation", m4509aReplace(t, get("site_isolation.symlink_plain"),
		"site_isolation.forged_control", "plain", `pl\u0001ain`), false)
	add("weblog", m4509aReplace(t, get("weblog.unix_socket"), "weblog.forged_one_byte_source", "unix:", "u"), false)
	add("privilege", edit("privilege.caps_syslog_sys_module", "privilege.forged_unsorted",
		map[string]any{"detail.dangerous_caps": []string{"cap_syslog", "cap_sys_rawio", "cap_sys_module"}}), false)
	add("inventory", m4509aReplace(t, get("inventory.rpm_evr"),
		"inventory.forged_double_release", "~beta1-1.el9", "~beta1-1-1.el9"), false)
	add("inventory", m4509aReplace(t, get("inventory.rpm_evr"),
		"inventory.forged_no_alnum_version", "~beta1-1.el9", "~~-1.el9"), false)
	add("inventory", m4509aReplace(t, debian, "inventory.forged_debian_tilde", "3.0.11-1~deb12u2", "~3.0.11-1"), false)
	add("wordpress", edit("wordpress.disguised_php5", "wordpress.forged_php6_token",
		map[string]any{"detail.php_token": ".php6"}), false)
	add("eyoucms", m4509aReplace(t, get("eyoucms.uploads_php_trailing_dot"),
		"eyoucms.forged_trailing_suffix", "trail.php.", "trail.php.x"), false)
	add("eyoucms", m4509aReplace(t, get("eyoucms.uploads_php_space"), "eyoucms.forged_phpx", "c.php ", "c.phpx "), false)
	// 0107 按要求同步收紧 disguised 的否定判断：裁掉末尾点/空格后终扩展名即 PHP 的文件属于
	// ey_uploads_php（采集器先判该规则），不得再冒充伪装双扩展名；0107 前此伪造形态为 true。
	add("eyoucms", m4509aReplace(t, get("eyoucms.uploads_disguised"), "eyoucms.forged_disguised_trailing_php",
		"x.php.jpg", "x.php.php "), false)
	return cases
}

type m4509aStored struct {
	m4509aCase
	id    string
	idNum int64
	at    time.Time
}

func m4509aSeed(t *testing.T, ctx context.Context, owner *pgxpool.Pool) []m4509aStored {
	t.Helper()
	cleanup := func() {
		c, stop := context.WithTimeout(context.Background(), 20*time.Second)
		defer stop()
		for _, statement := range []string{
			`DELETE FROM events WHERE org_id=$1::uuid`,
			`DELETE FROM agents WHERE org_id=$1::uuid`,
			`DELETE FROM servers WHERE org_id=$1::uuid`,
			`DELETE FROM organizations WHERE id=$1::uuid`,
		} {
			_, _ = owner.Exec(c, statement, m4509aOrgID)
		}
	}
	cleanup()
	t.Cleanup(cleanup)
	for _, seed := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4509a-evidence')`, []any{m4509aOrgID}},
		{`INSERT INTO servers(id,org_id,hostname,status) VALUES ($1::uuid,$2::uuid,'m4509a-edge','offline')`,
			[]any{m4509aServerID, m4509aOrgID}},
		// 离线 Agent 只为主机响应候选提供 server 绑定，不影响任何全库在线计数。
		{`INSERT INTO agents(id,server_id,org_id,status,cert_fpr,version)
		  VALUES ($1::uuid,$2::uuid,$3::uuid,'offline',$4,'m4509a')`,
			[]any{m4509aAgentID, m4509aServerID, m4509aOrgID, strings.Repeat("ab", 32)}},
	} {
		if _, err := owner.Exec(ctx, seed.sql, seed.args...); err != nil {
			t.Fatalf("seed fixture: %v", err)
		}
	}
	base := time.Date(2026, 10, 13, 9, 0, 0, 0, time.UTC)
	var stored []m4509aStored
	for i, c := range m4509aCases(t) {
		at := base.Add(time.Duration(i) * time.Second)
		var id int64
		if err := owner.QueryRow(ctx, `INSERT INTO events(org_id,server_id,type,data,trace_key,created_at)
			VALUES ($1::uuid,$2::uuid,$3::event_type_t,$4::jsonb,NULLIF($5,''),$6) RETURNING id`,
			m4509aOrgID, m4509aServerID, c.fixture.Type, string(c.fixture.Data), c.fixture.TraceKey, at).Scan(&id); err != nil {
			t.Fatalf("insert %s: %v", c.name, err)
		}
		stored = append(stored, m4509aStored{m4509aCase: c, id: strconv.FormatInt(id, 10), idNum: id, at: at})
	}
	return stored
}

// TestEventEvidenceProducerShapeIntegration 逐条证明：真实 producer 形态经 API 槽 fields_ok=true
// 且 Go 读侧返回精确投影；派生伪造形态 fields_ok=false 且 Go 读侧固定失败关闭。
func TestEventEvidenceProducerShapeIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	owner, _ := openDefenseDepthPools(t, ctx)
	stored := m4509aSeed(t, ctx, owner)
	seen := map[string]bool{}
	for _, item := range stored {
		if seen[item.name] {
			t.Fatalf("duplicate case name %s", item.name)
		}
		seen[item.name] = true
	}
	for name := range m4509aExpect {
		if !seen[name] {
			t.Fatalf("projection expectation %s has no case", name)
		}
	}
	for _, mode := range integrationPlanModes {
		t.Run(mode, func(t *testing.T) {
			pool := openServiceIntegrationPool(t, ctx, apiIntegrationService, mode)
			store := NewWithPool(pool, nil)
			repeat := 1
			if mode == "auto" {
				repeat = 6 // 前 5 次定制计划之后才进入通用计划（#398）
			}
			for _, item := range stored {
				view := m4509aViews[item.view]
				t.Run(item.name, func(t *testing.T) {
					var ok bool
					if err := pool.QueryRow(ctx, `SELECT fields_ok FROM `+view.table+
						` WHERE org_id=$1::uuid AND event_id=$2::bigint AND created_at=$3`,
						m4509aOrgID, item.id, item.at).Scan(&ok); err != nil {
						t.Fatalf("read fields_ok: %v", err)
					}
					if ok != item.expectOK {
						t.Fatalf("fields_ok=%v, want %v", ok, item.expectOK)
					}
					for i := 0; i < repeat; i++ {
						got, err := m4509aRead(ctx, store, item.view, item.id, item.at)
						if !item.expectOK {
							if !errors.Is(err, view.invalid) {
								t.Fatalf("forged shape read=(%+v,%v), want %v", got, err, view.invalid)
							}
							continue
						}
						if err != nil {
							t.Fatalf("read evidence: %v", err)
						}
						if expect, has := m4509aExpect[item.name]; has {
							expect(t, got)
						}
					}
				})
			}
		})
	}
}

// TestEventEvidenceHostResponseCandidateIntegration 证明 0093/0094 候选只因证据 View 的资格对齐
// 而变化：AST 类 WebShell 与“修改并获得 setuid/setgid”的 FIM 事件与签名类/普通 modified 同等
// 取得人工隔离候选资格；attributes 事件（无响应身份）、伪造规则与任何不满足既有身份条件的形态
// 仍不是候选。
func TestEventEvidenceHostResponseCandidateIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	owner, _ := openDefenseDepthPools(t, ctx)
	stored := m4509aSeed(t, ctx, owner)
	byName := map[string]m4509aStored{}
	for _, item := range stored {
		byName[item.name] = item
	}
	// 既有候选条件的反例：AST 类 WebShell 但响应身份为多硬链接，0094 的 nlink=1 条件必须继续生效。
	astOnly, has := byName["webshell.ast_only"]
	if !has {
		t.Fatal("missing webshell.ast_only")
	}
	var hardlinked int64
	if err := owner.QueryRow(ctx, `INSERT INTO events(org_id,server_id,type,data,trace_key,created_at)
		VALUES ($1::uuid,$2::uuid,'webshell'::event_type_t,
		        jsonb_set($3::jsonb,'{detail,response_identity_v1,nlink}','"2"'),$4,$5) RETURNING id`,
		m4509aOrgID, m4509aServerID, string(astOnly.fixture.Data), astOnly.fixture.TraceKey,
		astOnly.at.Add(time.Hour)).Scan(&hardlinked); err != nil {
		t.Fatalf("insert hardlinked AST webshell: %v", err)
	}
	want := map[string]bool{
		"webshell.ast_only":             true,
		"webshell.ast_mixed":            true,
		"webshell.ast_eval_signature":   true,
		"webshell.signature_only":       true,
		"fim.modified_setid":            true,
		"fim.modified_setid_sensitive":  true,
		"fim.modified_sensitive":        true,
		"fim.attributes":                false,
		"fim.attributes_setid":          false,
		"webshell.forged_unknown_ast":   false,
		"webshell.forged_duplicate_ast": false,
	}
	for _, mode := range integrationPlanModes {
		t.Run(mode, func(t *testing.T) {
			store := NewWithPool(openServiceIntegrationPool(t, ctx, apiIntegrationService, mode), nil)
			repeat := 1
			if mode == "auto" {
				repeat = 6
			}
			for name, candidateOK := range want {
				item, has := byName[name]
				if !has {
					t.Fatalf("missing case %s", name)
				}
				for i := 0; i < repeat; i++ {
					candidate, err := store.GetHostResponseCandidate(ctx, m4509aOrgID, item.idNum)
					switch {
					case candidateOK && (err != nil || candidate.TargetKind != "file" ||
						candidate.Action != HostResponseQuarantineFile || candidate.AgentID != m4509aAgentID ||
						candidate.Hostname != "m4509a-edge" || !candidate.ObservedAt.Equal(item.at)):
						t.Fatalf("%s candidate=(%+v,%v), want quarantine candidate", name, candidate, err)
					case !candidateOK && !errors.Is(err, ErrNotFound):
						t.Fatalf("%s candidate=(%+v,%v), want ErrNotFound", name, candidate, err)
					}
				}
			}
			if candidate, err := store.GetHostResponseCandidate(ctx, m4509aOrgID, hardlinked); !errors.Is(err, ErrNotFound) {
				t.Fatalf("hardlinked AST webshell candidate=(%+v,%v), want ErrNotFound", candidate, err)
			}
		})
	}
}
