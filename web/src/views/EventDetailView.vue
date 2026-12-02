<script setup lang="ts">
import { computed, onMounted } from 'vue'
import { useRoute } from 'vue-router'
import {
  getEvent,
  getCMSCoreIntegrityEventEvidence,
  getCMSDBAuditEventEvidence,
  getWordPressIntegrityEventEvidence,
  getEyouCMSIntegrityEventEvidence,
  getSecurityBaselineEventEvidence,
  getSiteIsolationEventEvidence,
  getPrivilegeSurfaceEventEvidence,
  getInventorySnapshotEventEvidence,
  getFIMEventEvidence,
  getHoneypotEventEvidence,
  getNetworkEventEvidence,
  getPersistenceEventEvidence,
  getProcessEventEvidence,
  getSSHResidencyEventEvidence,
  getSSHEventEvidence,
  getWebShellEventEvidence,
  getWebLogEventEvidence,
} from '@/api'
import type {
  EventAsset,
  CMSCoreIntegrityEventEvidence,
  CMSCoreIntegrityIssue,
  CMSCoreIntegrityProduct,
  CMSCoreIntegrityRule,
  CMSDBAuditCMS,
  CMSDBAuditEventEvidence,
  WordPressIntegrityAttackType,
  WordPressIntegrityCategory,
  WordPressIntegrityEventEvidence,
  WordPressIntegrityRule,
  EyouCMSIntegrityAttackType,
  EyouCMSIntegrityCategory,
  EyouCMSIntegrityEventEvidence,
  EyouCMSIntegrityRule,
  SecurityBaselineCategory,
  SecurityBaselineEventEvidence,
  SecurityBaselineRule,
  SecurityBaselineService,
  SiteIsolationCategory,
  SiteIsolationEventEvidence,
  SiteIsolationRule,
  PrivilegeSurfaceCategory,
  PrivilegeSurfaceCommandClass,
  PrivilegeSurfaceEventEvidence,
  PrivilegeSurfacePathClass,
  PrivilegeSurfaceRule,
  PrivilegeSurfaceSubjectClass,
  InventorySnapshotEventEvidence,
  EventType,
  FIMChangeOperation,
  FIMEventEvidence,
  HoneypotDecoyKind,
  HoneypotEventEvidence,
  NetworkEventAttackType,
  NetworkEventEvidence,
  PersistenceAttackType,
  PersistenceCategory,
  PersistenceEventEvidence,
  PersistenceRule,
  ProcessEventAttackType,
  ProcessEventEvidence,
  SSHAuthMethod,
  SSHEventEvidence,
  SSHResidencyAttackType,
  SSHResidencyCategory,
  SSHResidencyEventEvidence,
  SSHResidencyRule,
  WebShellASTRuleID,
  WebShellEventEvidence,
  WebShellRuleID,
  WebLogAttackType,
  WebLogEventEvidence,
} from '@/api'
import { useAsync } from '@/composables/useAsync'
import { formatDateTime, shortId } from '@/utils/format'
import AsyncState from '@/components/AsyncState.vue'
import SeverityBadge from '@/components/SeverityBadge.vue'
import HostResponsePanel from '@/components/HostResponsePanel.vue'

const route = useRoute()
const id = route.params.id as string
const at = typeof route.query.at === 'string' ? route.query.at : ''

const typeLabels: Record<EventType, string> = {
  fim: '文件完整性',
  webshell: 'WebShell',
  ssh: 'SSH',
  process: '进程',
  network: '网络',
  weblog: 'Web 日志',
  honeypot: '蜜罐',
  integrity: '系统完整性',
  vuln: '弱点',
  other: '其它',
}

const processAttackLabels: Record<ProcessEventAttackType, string> = {
  reverse_shell: '反弹 Shell',
  cryptominer: '加密货币挖矿',
  web_rce: 'Web 服务派生执行',
  masquerade: '内核线程伪装',
  suspicious_download: '下载即执行',
  tmp_exec: '临时目录执行',
  fileless: '已删除映像执行',
}

const networkAttackLabels: Record<NetworkEventAttackType, string> = {
  c2: '疑似 C2 通信',
  cryptominer: '矿池连接',
  reverse_shell: '反弹 Shell 通信',
  web_rce: 'Web 服务异常外联',
  backdoor: '疑似后门监听',
}

const fimOperationLabels: Record<FIMChangeOperation, string> = {
  added: '新增文件',
  modified: '内容变更',
  deleted: '文件删除',
  attributes: '权限 / 属主变化',
}

// Center exposes a gained setuid/setgid bit only through these fixed producer
// titles (0107); each title is valid for exactly one operation.
const fimGainedSetIDTitles: ReadonlyMap<string, FIMChangeOperation> = new Map([
  ['File modified and gained setuid/setgid bit', 'modified'],
  ['File gained setuid/setgid bit', 'attributes'],
])

const fimSetIDModeBits = (1 << 23) | (1 << 22)

const sshAuthMethodLabels = {
  password: '密码',
  publickey: '公钥',
  'keyboard-interactive': '键盘交互',
} as const

// Same grammar as Center validSSHAuthMethod / 0107 (submethod ≤ 32 bytes).
const sshInteractiveSubmethod = /^keyboard-interactive\/([a-z][a-z0-9_-]{0,31})$/

interface SSHAuthMethodView {
  label: string
  submethod: string
  interactive: boolean
}

function sshAuthMethodView(method: SSHAuthMethod): SSHAuthMethodView {
  if (method === 'password' || method === 'publickey' || method === 'keyboard-interactive') {
    return {
      label: sshAuthMethodLabels[method],
      submethod: '',
      interactive: method === 'keyboard-interactive',
    }
  }
  const match = sshInteractiveSubmethod.exec(method)
  if (match)
    return {
      label: sshAuthMethodLabels['keyboard-interactive'],
      submethod: match[1],
      interactive: true,
    }
  // Fail closed: an unrecognized method is never echoed or mislabeled as a password.
  return { label: '未识别认证方式', submethod: '', interactive: false }
}

const webshellASTRuleLabels: Record<WebShellASTRuleID, string> = {
  ast_tainted_eval: '请求参数经数据流进入代码执行（eval 类）',
  ast_tainted_command: '请求参数经数据流进入系统命令执行',
  ast_tainted_include: '请求参数经数据流进入 include / require 文件包含',
  ast_user_callable: '请求参数控制动态调用的函数名或回调',
}

const webshellASTRuleIDs: ReadonlySet<string> = new Set(Object.keys(webshellASTRuleLabels))

function isWebShellASTRule(rule: WebShellRuleID): rule is WebShellASTRuleID {
  return webshellASTRuleIDs.has(rule)
}

const honeypotDecoyLabels: Record<HoneypotDecoyKind, string> = {
  credentials: '凭据诱饵',
  backup: '备份诱饵',
  config: '配置诱饵',
  db_dump: '数据库转储诱饵',
}

const honeypotKindLabels = {
  read: '诱饵读取信号',
  modified: '诱饵元数据篡改',
  deleted: '诱饵删除',
  intruder: '目录内新增文件',
} as const

const webLogAttackLabels: Record<WebLogAttackType, string> = {
  rce: '远程命令执行特征',
  lfi: '本地文件包含 / 路径穿越',
  sqli: 'SQL 注入特征',
  upload: '可执行脚本上传',
  xss: '跨站脚本特征',
  scan: '敏感路径 / 扫描器探测',
}

const persistenceEventTitles = new Set([
  'Root-equivalent account (UID 0)',
  'Account with empty password',
  'Global loader preload hook set (/etc/ld.so.preload)',
  'LD_PRELOAD forced globally via /etc/environment',
  'Scheduled cron job runs a malicious command',
  'Scheduled cron.* script runs a malicious command',
  'systemd unit Exec directive runs a malicious command',
  'Boot script (rc.local) runs a suspicious command',
  'Login shell init runs a suspicious command',
])

const persistenceCategoryLabels: Record<PersistenceCategory, string> = {
  account: '特权账户驻留',
  preload: '动态加载器注入',
  schedule: '计划任务驻留',
  startup: '启动链驻留',
}

const persistenceAttackLabels: Record<PersistenceAttackType, string> = {
  rogue_account: 'UID 0 等效账户',
  empty_password_account: '空口令账户',
  ld_preload: '全局预加载 Hook',
  cron_persistence: 'Cron 持久化',
  systemd_persistence: 'systemd 持久化',
  boot_persistence: '系统启动项持久化',
  profile_persistence: '登录 Shell 持久化',
}

const persistenceRuleLabels: Record<PersistenceRule, string> = {
  rogue_uid0: '非 root UID 0',
  empty_password: '空密码字段',
  ld_so_preload: 'ld.so.preload 非空',
  ld_preload_env: '全局 LD_PRELOAD',
  cron_command: 'Crontab 可疑命令',
  cron_script_command: 'cron.* 脚本命令',
  systemd_exec: 'systemd Exec 指令',
  rc_local_command: 'rc.local 启动命令',
  shell_init_command: 'Shell 初始化命令',
}

const sshResidencyEventTitles = new Set([
  'authorized_keys on no-login system account',
  'Writable authorized_keys file',
  'Writable .ssh directory',
  'authorized_keys forced command runs a shell',
  'Unrestricted SSH key for root',
  'pam_exec.so runs an external program',
  'PAM module loaded from untrusted path',
  'Unknown PAM module in auth stack',
])

const sshResidencyCategoryLabels: Record<SSHResidencyCategory, string> = {
  sshkey: 'SSH 凭据驻留',
  pam: 'PAM 认证栈驻留',
}

const sshResidencyAttackLabels: Record<SSHResidencyAttackType, string> = {
  ssh_authorized_keys: 'authorized_keys 持久化',
  ssh_authorized_keys_tamper: 'SSH 密钥路径权限篡改',
  ssh_forced_command: '强制命令 Shell 后门',
  pam_module_backdoor: 'PAM 模块后门',
}

const sshResidencyRuleLabels: Record<SSHResidencyRule, string> = {
  ssh_authkeys_system_account: '无登录账户携带密钥',
  ssh_authkeys_writable: 'authorized_keys 可被写入',
  ssh_sshdir_writable: '.ssh 目录可被写入',
  ssh_forced_command_shell: '强制命令启动解释器',
  ssh_root_key_unrestricted: 'root 密钥无限制',
  pam_exec_module: 'pam_exec 外部程序',
  pam_module_untrusted_path: '不可信路径 PAM 模块',
  pam_unknown_module: '非常规 PAM 模块',
}

const cmsCoreIntegrityEventTitles = new Set([
  'WordPress core checksum mismatch',
  'WordPress core file missing',
  'Unexpected file in WordPress core',
  'Unsafe non-regular WordPress core path',
  'EyouCMS core checksum mismatch',
  'EyouCMS core file missing',
  'Unexpected file in EyouCMS core',
  'Unsafe non-regular EyouCMS core path',
])

const cmsCoreProductLabels: Record<CMSCoreIntegrityProduct, string> = {
  wordpress: 'WordPress 核心发行面',
  eyoucms: 'EyouCMS 核心框架面',
}

const cmsCoreIssueLabels: Record<CMSCoreIntegrityIssue, string> = {
  missing: '发行文件缺失',
  modified: '发行文件内容偏移',
  unexpected: '核心目录额外文件',
  non_regular: '非普通文件路径',
}

const cmsCoreRuleLabels: Record<CMSCoreIntegrityRule, string> = {
  core_checksum_missing: 'WordPress 文件缺失',
  core_checksum_modified: 'WordPress 内容不符',
  core_checksum_unexpected: 'WordPress 额外文件',
  core_checksum_non_regular: 'WordPress 非普通路径',
  ey_core_checksum_missing: 'EyouCMS 文件缺失',
  ey_core_checksum_modified: 'EyouCMS 内容不符',
  ey_core_checksum_unexpected: 'EyouCMS 额外文件',
  ey_core_checksum_non_regular: 'EyouCMS 非普通路径',
}

const cmsDBAuditEventTitles = new Set([
  'CMS privileged database account observed',
  'Unexpected CMS privileged database account',
  'WordPress active plugin observed',
  'Unexpected active WordPress plugin',
])

const cmsDBAuditCMSLabels: Record<CMSDBAuditCMS, string> = {
  wordpress: 'WordPress 本机数据库',
  eyoucms: 'EyouCMS 本机数据库',
}

const wordpressIntegrityEventTitles = new Set([
  'Injected code in WordPress core directory',
  'Known WordPress core-malware filename in wp-includes',
  'Suspicious non-standard PHP in WordPress root',
  'PHP script in a WordPress media directory',
  'Disguised PHP payload in a WordPress media directory',
  "'.htaccess' re-enables PHP execution in a WordPress media directory",
  'Stealth mu-plugin backdoor',
  'Malicious wp-content drop-in',
  'Theme functions.php injection',
  'Hidden-admin creation code',
  'Exposed wp-config.php backup with credentials',
  'Injected code in wp-config.php',
  'Debug logging enabled in wp-config.php',
  'Built-in file editor not disabled (DISALLOW_FILE_EDIT)',
  'Web-readable WordPress debug.log present',
])

const wordpressIntegrityCategoryLabels: Record<WordPressIntegrityCategory, string> = {
  core: '核心结构面',
  content: '媒体内容面',
  extension: '扩展执行面',
  config: '配置暴露面',
}

const wordpressIntegrityAttackLabels: Record<WordPressIntegrityAttackType, string> = {
  backdoor: '后门植入信号',
  webshell: 'WebShell 结构信号',
  rogue_account: '隐蔽账号代码信号',
  config_exposure: '配置暴露信号',
}

const wordpressIntegrityRuleLabels: Record<WordPressIntegrityRule, string> = {
  core_injection: '核心目录注入',
  core_known_ioc: '核心恶意文件名 IOC',
  core_root_php: '站点根非常规 PHP',
  uploads_php: '媒体目录 PHP 脚本',
  uploads_disguised: '媒体目录伪装 PHP',
  uploads_htaccess_exec: '媒体目录重启 PHP 执行',
  muplugin_backdoor: 'MU 插件后门',
  dropin_backdoor: 'wp-content Drop-in 后门',
  theme_functions_injection: '主题 functions.php 注入',
  hidden_admin_code: '隐蔽管理员创建代码',
  config_backup_exposed: '含凭据标记的配置备份',
  config_injection: 'wp-config.php 代码注入',
  config_debug_enabled: '调试日志配置启用',
  config_file_edit_allowed: '内置文件编辑器未禁用',
  debug_log_present: '可见 debug.log',
}

const eyouCMSIntegrityEventTitles = new Set([
  'Injected PHP in EyouCMS core framework',
  'Suspicious PHP file in EyouCMS install root',
  'Leftover EyouCMS installer directory',
  'Executable PHP in static upload directory',
  'Disguised double-extension PHP in static upload directory',
  '.htaccess re-enables PHP in static upload directory',
  'EyouCMS plugin/app directory backdoor',
  'EyouCMS runtime cache backdoor',
  'EyouCMS auto-loaded application hook injection',
  'EyouCMS template PHP injection',
  'Readable EyouCMS DB-config backup exposed',
  'Injected code in EyouCMS config loader',
  'Database dump/backup exposed under EyouCMS web root',
  'ThinkPHP app_debug enabled on EyouCMS site',
])

const eyouCMSIntegrityCategoryLabels: Record<EyouCMSIntegrityCategory, string> = {
  core: '框架核心边界',
  content: '静态内容边界',
  extension: '扩展执行边界',
  config: '配置暴露边界',
}

const eyouCMSIntegrityAttackLabels: Record<EyouCMSIntegrityAttackType, string> = {
  backdoor: '后门植入信号',
  webshell: 'WebShell 结构信号',
  config_exposure: '配置暴露信号',
}

const eyouCMSIntegrityRuleLabels: Record<EyouCMSIntegrityRule, string> = {
  ey_core_injection: '核心框架 PHP 注入',
  ey_root_php: '站点根非常规 PHP',
  ey_installer_present: '安装器目录残留',
  ey_uploads_php: '静态目录可执行 PHP',
  ey_uploads_disguised: '静态目录双扩展伪装',
  ey_uploads_htaccess_exec: '静态目录重启 PHP 执行',
  ey_weapp_backdoor: '插件 / 应用目录后门',
  ey_runtime_backdoor: '运行时缓存后门',
  ey_app_hook_injection: '应用自动加载 Hook 注入',
  ey_template_php: '模板 PHP 注入',
  ey_config_backup_exposed: '数据库配置备份暴露',
  ey_config_injection: '配置加载器代码注入',
  ey_sql_backup_exposed: '站点内 SQL 备份暴露',
  ey_debug_enabled: 'ThinkPHP app_debug 启用',
}

const securityBaselineEventTitles = new Set([
  'SSH permits direct root login',
  'SSH permits empty passwords',
  'SSH password authentication enabled',
  'Legacy SSH protocol v1 enabled',
  'SSH GatewayPorts enabled',
  'SSH X11 forwarding enabled',
  'SSH PermitUserEnvironment enabled',
  'SSH MaxAuthTries is high',
  'Redis has no authentication and is network-exposed',
  'Redis has no authentication (loopback only)',
  'Redis protected-mode is disabled',
  'Redis password is a well-known weak value',
  'MySQL authentication is disabled (skip-grant-tables)',
  'MySQL is bound to all interfaces',
  'MySQL local-infile is enabled',
  'World-accessible /etc/shadow',
  'World-accessible /etc/gshadow',
  'World-accessible /etc/shadow-',
  'World-accessible /etc/gshadow-',
  'World-writable /etc/passwd',
  'World-writable /etc/group',
  'World-accessible /etc/sudoers',
  'World-accessible sudoers drop-in',
  'World-writable /etc/crontab',
  'World-writable cron drop-in',
  'Over-permissive SSH host key',
  'World-writable authorized_keys',
])

const securityBaselineCategoryLabels: Record<SecurityBaselineCategory, string> = {
  ssh: 'SSH 服务配置',
  datastore: '数据服务配置',
  perms: '关键路径权限',
}

const securityBaselineServiceLabels: Record<SecurityBaselineService, string> = {
  sshd: 'OpenSSH Server',
  redis: 'Redis',
  mysql: 'MySQL',
  filesystem: 'POSIX 文件系统',
}

const securityBaselineRuleLabels: Record<SecurityBaselineRule, string> = {
  sshd_permit_root_login: '允许 root 直接登录',
  sshd_permit_empty_passwords: '允许空密码登录',
  sshd_password_auth: '密码认证已启用',
  sshd_protocol_1: '启用旧版 SSH v1',
  sshd_gateway_ports: 'GatewayPorts 已启用',
  sshd_x11_forwarding: 'X11 转发已启用',
  sshd_permit_user_environment: '用户环境注入已启用',
  sshd_max_auth_tries: '认证重试上限偏高',
  redis_no_auth_exposed: '无认证且网络暴露',
  redis_no_auth_local: '仅回环但未配置认证',
  redis_protected_mode_off: '保护模式关闭',
  redis_weak_password: '固定弱口令集合命中',
  mysql_skip_grant_tables: '认证检查被禁用',
  mysql_bind_all: '监听所有接口',
  mysql_local_infile: 'local-infile 已启用',
  shadow_world_accessible: '影子口令文件对其他用户可见',
  passwd_world_writable: '账户索引文件可被其他用户写入',
  sudoers_world_accessible: 'sudo 策略对其他用户可见',
  crontab_world_writable: '计划任务定义可被其他用户写入',
  ssh_host_key_exposed: 'SSH 主机私钥权限过宽',
  authorized_keys_world_writable: 'authorized_keys 可被其他用户写入',
}

const siteIsolationEventTitles = new Set([
  'Document root shared by multiple sites',
  'Nested document root',
  'World-writable document root',
  'Document root owned by root',
  'No per-site user separation',
  'Cross-site symlink',
])

const siteIsolationCategoryLabels: Record<SiteIsolationCategory, string> = {
  isolation: '租户边界破损',
  ownership: '运行身份漂移',
  permission: '目录权限暴露',
}

const siteIsolationRuleLabels: Record<SiteIsolationRule, string> = {
  shared_docroot: '多个站点共用文档根',
  nested_docroot: '站点根嵌套进入另一租户',
  world_writable_docroot: '文档根允许任意本地用户写入',
  docroot_owner_root: '文档根归 root 所有',
  no_user_separation: '多个站点共用系统用户',
  cross_site_symlink: '软链跨入另一站点边界',
}

const privilegeSurfaceEventTitles = new Set([
  'Setuid binary in a suspicious path',
  'Setuid interpreter/shell',
  'Unexpected setuid binary',
  'Setgid binary in a suspicious path',
  'Unexpected setgid binary',
  'File carries privileged capabilities',
  'Passwordless unrestricted root sudo',
  'Passwordless sudo command-execution primitive',
])

const inventorySnapshotEventTitles = new Set([
  'Software package inventory updated',
  'CMS version inventory updated',
])

const privilegeSurfaceCategoryLabels: Record<PrivilegeSurfaceCategory, string> = {
  suid: '特殊权限位',
  capability: 'Linux 文件能力',
  sudo: '免密 sudo 策略',
}

const privilegeSurfaceRuleLabels: Record<PrivilegeSurfaceRule, string> = {
  suid_suspicious_path: '可疑位置出现 setuid 文件',
  suid_shell: '解释器或 Shell 携带 setuid',
  suid_unexpected: '非基线 setuid 程序',
  sgid_suspicious_path: '可疑位置出现 setgid 文件',
  sgid_unexpected: '非基线 setgid 程序',
  cap_dangerous: '文件携带高危能力',
  cap_unexpected: '文件携带非常规能力',
  cap_suspicious_path: '可疑位置文件携带能力',
  sudo_nopasswd_all: '免密执行全部 root 命令',
  sudo_nopasswd_primitive: '免密命令执行原语',
}

const privilegeSurfacePathClassLabels: Record<PrivilegeSurfacePathClass, string> = {
  temporary: '全局可写临时目录',
  shared_memory: '共享内存文件系统',
  user_home: '普通用户主目录',
  root_home: 'root 主目录',
  web_root: 'Web 站点根',
  mounted_filesystem: '挂载文件系统',
  removable_media: '可移动介质',
  hidden_path: '隐藏路径分量',
}

const privilegeSurfaceSubjectClassLabels: Record<PrivilegeSurfaceSubjectClass, string> = {
  user: '单一用户主体',
  group: '用户组主体',
  netgroup: '网络组主体',
  all: '全部主体',
  alias: 'User_Alias 主体',
  list: '多主体列表',
}

const privilegeSurfaceCommandClassLabels: Record<PrivilegeSurfaceCommandClass, string> = {
  all: '全部 root 命令',
  directory: '命令目录范围',
  command_glob: '命令路径通配',
  shell: 'Shell 原语',
  interpreter: '解释器原语',
  command: '通用命令执行原语',
  editor: '编辑器逃逸原语',
  service: '服务管理原语',
  container: '容器控制原语',
  package: '软件包管理原语',
  archive: '归档工具原语',
  mount: '挂载原语',
  file_write: '特权文件写入原语',
}

function formatCMSDBAuditRole(role: string | undefined): string {
  if (role === 'administrator') return 'WordPress 管理员'
  if (role === 'super_admin') return 'EyouCMS 超级管理员'
  if (role?.startsWith('role:')) return 'EyouCMS 角色 ' + role.slice(5)
  return '—'
}

function formatFIMMode(mode: number): string {
  return `0${(mode & 0o777).toString(8).padStart(3, '0')}`
}

function formatFIMModeFlags(mode: number): string {
  const flags: string[] = []
  if ((mode & (1 << 23)) !== 0) flags.push('setuid')
  if ((mode & (1 << 22)) !== 0) flags.push('setgid')
  if ((mode & (1 << 20)) !== 0) flags.push('sticky')
  return flags.join(' · ') || '无特殊位'
}

function formatEndpoint(ip: string, port: number): string {
  return `${ip.includes(':') ? `[${ip}]` : ip}:${port}`
}

const {
  data: event,
  loading,
  error,
  reload,
} = useAsync<EventAsset>(() => {
  if (!at) return Promise.reject(new Error('事件时间身份缺失'))
  return getEvent(id, at)
})

const {
  data: sshEvidence,
  loading: sshLoading,
  error: sshError,
  reload: reloadSSH,
} = useAsync<SSHEventEvidence>(() => getSSHEventEvidence(id, at))

const {
  data: processEvidence,
  loading: processLoading,
  error: processError,
  reload: reloadProcess,
} = useAsync<ProcessEventEvidence>(() => getProcessEventEvidence(id, at))

const {
  data: networkEvidence,
  loading: networkLoading,
  error: networkError,
  reload: reloadNetwork,
} = useAsync<NetworkEventEvidence>(() => getNetworkEventEvidence(id, at))

const {
  data: fimEvidence,
  loading: fimLoading,
  error: fimError,
  reload: reloadFIM,
} = useAsync<FIMEventEvidence>(() => getFIMEventEvidence(id, at))

const {
  data: honeypotEvidence,
  loading: honeypotLoading,
  error: honeypotError,
  reload: reloadHoneypot,
} = useAsync<HoneypotEventEvidence>(() => getHoneypotEventEvidence(id, at))

const {
  data: webshellEvidence,
  loading: webshellLoading,
  error: webshellError,
  reload: reloadWebShell,
} = useAsync<WebShellEventEvidence>(() => getWebShellEventEvidence(id, at))

const {
  data: weblogEvidence,
  loading: weblogLoading,
  error: weblogError,
  reload: reloadWebLog,
} = useAsync<WebLogEventEvidence>(() => getWebLogEventEvidence(id, at))

const {
  data: persistenceEvidence,
  loading: persistenceLoading,
  error: persistenceError,
  reload: reloadPersistence,
} = useAsync<PersistenceEventEvidence>(() => getPersistenceEventEvidence(id, at))

const {
  data: sshResidencyEvidence,
  loading: sshResidencyLoading,
  error: sshResidencyError,
  reload: reloadSSHResidency,
} = useAsync<SSHResidencyEventEvidence>(() => getSSHResidencyEventEvidence(id, at))

const {
  data: cmsCoreEvidence,
  loading: cmsCoreLoading,
  error: cmsCoreError,
  reload: reloadCMSCore,
} = useAsync<CMSCoreIntegrityEventEvidence>(() => getCMSCoreIntegrityEventEvidence(id, at))

const {
  data: cmsDBAuditEvidence,
  loading: cmsDBAuditLoading,
  error: cmsDBAuditError,
  reload: reloadCMSDBAudit,
} = useAsync<CMSDBAuditEventEvidence>(() => getCMSDBAuditEventEvidence(id, at))

const {
  data: wordpressIntegrityEvidence,
  loading: wordpressIntegrityLoading,
  error: wordpressIntegrityError,
  reload: reloadWordPressIntegrity,
} = useAsync<WordPressIntegrityEventEvidence>(() => getWordPressIntegrityEventEvidence(id, at))

const {
  data: eyouCMSIntegrityEvidence,
  loading: eyouCMSIntegrityLoading,
  error: eyouCMSIntegrityError,
  reload: reloadEyouCMSIntegrity,
} = useAsync<EyouCMSIntegrityEventEvidence>(() => getEyouCMSIntegrityEventEvidence(id, at))

const {
  data: securityBaselineEvidence,
  loading: securityBaselineLoading,
  error: securityBaselineError,
  reload: reloadSecurityBaseline,
} = useAsync<SecurityBaselineEventEvidence>(() => getSecurityBaselineEventEvidence(id, at))

const {
  data: siteIsolationEvidence,
  loading: siteIsolationLoading,
  error: siteIsolationError,
  reload: reloadSiteIsolation,
} = useAsync<SiteIsolationEventEvidence>(() => getSiteIsolationEventEvidence(id, at))

const {
  data: privilegeSurfaceEvidence,
  loading: privilegeSurfaceLoading,
  error: privilegeSurfaceError,
  reload: reloadPrivilegeSurface,
} = useAsync<PrivilegeSurfaceEventEvidence>(() => getPrivilegeSurfaceEventEvidence(id, at))

const {
  data: inventorySnapshotEvidence,
  loading: inventorySnapshotLoading,
  error: inventorySnapshotError,
  reload: reloadInventorySnapshot,
} = useAsync<InventorySnapshotEventEvidence>(() => getInventorySnapshotEventEvidence(id, at))

const sshMethod = computed(() =>
  sshEvidence.value?.kind === 'accepted_login' ? sshAuthMethodView(sshEvidence.value.method) : null,
)

// Hint only when the fixed title, its operation and the post-change mode agree.
const fimGainedSetID = computed(() => {
  const current = fimEvidence.value
  if (event.value?.type !== 'fim' || current?.kind !== 'change') return false
  return (
    fimGainedSetIDTitles.get(event.value.title) === current.operation &&
    (current.mode & fimSetIDModeBits) !== 0
  )
})

const webshellASTRules = computed<WebShellASTRuleID[]>(() =>
  webshellEvidence.value?.kind === 'signature'
    ? webshellEvidence.value.rule_ids.filter(isWebShellASTRule)
    : [],
)

const isPersistenceEvent = computed(
  () => event.value?.type === 'integrity' && persistenceEventTitles.has(event.value?.title ?? ''),
)

const isSSHResidencyEvent = computed(
  () => event.value?.type === 'integrity' && sshResidencyEventTitles.has(event.value?.title ?? ''),
)

const isCMSCoreIntegrityEvent = computed(
  () =>
    event.value?.type === 'integrity' && cmsCoreIntegrityEventTitles.has(event.value?.title ?? ''),
)

const isCMSDBAuditEvent = computed(
  () => event.value?.type === 'integrity' && cmsDBAuditEventTitles.has(event.value?.title ?? ''),
)

const isWordPressIntegrityEvent = computed(
  () =>
    event.value?.type === 'integrity' &&
    wordpressIntegrityEventTitles.has(event.value?.title ?? ''),
)

const isEyouCMSIntegrityEvent = computed(
  () =>
    event.value?.type === 'integrity' && eyouCMSIntegrityEventTitles.has(event.value?.title ?? ''),
)

const isSecurityBaselineEvent = computed(
  () => event.value?.type === 'vuln' && securityBaselineEventTitles.has(event.value?.title ?? ''),
)

const isSiteIsolationEvent = computed(
  () => event.value?.type === 'vuln' && siteIsolationEventTitles.has(event.value?.title ?? ''),
)

const isPrivilegeSurfaceEvent = computed(
  () => event.value?.type === 'vuln' && privilegeSurfaceEventTitles.has(event.value?.title ?? ''),
)

const isInventorySnapshotEvent = computed(
  () => event.value?.type === 'vuln' && inventorySnapshotEventTitles.has(event.value?.title ?? ''),
)

async function reloadDossier() {
  await reload()
  if (event.value?.type === 'ssh') await reloadSSH()
  if (event.value?.type === 'process') await reloadProcess()
  if (event.value?.type === 'network') await reloadNetwork()
  if (event.value?.type === 'fim') await reloadFIM()
  if (event.value?.type === 'honeypot') await reloadHoneypot()
  if (event.value?.type === 'webshell') await reloadWebShell()
  if (event.value?.type === 'weblog') await reloadWebLog()
  if (isPersistenceEvent.value) await reloadPersistence()
  if (isSSHResidencyEvent.value) await reloadSSHResidency()
  if (isCMSCoreIntegrityEvent.value) await reloadCMSCore()
  if (isCMSDBAuditEvent.value) await reloadCMSDBAudit()
  if (isWordPressIntegrityEvent.value) await reloadWordPressIntegrity()
  if (isEyouCMSIntegrityEvent.value) await reloadEyouCMSIntegrity()
  if (isSecurityBaselineEvent.value) await reloadSecurityBaseline()
  if (isSiteIsolationEvent.value) await reloadSiteIsolation()
  if (isPrivilegeSurfaceEvent.value) await reloadPrivilegeSurface()
  if (isInventorySnapshotEvent.value) await reloadInventorySnapshot()
}

const scoreWidth = computed(() => `${Math.min(100, Math.max(0, event.value?.score ?? 0))}%`)

onMounted(reloadDossier)
</script>

<template>
  <div class="page event-dossier">
    <header class="page-head">
      <div class="head-left">
        <RouterLink to="/events" class="back-link">← 返回原始事件</RouterLink>
        <div class="dossier-kicker">EVENT PROVENANCE / SAFE DETAIL</div>
        <h1 class="page-title">{{ event?.title || '事件详情' }}</h1>
        <p class="page-subtitle">复合分区身份、资产血缘与标准研判字段</p>
      </div>
      <button
        class="btn btn-sm"
        type="button"
        :disabled="
          loading ||
          sshLoading ||
          processLoading ||
          networkLoading ||
          fimLoading ||
          honeypotLoading ||
          webshellLoading ||
          weblogLoading ||
          persistenceLoading ||
          sshResidencyLoading ||
          cmsCoreLoading ||
          cmsDBAuditLoading ||
          wordpressIntegrityLoading ||
          eyouCMSIntegrityLoading ||
          securityBaselineLoading ||
          siteIsolationLoading ||
          privilegeSurfaceLoading ||
          inventorySnapshotLoading
        "
        @click="reloadDossier"
      >
        刷新
      </button>
    </header>

    <AsyncState :loading="loading && !event" :error="error" @retry="reload">
      <template v-if="event">
        <section class="event-hero">
          <div class="hero-index">
            <span>EVENT IDENTITY</span>
            <strong>EVT-{{ event.id }}</strong>
            <time>{{ formatDateTime(event.created_at) }}</time>
          </div>
          <div class="hero-signal">
            <SeverityBadge :severity="event.severity" />
            <span class="event-type">{{ typeLabels[event.type] }}</span>
            <strong>{{ event.score }}</strong
            ><small>/100</small>
          </div>
          <div class="score-track" aria-label="事件评分">
            <span :style="{ width: scoreWidth }"></span>
          </div>
        </section>

        <HostResponsePanel :event-id="id" />

        <section
          v-if="isInventorySnapshotEvent"
          class="inventory-envelope-evidence"
          :data-kind="inventorySnapshotEvidence?.kind"
          aria-label="清单覆盖封条"
        >
          <div class="inventory-envelope-head">
            <div>
              <span>INVENTORY ENVELOPE / ITEM ARRAYS SEALED</span>
              <h2>清单覆盖封条</h2>
            </div>
            <span class="inventory-envelope-seal">READ ONLY · MATCH INPUT</span>
          </div>
          <AsyncState
            :loading="inventorySnapshotLoading && !inventorySnapshotEvidence"
            :error="inventorySnapshotError"
            @retry="reloadInventorySnapshot"
          >
            <template v-if="inventorySnapshotEvidence">
              <div class="inventory-envelope-ledger">
                <div class="inventory-envelope-count">
                  <span>OBSERVED ITEM COUNT</span>
                  <strong>{{ inventorySnapshotEvidence.item_count }}</strong>
                  <small>{{
                    inventorySnapshotEvidence.kind === 'package'
                      ? 'source packages'
                      : 'CMS components'
                  }}</small>
                </div>
                <div class="inventory-envelope-fields">
                  <div>
                    <span>CENSUS KIND</span>
                    <strong>{{
                      inventorySnapshotEvidence.kind === 'package'
                        ? '系统软件包清单'
                        : 'CMS 版本清单'
                    }}</strong>
                    <code>{{ inventorySnapshotEvidence.kind }}</code>
                  </div>
                  <div>
                    <span>ECOSYSTEM</span>
                    <strong>{{ inventorySnapshotEvidence.ecosystem }}</strong>
                    <code>fixed matching namespace</code>
                  </div>
                  <div>
                    <span>ABSENCE-CLOSURE AUTHORITY</span>
                    <strong>{{
                      inventorySnapshotEvidence.complete
                        ? '本轮完整，可参与缺席关闭'
                        : '本轮不完整，只保留阳性匹配'
                    }}</strong>
                    <code>{{
                      inventorySnapshotEvidence.complete ? 'complete=true' : 'complete=false'
                    }}</code>
                  </div>
                </div>
              </div>

              <div class="inventory-envelope-safety">
                <span>BOUNDED CENSUS · NOT A VULNERABILITY VERDICT</span>
                <p>
                  <code>complete=true</code>
                  只表示采集器在本轮范围与预算内完成，允许漏洞匹配器考虑关闭“本轮缺席”的旧事实；不证明软件包数据库、站点或组件当前完整、无漏洞或已经修复。<code
                    >complete=false</code
                  >
                  仍可产生阳性漏洞事实，但不得据此关闭旧事实。包名、组件名、版本、站点根、实例身份、OS
                  信息、digest、message、trace 与通用 JSON
                  均保持封存。本页不提供安装、升级、卸载、插件启停、站点删除或自动修复。
                </p>
              </div>
            </template>
          </AsyncState>
        </section>

        <section
          v-if="isPrivilegeSurfaceEvent"
          class="privilege-surface-evidence"
          :data-category="privilegeSurfaceEvidence?.category"
          aria-label="提权面权限阶梯"
        >
          <div class="privilege-surface-head">
            <div>
              <span>PRIVILEGE LADDER / POLICY &amp; XATTR BYTES SEALED</span>
              <h2>提权面权限阶梯</h2>
            </div>
            <span class="privilege-surface-seal">15 MIN · READ ONLY</span>
          </div>
          <AsyncState
            :loading="privilegeSurfaceLoading && !privilegeSurfaceEvidence"
            :error="privilegeSurfaceError"
            @retry="reloadPrivilegeSurface"
          >
            <template v-if="privilegeSurfaceEvidence">
              <div class="privilege-ladder" :data-active="privilegeSurfaceEvidence.category">
                <div :class="{ active: privilegeSurfaceEvidence.category === 'suid' }">
                  <span>01</span><i></i>
                  <strong>FILE MODE</strong>
                  <small>setuid / setgid</small>
                </div>
                <div :class="{ active: privilegeSurfaceEvidence.category === 'capability' }">
                  <span>02</span><i></i>
                  <strong>EXEC CAPABILITY</strong>
                  <small>security.capability</small>
                </div>
                <div :class="{ active: privilegeSurfaceEvidence.category === 'sudo' }">
                  <span>03</span><i></i>
                  <strong>ROOT POLICY</strong>
                  <small>NOPASSWD grant</small>
                </div>
              </div>

              <div class="privilege-surface-target">
                <span>OBSERVED BINARY / POLICY SOURCE · INERT PLAIN TEXT</span>
                <code>{{ privilegeSurfaceEvidence.target_path }}</code>
              </div>

              <div class="privilege-surface-facts">
                <div>
                  <span>ACTIVE SURFACE</span>
                  <strong>{{
                    privilegeSurfaceCategoryLabels[privilegeSurfaceEvidence.category]
                  }}</strong>
                  <code>{{ privilegeSurfaceEvidence.category }}</code>
                </div>
                <div>
                  <span>FIXED PRODUCER RULE</span>
                  <strong>{{ privilegeSurfaceRuleLabels[privilegeSurfaceEvidence.rule] }}</strong>
                  <code>{{ privilegeSurfaceEvidence.rule }}</code>
                </div>
                <div>
                  <span>MODE / PATH CLASS</span>
                  <strong>{{ privilegeSurfaceEvidence.mode || '策略文件：mode 不公开' }}</strong>
                  <code v-if="privilegeSurfaceEvidence.path_class">
                    {{ privilegeSurfacePathClassLabels[privilegeSurfaceEvidence.path_class] }}
                  </code>
                  <code v-else>no suspicious-path class</code>
                </div>
              </div>

              <div
                v-if="privilegeSurfaceEvidence.category === 'capability'"
                class="privilege-capability-strip"
              >
                <span>BOUNDED CAPABILITY IDENTIFIERS</span>
                <div>
                  <code
                    v-for="capability in privilegeSurfaceEvidence.capabilities"
                    :key="capability"
                  >
                    {{ capability }}
                  </code>
                </div>
                <small>仅公开规范能力名称；原始 security.capability xattr 字节保持封存</small>
              </div>

              <div
                v-if="privilegeSurfaceEvidence.category === 'sudo'"
                class="privilege-policy-strip"
              >
                <div>
                  <span>SUBJECT CLASS</span>
                  <strong>{{
                    privilegeSurfaceSubjectClassLabels[privilegeSurfaceEvidence.subject_class!]
                  }}</strong>
                  <code>{{ privilegeSurfaceEvidence.subject_class }}</code>
                </div>
                <div>
                  <span>COMMAND CLASS</span>
                  <strong>{{
                    privilegeSurfaceCommandClassLabels[privilegeSurfaceEvidence.command_class!]
                  }}</strong>
                  <code>{{ privilegeSurfaceEvidence.command_class }}</code>
                </div>
                <div>
                  <span>SOURCE LINE</span>
                  <strong>{{ privilegeSurfaceEvidence.source_line }}</strong>
                  <code>policy bytes sealed</code>
                </div>
              </div>

              <div class="privilege-surface-safety-line">
                <span>PERIODIC PRIVILEGE POSTURE · NOT EXPLOIT PROOF</span>
                该结论只表示约 15
                分钟周期、预算受限的只读提权面观察；不证明文件仍存在、能力当前有效、某个具体用户实际获得
                sudo，也不证明提权已经发生。sudoers/include 正文、用户名与别名、命令路径和参数、原始
                xattr、证据、消息、实体、trace 与通用 JSON 均保持封存。本页不提供
                chmod、chown、setcap、编辑 sudoers、执行、删除、隔离或自动修复。
              </div>
            </template>
          </AsyncState>
        </section>

        <section class="lineage-map" aria-label="事件资产血缘">
          <div class="lineage-node current">
            <span>EVENT</span><strong>EVT-{{ event.id }}</strong
            ><code>{{ event.type }}</code>
          </div>
          <div class="lineage-wire" aria-hidden="true"><span></span></div>
          <div class="lineage-node">
            <span>SERVER</span><strong>{{ event.hostname }}</strong>
            <RouterLink :to="`/servers/${event.server_id}`" class="mono"
              >{{ shortId(event.server_id) }} ↗</RouterLink
            >
          </div>
          <template v-if="event.site_id">
            <div class="lineage-wire" aria-hidden="true"><span></span></div>
            <div class="lineage-node">
              <span>SITE</span><strong>{{ event.site_domain }}</strong>
              <RouterLink :to="`/sites/${event.site_id}`" class="mono"
                >{{ shortId(event.site_id) }} ↗</RouterLink
              >
            </div>
          </template>
        </section>

        <section
          v-if="event.type === 'ssh'"
          class="ssh-evidence"
          :class="sshEvidence?.kind"
          aria-label="SSH 专项证据"
        >
          <div class="ssh-evidence-head">
            <div>
              <span>AUTH CHANNEL / TYPED EVIDENCE</span>
              <h2>SSH 专项证据</h2>
            </div>
            <span class="evidence-policy">字段白名单</span>
          </div>
          <AsyncState :loading="sshLoading && !sshEvidence" :error="sshError" @retry="reloadSSH">
            <template v-if="sshEvidence">
              <div class="ssh-signal-grid">
                <div class="ssh-signal primary">
                  <span>来源地址</span>
                  <code>{{ sshEvidence.source_ip }}</code>
                </div>
                <template v-if="sshEvidence.kind === 'accepted_login'">
                  <div class="ssh-signal"><span>认证结论</span><strong>成功登录</strong></div>
                  <div class="ssh-signal">
                    <span>认证方法</span>
                    <strong>{{ sshMethod?.label }}</strong>
                    <small v-if="sshMethod?.submethod" class="ssh-submethod"
                      >子方式 <code>{{ sshMethod.submethod }}</code></small
                    >
                  </div>
                  <div class="ssh-signal">
                    <span>来源端口</span><code>{{ sshEvidence.source_port }}</code>
                  </div>
                </template>
                <template v-else>
                  <div class="ssh-signal alert">
                    <span>阈值计数</span><strong>{{ sshEvidence.fail_count }}</strong>
                  </div>
                  <div class="ssh-signal">
                    <span>检测窗口</span><code>{{ sshEvidence.window_seconds }}s</code>
                  </div>
                  <div class="ssh-signal">
                    <span>触发样本</span>
                    <strong>{{ sshEvidence.invalid_user ? '无效用户' : '已知账户' }}</strong>
                  </div>
                </template>
              </div>
              <div class="ssh-interpretation">
                <template v-if="sshEvidence.kind === 'accepted_login'">
                  该事实表示一次成功认证；当前采集写面未持久化用户名，本页不会推断补齐。
                  <template v-if="sshMethod?.interactive">
                    键盘交互是质询-应答认证，通常由 PAM
                    驱动，可承载口令、一次性码等因子；方法名与子方式只来自 sshd
                    日志，不说明实际凭据类型。
                  </template>
                </template>
                <template v-else>
                  计数达到配置阈值后会被钳制，并非窗口内精确失败总数；“无效用户”只描述触发样本。
                </template>
              </div>
              <div class="ssh-safety-line">
                <span>LOCAL OBSERVATION ONLY</span>
                私有或保留 IP 也可在此显示，但不会由本读面自动外发、查询情报或执行封禁。
              </div>
            </template>
          </AsyncState>
        </section>

        <section v-if="event.type === 'process'" class="process-evidence" aria-label="进程专项证据">
          <div class="process-evidence-head">
            <div>
              <span>EXEC SNAPSHOT / TYPED EVIDENCE</span>
              <h2>进程专项证据</h2>
            </div>
            <span class="evidence-policy">采集时快照</span>
          </div>
          <AsyncState
            :loading="processLoading && !processEvidence"
            :error="processError"
            @retry="reloadProcess"
          >
            <template v-if="processEvidence">
              <div class="process-command-strip">
                <div>
                  <span>RULE SIGNATURE</span>
                  <code>{{ processEvidence.rule }}</code>
                </div>
                <strong>{{ processAttackLabels[processEvidence.attack_type] }}</strong>
                <code>{{ processEvidence.evidence }}</code>
              </div>

              <div class="process-signal-grid">
                <div class="process-signal process-primary">
                  <span>进程</span>
                  <strong>{{ processEvidence.process_name || '不可用' }}</strong>
                  <code>PID {{ processEvidence.pid }}</code>
                </div>
                <div class="process-signal">
                  <span>父进程</span>
                  <strong>{{ processEvidence.parent_process_name || '不可用' }}</strong>
                  <code>PPID {{ processEvidence.ppid }}</code>
                </div>
                <div class="process-signal">
                  <span>运行身份</span>
                  <strong>UID {{ processEvidence.uid }}</strong>
                  <code>state={{ processEvidence.state }}</code>
                </div>
                <div class="process-signal">
                  <span>采集标志</span>
                  <strong>{{ processEvidence.has_cmdline ? '存在命令行' : '无命令行' }}</strong>
                  <code v-if="processEvidence.rss_kb">RSS {{ processEvidence.rss_kb }} KiB</code>
                  <code v-else>RSS 不可用</code>
                </div>
              </div>

              <div class="process-executable-row">
                <span>EXECUTABLE PATH / PLAIN TEXT</span>
                <code>{{ processEvidence.executable_path || '不可用' }}</code>
                <strong v-if="processEvidence.executable_deleted">采集时映像已删除</strong>
              </div>
              <div class="process-safety-line">
                <span>SNAPSHOT, NOT LIVE STATE</span>
                这是周期轮询命中时的元数据；PID 可能复用，状态与 RSS
                不是当前值。“存在命令行”仅为布尔事实，本页不会读取或推断
                argv、环境、文件正文，也不提供终止或隔离动作。
              </div>
            </template>
          </AsyncState>
        </section>

        <section
          v-if="event.type === 'network'"
          class="network-evidence"
          :class="networkEvidence?.kind"
          aria-label="网络专项证据"
        >
          <div class="network-evidence-head">
            <div>
              <span>SOCKET CENSUS / TYPED EVIDENCE</span>
              <h2>网络快照证据</h2>
            </div>
            <span class="evidence-policy">30 秒轮询</span>
          </div>
          <AsyncState
            :loading="networkLoading && !networkEvidence"
            :error="networkError"
            @retry="reloadNetwork"
          >
            <template v-if="networkEvidence">
              <div class="network-rule-strip">
                <div>
                  <span>RULE SIGNATURE</span>
                  <code>{{ networkEvidence.rule }}</code>
                </div>
                <strong>{{ networkAttackLabels[networkEvidence.attack_type] }}</strong>
                <code>{{ networkEvidence.evidence }}</code>
              </div>

              <div class="connection-rail">
                <div class="endpoint local-endpoint">
                  <span>{{
                    networkEvidence.kind === 'listening_socket' ? '绑定端点' : '本地端点'
                  }}</span>
                  <code>{{
                    formatEndpoint(networkEvidence.local_ip, networkEvidence.local_port)
                  }}</code>
                </div>
                <div class="connection-state">
                  <span>{{ networkEvidence.protocol.toUpperCase() }}</span>
                  <strong>{{ networkEvidence.state }}</strong>
                  <i aria-hidden="true"></i>
                </div>
                <div
                  v-if="networkEvidence.kind === 'outbound_connection'"
                  class="endpoint remote-endpoint"
                >
                  <span>远端端点</span>
                  <code>{{
                    formatEndpoint(networkEvidence.remote_ip, networkEvidence.remote_port)
                  }}</code>
                </div>
                <div v-else class="endpoint listener-endpoint">
                  <span>监听事实</span>
                  <strong>无远端对端</strong>
                </div>
              </div>

              <div class="network-process-grid">
                <div>
                  <span>进程</span><strong>{{ networkEvidence.process_name || '不可用' }}</strong>
                </div>
                <div>
                  <span>身份</span><code>UID {{ networkEvidence.uid }}</code>
                </div>
                <div>
                  <span>进程号</span
                  ><code>{{ networkEvidence.pid ? `PID ${networkEvidence.pid}` : '不可用' }}</code>
                </div>
                <div class="network-path">
                  <span>EXECUTABLE PATH / PLAIN TEXT</span>
                  <code>{{ networkEvidence.executable_path || '不可用' }}</code>
                </div>
              </div>
              <div class="network-safety-line">
                <span>PARTIAL SNAPSHOT, NOT LIVE TRAFFIC</span>
                这是 30 秒轮询采集时快照，不是当前连接、完整 socket 清单、NetFlow 或
                PCAP；未出现不等于没有连接，同一 socket 也可能命中多条规则。私有远端只作本地证据，
                本读面不会外发情报、封禁、断连、终止进程或隔离文件。
              </div>
            </template>
          </AsyncState>
        </section>

        <section
          v-if="event.type === 'fim'"
          class="fim-evidence"
          :class="fimEvidence?.kind"
          aria-label="FIM 文件完整性专项证据"
        >
          <div class="fim-evidence-head">
            <div>
              <span>AUTHORITATIVE SCAN / TYPED EVIDENCE</span>
              <h2>文件完整性证据</h2>
            </div>
            <span class="evidence-policy">完整扫描事实</span>
          </div>
          <AsyncState :loading="fimLoading && !fimEvidence" :error="fimError" @retry="reloadFIM">
            <template v-if="fimEvidence?.kind === 'baseline'">
              <div class="fim-baseline-seal">
                <div class="baseline-mark" aria-hidden="true"><span></span><i></i></div>
                <div>
                  <span>BASELINE ESTABLISHED</span>
                  <strong>{{ fimEvidence.file_count.toLocaleString('zh-CN') }}</strong>
                  <small>个常规文件进入观察基线</small>
                </div>
                <p>
                  这是首次完整扫描建立的比较起点，不代表这些文件已被证明安全；监控根配置不会下发到本页。
                </p>
              </div>
            </template>
            <template v-else-if="fimEvidence?.kind === 'change'">
              <div class="fim-change-strip">
                <div>
                  <span>CHANGE OPERATION</span>
                  <strong>{{ fimOperationLabels[fimEvidence.operation] ?? '未识别操作' }}</strong>
                </div>
                <div class="fim-flags">
                  <span v-if="fimGainedSetID" class="fim-flag setid">获得 setuid / setgid</span>
                  <span v-if="fimEvidence.sensitive" class="fim-flag sensitive">敏感后缀</span>
                  <span v-if="fimEvidence.hash_skipped" class="fim-flag skipped">哈希跳过</span>
                  <span
                    v-if="!fimGainedSetID && !fimEvidence.sensitive && !fimEvidence.hash_skipped"
                    class="fim-flag"
                    >标准变更</span
                  >
                </div>
                <strong v-if="fimEvidence.operation === 'deleted'">删除前最后已知快照</strong>
                <strong v-else-if="fimEvidence.operation === 'attributes'"
                  >变化后的权限 / 属主元数据</strong
                >
                <strong v-else>扫描时文件元数据</strong>
              </div>

              <div v-if="fimEvidence.operation === 'attributes'" class="fim-note-row">
                <span>CONTENT UNCHANGED</span>
                文件内容未变化，仅权限位或属主发生变化；下方 FileMode 与 UID / GID
                为变化后的值，变化前的权限与属主不在本证据中。
              </div>
              <div v-if="fimGainedSetID" class="fim-note-row setid" role="note">
                <span>PRIVILEGE BIT GAINED</span>
                本次扫描发现该文件新获得 setuid / setgid
                位，执行时可能以文件属主或属组身份运行，存在提权风险；该提示来自固定事件标题与当前
                FileMode，不代表文件已被执行。
              </div>

              <div class="fim-path-row">
                <span>FILE PATH / PLAIN TEXT</span>
                <code>{{ fimEvidence.file_path }}</code>
              </div>

              <div class="fim-metadata-grid">
                <div>
                  <span>大小</span
                  ><strong>{{ fimEvidence.size_bytes.toLocaleString('zh-CN') }} B</strong>
                </div>
                <div>
                  <span>属主</span
                  ><code>UID {{ fimEvidence.uid }} / GID {{ fimEvidence.gid }}</code>
                </div>
                <div>
                  <span>Go FileMode</span><code>{{ formatFIMMode(fimEvidence.mode) }}</code
                  ><small>{{ formatFIMModeFlags(fimEvidence.mode) }}</small>
                </div>
                <div>
                  <span>Inode</span><code>{{ fimEvidence.inode }}</code>
                </div>
                <div>
                  <span>mtime / Unix 秒</span><code>{{ fimEvidence.mtime_unix }}</code>
                </div>
              </div>

              <div class="fim-hash-ledger">
                <div>
                  <span>{{
                    fimEvidence.operation === 'deleted' ? '最后已知 SHA-256' : '采集 SHA-256'
                  }}</span>
                  <code>{{ fimEvidence.hash || '未生成' }}</code>
                </div>
                <div v-if="fimEvidence.operation === 'modified'">
                  <span>上一基线 SHA-256</span>
                  <code>{{ fimEvidence.previous_hash || '未生成' }}</code>
                </div>
              </div>
              <div class="fim-safety-line">
                <span>SCAN FACT, NOT LIVE FILE STATE</span>
                该记录来自周期完整扫描或实时通知唤醒后的完整复扫；删除项显示删除前最后事实，敏感后缀不等于恶意。
                本页不读取文件正文，不提供打开、下载、恢复、隔离、删除或实时 FIM 控制。
              </div>
            </template>
          </AsyncState>
        </section>

        <section
          v-if="event.type === 'honeypot'"
          class="honeypot-evidence"
          :class="honeypotEvidence?.kind"
          aria-label="蜜罐诱饵专项证据"
        >
          <div class="honeypot-evidence-head">
            <div>
              <span>DECOY TRIPWIRE / STAT-ONLY EVIDENCE</span>
              <h2>蜜罐诱饵证据</h2>
            </div>
            <span class="evidence-policy">正文零读取</span>
          </div>
          <AsyncState
            :loading="honeypotLoading && !honeypotEvidence"
            :error="honeypotError"
            @retry="reloadHoneypot"
          >
            <template v-if="honeypotEvidence?.kind === 'baseline'">
              <div class="honeypot-baseline">
                <div class="trap-glyph" aria-hidden="true"><i></i><span></span></div>
                <div>
                  <span>DECOY CENSUS SEALED</span>
                  <strong>{{ honeypotEvidence.decoy_count.toLocaleString('zh-CN') }}</strong>
                  <small>个诱饵文件进入 stat 元数据基线</small>
                </div>
                <p>
                  基线只证明诱饵元数据已登记，不代表主机安全；配置目录和诱饵正文不会下发到本页。
                </p>
              </div>
            </template>

            <template v-else-if="honeypotEvidence?.kind === 'visibility_degraded'">
              <div class="honeypot-visibility">
                <div>
                  <span>VISIBILITY DEGRADED</span>
                  <strong>{{ honeypotEvidence.unreadable_directory_count }}</strong>
                  <small>个蜜罐目录本轮不可读</small>
                </div>
                <div>
                  <span>BASELINE CARRIED FORWARD</span>
                  <strong>{{ honeypotEvidence.carried_forward }}</strong>
                  <small>个既有诱饵事实被保留，未误报删除</small>
                </div>
                <p>这是采集可见性退化信号，不是攻击结论；目录路径本身保持隔离。</p>
              </div>
            </template>

            <template v-else-if="honeypotEvidence?.kind === 'capacity_exceeded'">
              <div class="honeypot-visibility honeypot-capacity">
                <div>
                  <span>TRAVERSAL BUDGET</span>
                  <strong>{{ honeypotEvidence.max_entries.toLocaleString('zh-CN') }}</strong>
                  <small>项遍历上限（目录与非普通对象）</small>
                </div>
                <div>
                  <span>DECOY BUDGET</span>
                  <strong>{{ honeypotEvidence.max_decoys.toLocaleString('zh-CN') }}</strong>
                  <small>个诱饵跟踪上限</small>
                </div>
                <p>
                  诱饵发现预算耗尽：本轮扫描在完成某个蜜罐目录之前触达上述至少一个上限，蜜罐可见性下降。
                  这是运维可见性事件，不是攻击结论；常见原因是目录指向了大型目录树，需排查的情形是诱饵目录被大量文件淹没以致绊线失明。
                  两个数值都是配置上限而非实际计数，目录路径与诱饵正文不会下发到本页。
                </p>
              </div>
            </template>

            <template
              v-else-if="
                honeypotEvidence?.kind === 'read' ||
                honeypotEvidence?.kind === 'modified' ||
                honeypotEvidence?.kind === 'deleted' ||
                honeypotEvidence?.kind === 'intruder'
              "
            >
              <div class="honeypot-tripwire-strip">
                <div>
                  <span>TRIPWIRE CLASS</span>
                  <strong>{{ honeypotKindLabels[honeypotEvidence.kind] }}</strong>
                </div>
                <div>
                  <span>RULE SIGNATURE</span>
                  <code>{{ honeypotEvidence.rule }}</code>
                </div>
                <div>
                  <span>DECOY CLASS</span>
                  <strong>{{ honeypotDecoyLabels[honeypotEvidence.decoy_kind] }}</strong>
                </div>
              </div>

              <div class="honeypot-path-row">
                <span>OBSERVED PATH / PLAIN TEXT</span>
                <code>{{ honeypotEvidence.file_path }}</code>
              </div>

              <div v-if="honeypotEvidence.kind === 'read'" class="honeypot-delta-grid two">
                <div>
                  <span>上一 atime</span><code>{{ honeypotEvidence.old_atime_unix }}</code>
                </div>
                <div>
                  <span>本轮 atime</span><code>{{ honeypotEvidence.new_atime_unix }}</code>
                </div>
              </div>

              <div v-else-if="honeypotEvidence.kind === 'modified'" class="honeypot-delta-grid">
                <div>
                  <span>大小变化</span
                  ><code
                    >{{ honeypotEvidence.old_size_bytes }} →
                    {{ honeypotEvidence.new_size_bytes }} B</code
                  >
                </div>
                <div>
                  <span>mtime</span
                  ><code
                    >{{ honeypotEvidence.old_mtime_unix }} →
                    {{ honeypotEvidence.new_mtime_unix }}</code
                  >
                </div>
                <div>
                  <span>ctime</span
                  ><code
                    >{{ honeypotEvidence.old_ctime_unix }} →
                    {{ honeypotEvidence.new_ctime_unix }}</code
                  >
                </div>
                <div>
                  <span>Go FileMode</span
                  ><code
                    >{{ formatFIMMode(honeypotEvidence.old_mode) }} →
                    {{ formatFIMMode(honeypotEvidence.new_mode) }}</code
                  >
                </div>
                <div>
                  <span>Inode 身份</span
                  ><strong>{{ honeypotEvidence.inode_changed ? '已变化' : '未变化' }}</strong>
                </div>
              </div>

              <div v-else-if="honeypotEvidence.kind === 'deleted'" class="honeypot-delta-grid two">
                <div>
                  <span>删除前最后大小</span
                  ><code>{{ honeypotEvidence.last_size_bytes.toLocaleString('zh-CN') }} B</code>
                </div>
                <div>
                  <span>删除前最后 mtime</span><code>{{ honeypotEvidence.last_mtime_unix }}</code>
                </div>
              </div>

              <div v-else class="honeypot-delta-grid two">
                <div>
                  <span>发现时大小</span
                  ><code>{{ honeypotEvidence.new_size_bytes.toLocaleString('zh-CN') }} B</code>
                </div>
                <div>
                  <span>发现时 mtime</span><code>{{ honeypotEvidence.new_mtime_unix }}</code>
                </div>
              </div>

              <div class="honeypot-safety-line">
                <span>TRIPWIRE METADATA, NOT FILE CONTENT</span>
                <template v-if="honeypotEvidence.kind === 'read'">
                  读取信号仅在运维显式启用 atime 观察时产生，备份、杀毒和 relatime
                  语义都可能造成噪声；它不是攻击者身份或正文读取证明。
                </template>
                <template v-else-if="honeypotEvidence.kind === 'intruder'">
                  “诱饵类别”只由新增文件名推断，用于研判分组，不表示系统读取过该文件。
                </template>
                <template v-else>
                  事实只来自 stat 元数据差分；诱饵正文从未被采集器打开或读取。
                </template>
                本页不提供打开、下载、恢复、隔离、删除或诱饵部署动作。
              </div>
            </template>
          </AsyncState>
        </section>

        <section
          v-if="event.type === 'webshell'"
          class="webshell-evidence"
          :class="webshellEvidence?.kind"
          aria-label="WebShell 静态分类器专项证据"
        >
          <div class="webshell-evidence-head">
            <div>
              <span>STATIC CLASSIFIER / BOUNDED PREFIX</span>
              <h2>WebShell 分类器证据</h2>
            </div>
            <span class="evidence-policy">正文零展示</span>
          </div>
          <AsyncState
            :loading="webshellLoading && !webshellEvidence"
            :error="webshellError"
            @retry="reloadWebShell"
          >
            <template v-if="webshellEvidence">
              <div class="webshell-verdict-rail">
                <div class="webshell-verdict-mark" aria-hidden="true"><i></i><span></span></div>
                <div>
                  <span>CLASSIFIER VERDICT</span>
                  <strong>{{
                    webshellEvidence.kind === 'signature' ? '固定签名命中' : '仅混淆信号'
                  }}</strong>
                  <small>php_webshell / 静态词法分类</small>
                </div>
                <div class="webshell-counter">
                  <span>命中规则</span>
                  <strong>{{ webshellEvidence.match_count }}</strong>
                  <small>最多 24 个固定规则标识</small>
                </div>
                <div class="webshell-counter">
                  <span>扫描前导字节</span>
                  <strong>{{ webshellEvidence.scanned_bytes.toLocaleString('zh-CN') }}</strong>
                  <small>不是文件总大小</small>
                </div>
              </div>

              <div class="webshell-path-row">
                <span>OBSERVED PATH / PLAIN TEXT</span>
                <code>{{ webshellEvidence.file_path }}</code>
              </div>

              <div class="webshell-analysis-grid">
                <div>
                  <span>混淆特征</span>
                  <strong>{{ webshellEvidence.obfuscated ? '已观察到' : '未观察到' }}</strong>
                </div>
                <div>
                  <span>解码层数</span>
                  <code>{{ webshellEvidence.decoded_layers }} / 3</code>
                </div>
                <div class="webshell-rules">
                  <span>FIXED RULE CATALOG</span>
                  <div v-if="webshellEvidence.rule_ids.length" class="rule-ledger">
                    <code
                      v-for="rule in webshellEvidence.rule_ids"
                      :key="rule"
                      :class="{ ast: isWebShellASTRule(rule) }"
                      >{{ rule }}</code
                    >
                  </div>
                  <strong v-else>无固定签名命中</strong>
                  <ul v-if="webshellASTRules.length" class="ast-rule-notes">
                    <li v-for="rule in webshellASTRules" :key="rule">
                      <code>{{ rule }}</code
                      ><span>AST 数据流 · {{ webshellASTRuleLabels[rule] }}</span>
                    </li>
                    <li class="ast-rule-scope">
                      AST 规则来自对同一有界前导字节的 PHP 语法树污点分析，仍是静态信号。
                    </li>
                  </ul>
                </div>
              </div>

              <div class="webshell-safety-line">
                <span>STATIC SIGNAL, NOT EXECUTION PROOF</span>
                只检查采集上限内的文件开头字节，并非完整文件扫描、当前文件状态或代码执行证明；“仅混淆”也不等同于恶意确认。
                本页不展示 PHP 正文、匹配片段或通用事件
                JSON，不提供打开、下载、隔离、删除或其它文件动作。
              </div>
            </template>
          </AsyncState>
        </section>

        <section
          v-if="event.type === 'weblog'"
          class="weblog-evidence"
          :data-attack="weblogEvidence?.attack_type"
          aria-label="Web 访问日志攻击专项证据"
        >
          <div class="weblog-evidence-head">
            <div>
              <span>ACCESS LOG / SECURITY SUBSET</span>
              <h2>Web 请求攻击证据</h2>
            </div>
            <span class="evidence-policy">请求目标隔离</span>
          </div>
          <AsyncState
            :loading="weblogLoading && !weblogEvidence"
            :error="weblogError"
            @retry="reloadWebLog"
          >
            <template v-if="weblogEvidence">
              <div class="weblog-signal-line">
                <div class="weblog-origin" :class="{ 'non-ip': !weblogEvidence.source_ip }">
                  <span>SOURCE IP</span>
                  <code v-if="weblogEvidence.source_ip">{{ weblogEvidence.source_ip }}</code>
                  <template v-else>
                    <strong>非 IP 来源</strong>
                    <small
                      >日志客户端不是规范 IP（如 unix: 套接字或主机名），仅作内部关联，不作为 IP
                      展示</small
                    >
                  </template>
                </div>
                <div class="weblog-verdict">
                  <span>PRIMARY CLASS</span>
                  <strong>{{ webLogAttackLabels[weblogEvidence.attack_type] }}</strong>
                  <code>{{ weblogEvidence.attack_type }}</code>
                </div>
                <div>
                  <span>METHOD</span>
                  <strong>{{ weblogEvidence.method }}</strong>
                </div>
                <div>
                  <span>STATUS</span>
                  <strong>{{ weblogEvidence.status }}</strong>
                </div>
                <div>
                  <span>RESPONSE BYTES</span>
                  <strong>{{ weblogEvidence.response_bytes.toLocaleString('zh-CN') }}</strong>
                </div>
              </div>

              <div class="weblog-match-ledger">
                <div>
                  <span>MATCHED CATEGORIES / PRIORITY ORDER</span>
                  <div class="weblog-match-list">
                    <code v-for="category in weblogEvidence.matched" :key="category">
                      {{ category }} · {{ webLogAttackLabels[category] }}
                    </code>
                  </div>
                </div>
                <div>
                  <span>LOG SAMPLE TIME</span>
                  <time v-if="weblogEvidence.log_time">{{
                    formatDateTime(weblogEvidence.log_time)
                  }}</time>
                  <strong v-else>未提供</strong>
                </div>
              </div>

              <div class="weblog-safety-line">
                <span>SINGLE SAMPLE, NOT EXPLOIT SUCCESS PROOF</span>
                这是单条安全相关访问日志样本，不是请求速率聚合，也不证明攻击载荷已成功执行。请求目标、查询参数、来源页、User-Agent、原始消息和日志正文均保持隔离；本页不提供跳转、重放、封禁或发送动作。
              </div>
            </template>
          </AsyncState>
        </section>

        <section
          v-if="isPersistenceEvent"
          class="persistence-evidence"
          :data-category="persistenceEvidence?.category"
          aria-label="主机持久化基线专项证据"
        >
          <div class="persistence-evidence-head">
            <div>
              <span>HOST PERSISTENCE / READ-ONLY BASELINE</span>
              <h2>主机持久化机制证据</h2>
            </div>
            <span class="evidence-policy">命令正文隔离</span>
          </div>
          <AsyncState
            :loading="persistenceLoading && !persistenceEvidence"
            :error="persistenceError"
            @retry="reloadPersistence"
          >
            <template v-if="persistenceEvidence">
              <div class="persistence-mechanism-rail">
                <div class="persistence-glyph" aria-hidden="true"><i></i><span></span><b></b></div>
                <div>
                  <span>MECHANISM FAMILY</span>
                  <strong>{{ persistenceCategoryLabels[persistenceEvidence.category] }}</strong>
                  <code>{{ persistenceEvidence.category }}</code>
                </div>
                <div>
                  <span>ATTACK CLASS</span>
                  <strong>{{ persistenceAttackLabels[persistenceEvidence.attack_type] }}</strong>
                  <code>{{ persistenceEvidence.attack_type }}</code>
                </div>
                <div>
                  <span>FIXED RULE</span>
                  <strong>{{ persistenceRuleLabels[persistenceEvidence.rule] }}</strong>
                  <code>{{ persistenceEvidence.rule }}</code>
                </div>
              </div>

              <div class="persistence-artifact-row">
                <span>OBSERVED ARTIFACT / PLAIN TEXT</span>
                <code>{{ persistenceEvidence.file_path }}</code>
                <strong v-if="persistenceEvidence.line_number">
                  LINE {{ persistenceEvidence.line_number }}
                </strong>
              </div>

              <div class="persistence-fact-strip">
                <div v-if="persistenceEvidence.account" class="persistence-account">
                  <span>ACCOUNT IDENTITY</span>
                  <strong>{{ persistenceEvidence.account }}</strong>
                  <small>只展示账户名；口令字段、哈希和 passwd/shadow 原文不进入读面</small>
                </div>
                <div v-if="persistenceEvidence.library_count !== undefined">
                  <span>PRELOAD ENTRY COUNT</span>
                  <strong>{{ persistenceEvidence.library_count.toLocaleString('zh-CN') }}</strong>
                  <small>只计数，不展示库路径或配置正文</small>
                </div>
                <div v-if="persistenceEvidence.signal" class="persistence-signal">
                  <span>FIXED SYNTHETIC SIGNAL</span>
                  <strong>{{ persistenceEvidence.signal }}</strong>
                  <small>固定分类器原因，不是原始命令、URL 或 Shell 文本</small>
                </div>
              </div>

              <div class="persistence-safety-line">
                <span>PERIODIC OBSERVATION, NOT LIVE EXECUTION PROOF</span>
                该事实来自只读周期文件基线，只说明采集时观察到固定持久化特征；不证明对象当前仍存在、进程正在运行或载荷已经执行。配置与命令正文、URL、凭据、口令哈希、原始消息和通用事件
                JSON 均保持隔离；本页不提供打开、编辑、删除、停用账户、终止进程或自动处置动作。
              </div>
            </template>
          </AsyncState>
        </section>

        <section
          v-if="isSSHResidencyEvent"
          class="ssh-residency-evidence"
          :data-category="sshResidencyEvidence?.category"
          aria-label="SSH 密钥与 PAM 驻留专项证据"
        >
          <div class="ssh-residency-head">
            <div>
              <span>SSH / PAM RESIDENCY · REDACTED IDENTITY</span>
              <h2>认证驻留机制证据</h2>
            </div>
            <span class="evidence-policy">原始凭据隔离</span>
          </div>
          <AsyncState
            :loading="sshResidencyLoading && !sshResidencyEvidence"
            :error="sshResidencyError"
            @retry="reloadSSHResidency"
          >
            <template v-if="sshResidencyEvidence">
              <div class="ssh-residency-trust-lane">
                <div class="ssh-residency-glyph" aria-hidden="true">
                  <i></i><span></span><b></b>
                </div>
                <div>
                  <span>RESIDENCY SURFACE</span>
                  <strong>{{ sshResidencyCategoryLabels[sshResidencyEvidence.category] }}</strong>
                  <code>{{ sshResidencyEvidence.category }}</code>
                </div>
                <div>
                  <span>ATTACK CLASS</span>
                  <strong>{{ sshResidencyAttackLabels[sshResidencyEvidence.attack_type] }}</strong>
                  <code>{{ sshResidencyEvidence.attack_type }}</code>
                </div>
                <div>
                  <span>FIXED RULE / ATT&amp;CK</span>
                  <strong>{{ sshResidencyRuleLabels[sshResidencyEvidence.rule] }}</strong>
                  <code
                    >{{ sshResidencyEvidence.rule }} · {{ sshResidencyEvidence.technique }}</code
                  >
                </div>
              </div>

              <div class="ssh-residency-artifact">
                <span>OBSERVED AUTH ARTIFACT / PLAIN TEXT</span>
                <code>{{ sshResidencyEvidence.file_path }}</code>
                <strong>{{
                  sshResidencyEvidence.category === 'pam' ? 'PAM STACK' : 'SSH KEY PATH'
                }}</strong>
              </div>

              <div class="ssh-residency-facts">
                <div v-if="sshResidencyEvidence.account">
                  <span>ACCOUNT</span>
                  <strong>{{ sshResidencyEvidence.account }}</strong>
                  <small>只显示账户标识，不读取 passwd/shadow 字段</small>
                </div>
                <div v-if="sshResidencyEvidence.uid !== undefined">
                  <span>UID</span>
                  <strong>{{ sshResidencyEvidence.uid }}</strong>
                  <small>仅适用于无登录系统账户规则</small>
                </div>
                <div v-if="sshResidencyEvidence.key_count !== undefined">
                  <span>REDACTED KEY COUNT</span>
                  <strong>{{ sshResidencyEvidence.key_count.toLocaleString('zh-CN') }}</strong>
                  <small>只计数；公钥 blob 与注释均不进入读面</small>
                </div>
                <div v-if="sshResidencyEvidence.mode">
                  <span>WRITABLE MODE</span>
                  <strong>{{ sshResidencyEvidence.mode }}</strong>
                  <small>文件或目录在采集时的权限位快照</small>
                </div>
                <div v-if="sshResidencyEvidence.key_type">
                  <span>NORMALIZED KEY TYPE</span>
                  <strong>{{ sshResidencyEvidence.key_type }}</strong>
                  <small>固定算法标识，不包含 key blob</small>
                </div>
                <div v-if="sshResidencyEvidence.fingerprint" class="ssh-residency-digest">
                  <span>OPENSSH SHA-256 IDENTITY</span>
                  <code>{{ sshResidencyEvidence.fingerprint }}</code>
                  <small>不可逆身份，用于同一密钥的本地关联</small>
                </div>
                <div v-if="sshResidencyEvidence.service">
                  <span>PAM SERVICE</span>
                  <strong>{{ sshResidencyEvidence.service }}</strong>
                  <small>仅服务文件名，不展示模块路径或参数</small>
                </div>
                <div v-if="sshResidencyEvidence.directive_fingerprint" class="ssh-residency-digest">
                  <span>DIRECTIVE SHA-256 IDENTITY</span>
                  <code>{{ sshResidencyEvidence.directive_fingerprint }}</code>
                  <small>隐藏指令的合成关联标识，不能还原配置正文</small>
                </div>
              </div>

              <div class="ssh-residency-safety-line">
                <span>PERIODIC RESIDENCY SIGNAL, NOT LIVE LOGIN PROOF</span>
                该事实来自十分钟级只读基线，只说明采集时观察到固定 SSH/PAM
                驻留特征；不证明密钥仍有效、登录已经发生或模块已成功执行。原始公钥、注释、forced-command、PAM
                模块路径与参数、消息和通用事件 JSON 均保持隔离；本页不提供删除密钥、停用账户、修改
                PAM、终止进程或自动处置动作。
              </div>
            </template>
          </AsyncState>
        </section>

        <section
          v-if="isCMSCoreIntegrityEvent"
          class="cms-core-evidence"
          :data-product="cmsCoreEvidence?.product"
          :data-truncated="cmsCoreEvidence?.truncated || undefined"
          aria-label="CMS 核心发行清单校验证据"
        >
          <div class="cms-core-head">
            <div>
              <span>LOCAL RELEASE ATTESTATION / DIGESTS SEALED</span>
              <h2>CMS 核心发行清单校验</h2>
            </div>
            <span class="evidence-policy">摘要与正文隔离</span>
          </div>
          <AsyncState
            :loading="cmsCoreLoading && !cmsCoreEvidence"
            :error="cmsCoreError"
            @retry="reloadCMSCore"
          >
            <template v-if="cmsCoreEvidence">
              <div class="cms-core-ledger">
                <div class="cms-core-seal" aria-hidden="true">
                  <strong>{{ cmsCoreEvidence.product === 'wordpress' ? 'WP' : 'EY' }}</strong>
                  <span>LOCAL</span>
                </div>
                <div>
                  <span>RELEASE SURFACE</span>
                  <strong>{{ cmsCoreProductLabels[cmsCoreEvidence.product] }}</strong>
                  <code>{{ cmsCoreEvidence.product }} / {{ cmsCoreEvidence.version }}</code>
                </div>
                <div>
                  <span>MANIFEST VERDICT</span>
                  <strong>{{ cmsCoreIssueLabels[cmsCoreEvidence.issue] }}</strong>
                  <code>{{ cmsCoreEvidence.issue }}</code>
                </div>
                <div>
                  <span>FIXED PRODUCER RULE</span>
                  <strong>{{ cmsCoreRuleLabels[cmsCoreEvidence.rule] }}</strong>
                  <code>{{ cmsCoreEvidence.rule }}</code>
                </div>
              </div>

              <div class="cms-core-artifact">
                <span>OBSERVED RELEASE ARTIFACT / PLAIN TEXT</span>
                <code>{{ cmsCoreEvidence.file_path }}</code>
                <strong>{{ cmsCoreEvidence.checksum_schema }}</strong>
              </div>

              <div class="cms-core-coverage" :class="{ cut: cmsCoreEvidence.truncated }">
                <div>
                  <span>ISSUE CENSUS STATUS</span>
                  <strong>{{
                    cmsCoreEvidence.truncated ? '结果已达 64 项上限' : '本次问题集合未截断'
                  }}</strong>
                </div>
                <p v-if="cmsCoreEvidence.truncated">
                  当前事件只是被返回的问题之一；本轮仍可能存在更多核心差异，不能把页面条数当成完整清单。
                </p>
                <p v-else>该状态只说明本轮 verifier 没有触发问题数量上限，不代表站点整体安全。</p>
              </div>

              <div class="cms-core-safety-line">
                <span>LOCAL MANIFEST COMPARISON, NOT A CLEAN-BILL PROOF</span>
                该事实只表示本地可信发行清单与一个发行面路径出现固定差异；预期/实际
                SHA-256、manifest 内容与路径、目标文件正文、消息和通用事件 JSON 均保持隔离。缺少
                manifest
                时不会产生此类事件，因此“没有事件”不能证明核心完整；本页也不提供打开、下载、恢复、覆盖、隔离、删除或自动修复动作。
              </div>
            </template>
          </AsyncState>
        </section>

        <section
          v-if="isWordPressIntegrityEvent"
          class="wordpress-integrity-evidence"
          :data-category="wordpressIntegrityEvidence?.category"
          :data-basis="wordpressIntegrityEvidence?.basis"
          aria-label="WordPress 站点结构证据"
        >
          <div class="wordpress-integrity-head">
            <div>
              <span>WORDPRESS STRUCTURE / SOURCE BYTES SEALED</span>
              <h2>WordPress 站点结构证据</h2>
            </div>
            <span class="wordpress-integrity-stamp">WP / READ ONLY</span>
          </div>
          <AsyncState
            :loading="wordpressIntegrityLoading && !wordpressIntegrityEvidence"
            :error="wordpressIntegrityError"
            @retry="reloadWordPressIntegrity"
          >
            <template v-if="wordpressIntegrityEvidence">
              <div class="wordpress-integrity-strip">
                <div>
                  <span>OBSERVATION SURFACE</span>
                  <strong>{{
                    wordpressIntegrityCategoryLabels[wordpressIntegrityEvidence.category]
                  }}</strong>
                  <code>{{ wordpressIntegrityEvidence.category }}</code>
                </div>
                <div>
                  <span>FIXED PRODUCER RULE</span>
                  <strong>{{
                    wordpressIntegrityRuleLabels[wordpressIntegrityEvidence.rule]
                  }}</strong>
                  <code>{{ wordpressIntegrityEvidence.rule }}</code>
                </div>
                <div>
                  <span>SECURITY CLASS</span>
                  <strong>{{
                    wordpressIntegrityAttackLabels[wordpressIntegrityEvidence.attack_type]
                  }}</strong>
                  <code>{{ wordpressIntegrityEvidence.attack_type }}</code>
                </div>
              </div>

              <div class="wordpress-integrity-paths">
                <div>
                  <span>SEALED SITE ROOT / PLAIN TEXT LOCATION</span>
                  <code>{{ wordpressIntegrityEvidence.site_root }}</code>
                </div>
                <div>
                  <span>OBSERVED ARTIFACT / PLAIN TEXT LOCATION</span>
                  <code>{{ wordpressIntegrityEvidence.artifact_path }}</code>
                </div>
              </div>

              <div class="wordpress-integrity-readout">
                <div>
                  <span>WORDPRESS VERSION AT OBSERVATION</span>
                  <strong>{{ wordpressIntegrityEvidence.wordpress_version || '未报告' }}</strong>
                </div>
                <div v-if="wordpressIntegrityEvidence.basis">
                  <span>UPLOADS CLASSIFICATION BASIS</span>
                  <strong>{{
                    wordpressIntegrityEvidence.basis === 'location'
                      ? '仅位置判定'
                      : '位置 + 固定内容分类信号'
                  }}</strong>
                  <code>{{ wordpressIntegrityEvidence.basis }}</code>
                </div>
                <p v-else>此固定 producer 规则没有可公开的判定基准枚举；页面不据此推断内容命中。</p>
              </div>

              <div class="wordpress-integrity-safety-line">
                <span>PERIODIC BOUNDED OBSERVATION, NOT A CURRENT FILE INVENTORY</span>
                该事实来自十分钟级、预算受限的站点结构只读观察，只说明采集时一个规范路径命中了固定
                WordPress producer
                规则；不代表完整或实时文件清单。PHP、配置、日志与插件源码字节，证据片段、凭据标记名称和值、消息、trace
                及通用事件 JSON 均保持封存；<code>location</code>
                只表示位置判定，不是内容命中证明。本页不提供打开、下载、隔离、删除、修复或停用插件动作。
              </div>
            </template>
          </AsyncState>
        </section>

        <section
          v-if="isEyouCMSIntegrityEvent"
          class="eyoucms-integrity-evidence"
          :data-category="eyouCMSIntegrityEvidence?.category"
          :data-rule="eyouCMSIntegrityEvidence?.rule"
          aria-label="EyouCMS 结构边界证据"
        >
          <div class="eyoucms-integrity-head">
            <div>
              <span>EYOUCMS / THINKPHP FRAMEWORK BOUNDARY</span>
              <h2>EyouCMS 结构边界证据</h2>
            </div>
            <span class="eyoucms-integrity-seal">EY / SOURCE SEALED</span>
          </div>
          <AsyncState
            :loading="eyouCMSIntegrityLoading && !eyouCMSIntegrityEvidence"
            :error="eyouCMSIntegrityError"
            @retry="reloadEyouCMSIntegrity"
          >
            <template v-if="eyouCMSIntegrityEvidence">
              <div class="eyoucms-boundary-map">
                <div class="eyoucms-map-node">
                  <span>01 / OBSERVATION ZONE</span>
                  <strong>{{
                    eyouCMSIntegrityCategoryLabels[eyouCMSIntegrityEvidence.category]
                  }}</strong>
                  <code>{{ eyouCMSIntegrityEvidence.category }}</code>
                </div>
                <div class="eyoucms-map-link" aria-hidden="true"><i></i></div>
                <div class="eyoucms-map-node">
                  <span>02 / FIXED PRODUCER RULE</span>
                  <strong>{{ eyouCMSIntegrityRuleLabels[eyouCMSIntegrityEvidence.rule] }}</strong>
                  <code>{{ eyouCMSIntegrityEvidence.rule }}</code>
                </div>
                <div class="eyoucms-map-link" aria-hidden="true"><i></i></div>
                <div class="eyoucms-map-node">
                  <span>03 / SECURITY CLASS</span>
                  <strong>{{
                    eyouCMSIntegrityAttackLabels[eyouCMSIntegrityEvidence.attack_type]
                  }}</strong>
                  <code>{{ eyouCMSIntegrityEvidence.attack_type }}</code>
                </div>
              </div>

              <div class="eyoucms-location-grid">
                <div>
                  <span>SITE ROOT / INERT PLAIN TEXT</span>
                  <code>{{ eyouCMSIntegrityEvidence.site_root }}</code>
                </div>
                <div>
                  <span>ARTIFACT / IN-SITE PLAIN TEXT</span>
                  <code>{{ eyouCMSIntegrityEvidence.artifact_path }}</code>
                </div>
                <div>
                  <span>EYOUCMS VERSION AT OBSERVATION</span>
                  <strong>{{ eyouCMSIntegrityEvidence.eyoucms_version || '未报告' }}</strong>
                </div>
              </div>

              <div class="eyoucms-verdict">
                <span>BOUNDARY VERDICT</span>
                <strong v-if="eyouCMSIntegrityEvidence.rule === 'ey_uploads_php'">
                  静态目录位置判定
                </strong>
                <strong v-else-if="eyouCMSIntegrityEvidence.rule === 'ey_debug_enabled'">
                  App Trace：{{ eyouCMSIntegrityEvidence.app_trace_enabled ? '启用' : '关闭' }}
                </strong>
                <strong v-else>固定规则命中；无 producer 补充元数据公开</strong>
                <p v-if="eyouCMSIntegrityEvidence.rule === 'ey_uploads_php'">
                  该结论只来自规范路径所在位置；页面不推断、复述或补写任何文件内容判据。
                </p>
                <p v-else-if="eyouCMSIntegrityEvidence.rule === 'ey_debug_enabled'">
                  <code>app_trace_enabled={{ eyouCMSIntegrityEvidence.app_trace_enabled }}</code>
                  仅复述该规则的布尔成功值，不公开配置源码或配置项取值文本。
                </p>
                <p v-else>
                  当前规则没有合同允许公开的内容判据或自由文本；页面只呈现固定联合与规范位置。
                </p>
              </div>

              <div class="eyoucms-integrity-safety-line">
                <span>10-MIN BOUNDED PERIODIC OBSERVATION · NOT LIVE OR COMPLETE</span>
                该事实不是实时监控，也不是完整站点文件清单。PHP、模板、配置、插件、runtime 与 SQL
                dump 字节，数据库凭据、口令哈希、证据、消息及通用 JSON
                均保持封存。本页不提供打开、下载、隔离、删除、修复或插件操作。
              </div>
            </template>
          </AsyncState>
        </section>

        <section
          v-if="isSecurityBaselineEvent"
          class="security-baseline-evidence"
          :data-category="securityBaselineEvidence?.category"
          :data-service="securityBaselineEvidence?.service"
          aria-label="主机安全基线校准台"
        >
          <div class="security-baseline-head">
            <div>
              <span>HOST BASELINE / CONFIG BYTES SEALED</span>
              <h2>主机安全基线校准台</h2>
            </div>
            <span class="security-baseline-seal">15 MIN / READ ONLY</span>
          </div>
          <AsyncState
            :loading="securityBaselineLoading && !securityBaselineEvidence"
            :error="securityBaselineError"
            @retry="reloadSecurityBaseline"
          >
            <template v-if="securityBaselineEvidence">
              <div class="security-baseline-gauges">
                <div>
                  <span>01 / INSPECTION PLANE</span>
                  <strong>{{
                    securityBaselineCategoryLabels[securityBaselineEvidence.category]
                  }}</strong>
                  <code>{{ securityBaselineEvidence.category }}</code>
                </div>
                <div>
                  <span>02 / FIXED SERVICE</span>
                  <strong>{{
                    securityBaselineServiceLabels[securityBaselineEvidence.service]
                  }}</strong>
                  <code>{{ securityBaselineEvidence.service }}</code>
                </div>
                <div>
                  <span>03 / PRODUCER RULE</span>
                  <strong>{{ securityBaselineRuleLabels[securityBaselineEvidence.rule] }}</strong>
                  <code>{{ securityBaselineEvidence.rule }}</code>
                </div>
              </div>

              <div class="security-baseline-target">
                <div>
                  <span>OBSERVED TARGET / INERT PLAIN TEXT</span>
                  <code>{{ securityBaselineEvidence.target_path }}</code>
                </div>
                <div class="security-baseline-mode">
                  <span>POSIX MODE AT OBSERVATION</span>
                  <strong>{{ securityBaselineEvidence.mode || '不适用' }}</strong>
                  <small v-if="securityBaselineEvidence.mode">仅权限规则公开固定四位八进制值</small>
                  <small v-else>配置规则不公开指令名、配置行或实际取值</small>
                </div>
              </div>

              <div class="security-baseline-safety-line">
                <span>PERIODIC CONFIGURATION / PERMISSION OBSERVATION ONLY</span>
                该事实来自约 15 分钟周期的主机配置与权限基线，只说明采集时固定 producer
                规则命中；不是 CVE
                或版本漏洞结论，不是在线弱口令探测、实时状态或修复完成证明。配置行与指令值、Redis
                requirepass、MySQL 凭据、authorized_keys、主机私钥、shadow
                字节与哈希、证据详情和通用 JSON
                均保持封存。本页不提供编辑、重启、修复、封禁或自动处置动作。
              </div>
            </template>
          </AsyncState>
        </section>

        <section
          v-if="isSiteIsolationEvent"
          class="site-isolation-evidence"
          :data-category="siteIsolationEvidence?.category"
          aria-label="站点隔离剖面图"
        >
          <div class="site-isolation-head">
            <div>
              <span>TENANT FAULT LINE / SOURCE BYTES SEALED</span>
              <h2>站点隔离剖面图</h2>
            </div>
            <span class="site-isolation-seal">15 MIN · READ ONLY</span>
          </div>
          <AsyncState
            :loading="siteIsolationLoading && !siteIsolationEvidence"
            :error="siteIsolationError"
            @retry="reloadSiteIsolation"
          >
            <template v-if="siteIsolationEvidence">
              <div class="site-isolation-topology">
                <div class="site-lane site-lane-origin">
                  <span>ORIGIN TENANT</span>
                  <strong>{{ siteIsolationEvidence.site_domain || '主机级范围' }}</strong>
                  <code>{{ siteIsolationEvidence.target_path || '无单一目标路径' }}</code>
                </div>
                <div class="site-fault-line" aria-hidden="true">
                  <i></i><b>BOUNDARY<br />BREACH</b><i></i>
                </div>
                <div class="site-lane site-lane-peer">
                  <span>PEER / BLAST RADIUS</span>
                  <strong>{{ siteIsolationEvidence.peer_site || '同身份站点集合' }}</strong>
                  <code v-if="siteIsolationEvidence.affected_site_count">
                    {{ siteIsolationEvidence.affected_site_count }} sites affected
                  </code>
                  <code v-else>对端位置与完整站点清单已封存</code>
                </div>
              </div>

              <div class="site-isolation-facts">
                <div>
                  <span>FAULT CLASS</span>
                  <strong>{{ siteIsolationCategoryLabels[siteIsolationEvidence.category] }}</strong>
                  <code>{{ siteIsolationEvidence.category }}</code>
                </div>
                <div>
                  <span>FIXED PRODUCER RULE</span>
                  <strong>{{ siteIsolationRuleLabels[siteIsolationEvidence.rule] }}</strong>
                  <code>{{ siteIsolationEvidence.rule }}</code>
                </div>
                <div>
                  <span>PROCESS IDENTITY / MODE</span>
                  <strong>{{ siteIsolationEvidence.system_user || '不适用' }}</strong>
                  <code>{{ siteIsolationEvidence.mode || 'mode sealed / not applicable' }}</code>
                </div>
              </div>

              <div class="site-isolation-safety-line">
                <span>PERIODIC TOPOLOGY &amp; PERMISSION POSTURE · NOT LIVE</span>
                该结论只表示约 15 分钟周期采集时的站点边界状态，不证明实时攻击、持续读写或修复结果。
                vhost 配置字节与路径、完整站点清单、软链解析目标、证据、消息、实体、trace 与通用
                JSON 均保持封存。本页不提供 chmod、chown、删软链、编辑
                vhost、隔离站点、重启或自动修复。
              </div>
            </template>
          </AsyncState>
        </section>

        <section
          v-if="isCMSDBAuditEvent"
          class="cms-db-audit-evidence"
          :data-classification="cmsDBAuditEvidence?.classification"
          :data-kind="cmsDBAuditEvidence?.kind"
          aria-label="CMS 数据库只读审计证据"
        >
          <div class="cms-db-audit-head">
            <div>
              <span>LOCAL SOCKET AUDIT / CREDENTIALS AIR-GAPPED</span>
              <h2>CMS 数据库只读审计</h2>
            </div>
            <span class="evidence-policy">显式启用 · 元数据限定</span>
          </div>
          <AsyncState
            :loading="cmsDBAuditLoading && !cmsDBAuditEvidence"
            :error="cmsDBAuditError"
            @retry="reloadCMSDBAudit"
          >
            <template v-if="cmsDBAuditEvidence">
              <div class="cms-db-audit-rail">
                <div class="cms-db-audit-seal" aria-hidden="true">
                  <strong>{{ cmsDBAuditEvidence.kind === 'account' ? 'USR' : 'PLG' }}</strong>
                  <span>READ ONLY</span>
                </div>
                <div>
                  <span>LOCAL AUDIT SURFACE</span>
                  <strong>{{ cmsDBAuditCMSLabels[cmsDBAuditEvidence.cms] }}</strong>
                  <code>{{ cmsDBAuditEvidence.cms }} / unix-socket</code>
                </div>
                <div>
                  <span>PRODUCER CLASSIFICATION</span>
                  <strong>
                    {{
                      cmsDBAuditEvidence.classification === 'unexpected'
                        ? '超出已配置期望集合'
                        : '只读清册观察'
                    }}
                  </strong>
                  <code>{{ cmsDBAuditEvidence.classification }}</code>
                </div>
                <div>
                  <span>OBSERVATION KIND</span>
                  <strong>
                    {{
                      cmsDBAuditEvidence.kind === 'account' ? '特权账号元数据' : '启用插件元数据'
                    }}
                  </strong>
                  <code>{{ cmsDBAuditEvidence.attack_type }}</code>
                </div>
              </div>

              <div class="cms-db-audit-subject">
                <div>
                  <span>SITE ROOT / PLAIN TEXT</span>
                  <code>{{ cmsDBAuditEvidence.site_root }}</code>
                </div>
                <div v-if="cmsDBAuditEvidence.kind === 'account'">
                  <span>PRIVILEGED ACCOUNT / PLAIN TEXT</span>
                  <strong>{{ cmsDBAuditEvidence.account }}</strong>
                  <small>{{ formatCMSDBAuditRole(cmsDBAuditEvidence.role) }}</small>
                </div>
                <div v-else>
                  <span>ACTIVE PLUGIN / RELATIVE PLAIN TEXT</span>
                  <code>{{ cmsDBAuditEvidence.plugin }}</code>
                  <small>只表示单站点 active_plugins 中的新观察项</small>
                </div>
              </div>

              <div class="cms-db-audit-state">
                <div v-if="cmsDBAuditEvidence.kind === 'account'">
                  <span>ACCOUNT STATUS AT OBSERVATION</span>
                  <strong>{{ cmsDBAuditEvidence.enabled ? '启用' : '停用' }}</strong>
                </div>
                <div>
                  <span>EXPECTED-SET MEMBERSHIP</span>
                  <strong>
                    {{ cmsDBAuditEvidence.matches_expected_set ? '匹配' : '未匹配 / 未配置' }}
                  </strong>
                </div>
                <p>
                  <code>false</code> 本身不等于异常：期望集合未配置时，正常 observed 事件也会返回
                  false；以 producer classification 为最终策略结论。
                </p>
              </div>

              <div class="cms-db-audit-safety-line">
                <span>NEW OBSERVATION, NOT A LIVE COMPLETE INVENTORY</span>
                该事实来自默认关闭、显式启用的本机 Unix socket
                周期只读审计，只表示新出现或发生变化的一项；不变项会去重，消失项不会产生 removed
                事件。数据库名、审计账号/口令、SQL、口令哈希、邮箱、手机号、session、原始
                meta/options
                值及完整期望集合均保持隔离；本页不提供禁用账号、重置密码、停用插件、数据库跳转或其它处置动作。
              </div>
            </template>
          </AsyncState>
        </section>

        <div class="dossier-grid">
          <section class="card facts-card">
            <div class="card-header">
              <span class="card-title">安全索引档案</span><span class="faint">不可变读取</span>
            </div>
            <dl>
              <div class="wide">
                <dt>标题</dt>
                <dd>{{ event.title }}</dd>
              </div>
              <div>
                <dt>事件类型</dt>
                <dd>
                  {{ typeLabels[event.type] }} / <code>{{ event.type }}</code>
                </dd>
              </div>
              <div>
                <dt>严重度与评分</dt>
                <dd>
                  <SeverityBadge :severity="event.severity" /> <code>{{ event.score }}/100</code>
                </dd>
              </div>
              <div class="wide">
                <dt>分区复合身份</dt>
                <dd>
                  <code>{{ event.id }} @ {{ event.created_at }}</code>
                </dd>
              </div>
              <div>
                <dt>父 Server</dt>
                <dd>{{ event.hostname }}</dd>
              </div>
              <div>
                <dt>归属 Site</dt>
                <dd>{{ event.site_domain || '未归属站点' }}</dd>
              </div>
            </dl>
          </section>

          <aside class="card boundary-card">
            <div class="boundary-label">EVIDENCE FIREWALL</div>
            <h2>正文保持隔离</h2>
            <p>此详情只读取数据库安全投影视图，不读取原始事件正文列。</p>
            <ul>
              <li>专项字段只经类型白名单开放，不下发通用 JSON</li>
              <li>不暴露 trace_key 与 Agent 序号</li>
              <li>账户名仅在专项固定白名单中开放；不提供原文下载、HTML 解释或自动链接</li>
            </ul>
            <RouterLink
              :to="{ name: 'events', query: { server_id: event.server_id } }"
              class="scope-link"
              >查看该 Server 事件 →</RouterLink
            >
            <RouterLink
              v-if="event.site_id"
              :to="{ name: 'events', query: { site_id: event.site_id } }"
              class="scope-link"
              >查看该 Site 事件 →</RouterLink
            >
          </aside>
        </div>
      </template>
    </AsyncState>
  </div>
</template>

<style scoped>
.dossier-kicker,
.boundary-label {
  color: var(--c-accent);
  font-family: var(--font-mono);
  font-size: var(--fs-xs);
  letter-spacing: 0.16em;
  margin: var(--sp-3) 0 var(--sp-2);
}
.event-hero {
  position: relative;
  display: grid;
  grid-template-columns: 1fr auto;
  gap: var(--sp-5);
  padding: var(--sp-5);
  margin-bottom: var(--sp-4);
  overflow: hidden;
  border: 1px solid var(--c-border-strong);
  background: linear-gradient(
    120deg,
    color-mix(in srgb, var(--c-accent) 11%, var(--c-surface-2)),
    var(--c-surface)
  );
}
.hero-index span {
  display: block;
  color: var(--c-text-faint);
  font: var(--fs-xs) var(--font-mono);
  letter-spacing: 0.14em;
}
.hero-index strong {
  display: block;
  margin: var(--sp-2) 0;
  font: 600 1.25rem var(--font-mono);
}
.hero-index time {
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
}
.hero-signal {
  display: flex;
  align-items: baseline;
  gap: var(--sp-3);
}
.hero-signal > strong {
  color: var(--c-high);
  font: 700 2.2rem var(--font-mono);
}
.hero-signal small {
  color: var(--c-text-faint);
}
.event-type {
  padding-left: var(--sp-3);
  border-left: 1px solid var(--c-border-strong);
  color: var(--c-text-muted);
}
.score-track {
  position: absolute;
  left: 0;
  right: 0;
  bottom: 0;
  height: 3px;
  background: var(--c-border);
}
.score-track span {
  display: block;
  height: 100%;
  background: linear-gradient(90deg, var(--c-accent), var(--c-high));
}
.lineage-map {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 70px minmax(0, 1fr) 70px minmax(0, 1fr);
  margin-bottom: var(--sp-5);
  border: 1px solid var(--c-border);
  background: var(--c-surface-1);
}
.lineage-node {
  min-width: 0;
  padding: var(--sp-4);
}
.lineage-node > span {
  display: block;
  color: var(--c-text-faint);
  font: var(--fs-xs) var(--font-mono);
  letter-spacing: 0.12em;
}
.lineage-node strong {
  display: block;
  margin: var(--sp-2) 0;
  overflow: hidden;
  text-overflow: ellipsis;
}
.lineage-node.current {
  background: color-mix(in srgb, var(--c-accent) 10%, var(--c-surface-2));
  border-left: 2px solid var(--c-accent);
}
.lineage-wire {
  display: grid;
  place-items: center;
  padding: var(--sp-3);
}
.lineage-wire span {
  position: relative;
  width: 100%;
  height: 1px;
  background: var(--c-border-strong);
}
.lineage-wire span::after {
  content: '';
  position: absolute;
  right: 0;
  top: -3px;
  width: 7px;
  height: 7px;
  border-top: 1px solid var(--c-accent);
  border-right: 1px solid var(--c-accent);
  transform: rotate(45deg);
}
.dossier-grid {
  display: grid;
  grid-template-columns: minmax(0, 2fr) minmax(280px, 0.85fr);
  gap: var(--sp-4);
}
.ssh-evidence {
  margin-bottom: var(--sp-5);
  border: 1px solid var(--c-border-strong);
  background:
    linear-gradient(135deg, color-mix(in srgb, var(--c-accent) 8%, transparent), transparent 52%),
    var(--c-surface-1);
}
.ssh-evidence.brute_force {
  border-color: color-mix(in srgb, var(--c-high) 55%, var(--c-border));
  background:
    linear-gradient(135deg, color-mix(in srgb, var(--c-high) 10%, transparent), transparent 52%),
    var(--c-surface-1);
}
.ssh-evidence-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
}
.ssh-evidence-head span {
  color: var(--c-accent);
  font: var(--fs-xs) var(--font-mono);
  letter-spacing: 0.14em;
}
.ssh-evidence-head h2 {
  margin: var(--sp-1) 0 0;
  font-size: 1rem;
}
.evidence-policy {
  padding: var(--sp-1) var(--sp-2);
  border: 1px solid var(--c-border-strong);
  letter-spacing: 0.08em !important;
}
.ssh-signal-grid {
  display: grid;
  grid-template-columns: 1.35fr repeat(3, minmax(0, 1fr));
}
.ssh-signal {
  min-width: 0;
  padding: var(--sp-4) var(--sp-5);
  border-left: 1px solid var(--c-border);
}
.ssh-signal:first-child {
  border-left: 0;
}
.ssh-signal > span {
  display: block;
  margin-bottom: var(--sp-2);
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
  letter-spacing: 0.08em;
}
.ssh-signal code,
.ssh-signal strong {
  font-size: 1rem;
  overflow-wrap: anywhere;
}
.ssh-signal.primary code {
  color: var(--c-accent);
  font-size: 1.15rem;
}
.ssh-signal.alert strong {
  color: var(--c-high);
  font: 700 1.5rem var(--font-mono);
}
.ssh-submethod {
  display: block;
  margin-top: var(--sp-1);
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.ssh-signal .ssh-submethod code {
  font-size: inherit;
}
.ssh-interpretation,
.ssh-safety-line {
  display: flex;
  align-items: baseline;
  gap: var(--sp-3);
  padding: var(--sp-3) var(--sp-5);
  border-top: 1px solid var(--c-border);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.65;
}
.ssh-safety-line span {
  flex: 0 0 auto;
  color: var(--c-text-faint);
  font: var(--fs-xs) var(--font-mono);
  letter-spacing: 0.1em;
}
.process-evidence {
  margin-bottom: var(--sp-5);
  overflow: hidden;
  border: 1px solid color-mix(in srgb, var(--c-high) 50%, var(--c-border));
  background:
    linear-gradient(118deg, color-mix(in srgb, var(--c-high) 9%, transparent), transparent 48%),
    var(--c-surface-1);
}
.process-evidence-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
}
.process-evidence-head > div > span,
.process-command-strip span,
.process-executable-row > span,
.process-safety-line > span {
  color: var(--c-accent);
  font: var(--fs-xs) var(--font-mono);
  letter-spacing: 0.13em;
}
.network-evidence {
  margin-bottom: var(--sp-5);
  overflow: hidden;
  border: 1px solid color-mix(in srgb, var(--c-accent) 58%, var(--c-border));
  background:
    linear-gradient(112deg, color-mix(in srgb, var(--c-accent) 9%, transparent), transparent 44%),
    var(--c-surface-1);
}
.network-evidence.listening_socket {
  border-color: color-mix(in srgb, var(--c-high) 55%, var(--c-border));
}
.network-evidence-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
}
.network-evidence-head > div > span,
.network-rule-strip span,
.network-safety-line > span,
.network-path > span {
  color: var(--c-accent);
  font: var(--fs-xs) var(--font-mono);
  letter-spacing: 0.13em;
}
.network-evidence-head h2 {
  margin: var(--sp-1) 0 0;
  font-size: 1rem;
}
.network-rule-strip {
  display: grid;
  grid-template-columns: minmax(180px, 0.65fr) minmax(180px, 0.75fr) minmax(260px, 1.4fr);
  align-items: center;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 74%, transparent);
}
.network-rule-strip > div {
  display: flex;
  flex-direction: column;
  gap: var(--sp-1);
}
.network-rule-strip > strong {
  color: var(--c-high);
}
.network-rule-strip > code {
  color: var(--c-text-muted);
  overflow-wrap: anywhere;
}
.connection-rail {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(150px, 0.45fr) minmax(0, 1fr);
  align-items: stretch;
  border-bottom: 1px solid var(--c-border);
}
.endpoint,
.connection-state {
  display: flex;
  min-width: 0;
  min-height: 116px;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
}
.endpoint > span,
.connection-state > span,
.network-process-grid span {
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
  letter-spacing: 0.08em;
}
.endpoint code {
  color: var(--c-accent);
  font-size: 1.05rem;
  overflow-wrap: anywhere;
}
.connection-state {
  position: relative;
  align-items: center;
  border-right: 1px solid var(--c-border);
  border-left: 1px solid var(--c-border);
  text-align: center;
}
.connection-state strong {
  font: 600 var(--fs-sm) var(--font-mono);
}
.connection-state i {
  width: 74%;
  height: 1px;
  background: var(--c-accent);
}
.connection-state i::after {
  content: '';
  display: block;
  width: 7px;
  height: 7px;
  margin: -3px 0 0 auto;
  border-top: 1px solid var(--c-accent);
  border-right: 1px solid var(--c-accent);
  transform: rotate(45deg);
}
.listening_socket .connection-state i::after {
  display: none;
}
.listener-endpoint strong {
  color: var(--c-text-muted);
}
.network-process-grid {
  display: grid;
  grid-template-columns: 0.8fr 0.6fr 0.7fr minmax(260px, 1.7fr);
}
.network-process-grid > div {
  display: flex;
  min-width: 0;
  flex-direction: column;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
  border-left: 1px solid var(--c-border);
}
.network-process-grid > div:first-child {
  border-left: 0;
}
.network-process-grid code,
.network-process-grid strong {
  overflow-wrap: anywhere;
}
.network-safety-line {
  display: flex;
  align-items: baseline;
  gap: var(--sp-3);
  padding: var(--sp-3) var(--sp-5);
  border-top: 1px solid var(--c-border);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.65;
}
.network-safety-line > span {
  flex: 0 0 auto;
  color: var(--c-text-faint);
}
.fim-evidence {
  position: relative;
  margin-bottom: var(--sp-5);
  overflow: hidden;
  border: 1px solid color-mix(in srgb, var(--c-accent) 62%, var(--c-border));
  background:
    linear-gradient(135deg, color-mix(in srgb, var(--c-accent) 8%, transparent), transparent 42%),
    repeating-linear-gradient(
      90deg,
      transparent 0,
      transparent 47px,
      color-mix(in srgb, var(--c-border) 32%, transparent) 48px
    ),
    var(--c-surface-1);
}
.fim-evidence.change {
  border-color: color-mix(in srgb, var(--c-high) 54%, var(--c-border));
}
.fim-evidence-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 84%, transparent);
}
.fim-evidence-head > div > span,
.fim-change-strip span,
.fim-path-row > span,
.fim-hash-ledger span,
.fim-safety-line > span,
.fim-baseline-seal > div:nth-child(2) > span {
  color: var(--c-accent);
  font: var(--fs-xs) var(--font-mono);
  letter-spacing: 0.13em;
}
.fim-evidence-head h2 {
  margin: var(--sp-1) 0 0;
  font-size: 1rem;
}
.fim-baseline-seal {
  display: grid;
  grid-template-columns: 112px minmax(190px, 0.6fr) minmax(280px, 1.4fr);
  align-items: center;
  gap: var(--sp-5);
  min-height: 178px;
  padding: var(--sp-5);
}
.baseline-mark {
  position: relative;
  width: 84px;
  height: 84px;
  border: 1px solid var(--c-accent);
  transform: rotate(45deg);
}
.baseline-mark::before,
.baseline-mark::after,
.baseline-mark span,
.baseline-mark i {
  position: absolute;
  content: '';
  background: var(--c-accent);
}
.baseline-mark::before {
  inset: 50% 12px auto;
  height: 1px;
}
.baseline-mark::after {
  inset: 12px auto 12px 50%;
  width: 1px;
}
.baseline-mark span {
  inset: 24px;
  border: 1px solid var(--c-accent);
  background: transparent;
}
.baseline-mark i {
  inset: 50% auto auto 50%;
  width: 8px;
  height: 8px;
  transform: translate(-50%, -50%);
}
.fim-baseline-seal strong {
  display: block;
  margin: var(--sp-2) 0;
  color: var(--c-accent);
  font: 700 2.35rem var(--font-mono);
}
.fim-baseline-seal small,
.fim-baseline-seal p {
  color: var(--c-text-muted);
}
.fim-baseline-seal p {
  margin: 0;
  padding-left: var(--sp-5);
  border-left: 1px solid var(--c-border-strong);
  line-height: 1.8;
}
.fim-change-strip {
  display: grid;
  grid-template-columns: minmax(180px, 0.7fr) minmax(180px, 0.8fr) minmax(220px, 1fr);
  align-items: center;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 70%, transparent);
}
.fim-change-strip > div:first-child {
  display: flex;
  flex-direction: column;
  gap: var(--sp-1);
}
.fim-change-strip > strong {
  color: var(--c-text-muted);
  text-align: right;
}
.fim-flags {
  display: flex;
  flex-wrap: wrap;
  gap: var(--sp-2);
}
.fim-flag {
  padding: var(--sp-1) var(--sp-2);
  border: 1px solid var(--c-border-strong);
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.fim-flag.sensitive {
  border-color: color-mix(in srgb, var(--c-high) 60%, var(--c-border));
  color: var(--c-high);
}
.fim-flag.skipped {
  border-style: dashed;
}
.fim-flag.setid {
  border-color: color-mix(in srgb, var(--c-critical) 64%, var(--c-border));
  color: var(--c-critical);
}
.fim-note-row {
  display: flex;
  align-items: baseline;
  gap: var(--sp-3);
  padding: var(--sp-3) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.7;
}
.fim-note-row > span {
  flex: none;
  color: var(--c-text-faint);
  font: var(--fs-xs) var(--font-mono);
  letter-spacing: 0.13em;
}
.fim-note-row.setid {
  background: var(--c-critical-soft);
}
.fim-note-row.setid > span {
  color: var(--c-critical);
}
.fim-path-row {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr);
  align-items: center;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
}
.fim-path-row code,
.fim-hash-ledger code {
  overflow-wrap: anywhere;
}
.fim-metadata-grid {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  border-bottom: 1px solid var(--c-border);
}
.fim-metadata-grid > div {
  display: flex;
  min-width: 0;
  min-height: 102px;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-2);
  padding: var(--sp-4);
  border-left: 1px solid var(--c-border);
}
.fim-metadata-grid > div:first-child {
  border-left: 0;
}
.fim-metadata-grid span {
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
  letter-spacing: 0.08em;
}
.fim-metadata-grid code,
.fim-metadata-grid strong,
.fim-metadata-grid small {
  overflow-wrap: anywhere;
}
.fim-metadata-grid small {
  color: var(--c-text-muted);
}
.fim-hash-ledger {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
}
.fim-hash-ledger > div {
  display: flex;
  min-width: 0;
  flex-direction: column;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
  border-left: 1px solid var(--c-border);
}
.fim-hash-ledger > div:first-child {
  border-left: 0;
}
.fim-safety-line {
  display: flex;
  align-items: baseline;
  gap: var(--sp-3);
  padding: var(--sp-3) var(--sp-5);
  border-top: 1px solid var(--c-border);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.65;
}
.fim-safety-line > span {
  flex: 0 0 auto;
  color: var(--c-text-faint);
}
.honeypot-evidence {
  position: relative;
  margin-bottom: var(--sp-5);
  overflow: hidden;
  border: 1px solid color-mix(in srgb, var(--c-high) 58%, var(--c-border));
  background:
    linear-gradient(115deg, color-mix(in srgb, var(--c-high) 9%, transparent), transparent 38%),
    repeating-linear-gradient(
      -45deg,
      transparent 0,
      transparent 13px,
      color-mix(in srgb, var(--c-border) 20%, transparent) 14px
    ),
    var(--c-surface-1);
}
.honeypot-evidence.modified,
.honeypot-evidence.deleted {
  border-color: color-mix(in srgb, var(--c-critical) 72%, var(--c-border));
}
.honeypot-evidence.visibility_degraded {
  border-style: dashed;
}
.honeypot-evidence.capacity_exceeded {
  border-style: dashed;
}
.honeypot-evidence-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 88%, transparent);
}
.honeypot-evidence-head > div > span,
.honeypot-baseline > div:nth-child(2) > span,
.honeypot-visibility span,
.honeypot-tripwire-strip span,
.honeypot-path-row > span,
.honeypot-safety-line > span {
  color: var(--c-high);
  font: var(--fs-xs) var(--font-mono);
  letter-spacing: 0.13em;
}
.honeypot-evidence-head h2 {
  margin: var(--sp-1) 0 0;
  font-size: 1rem;
}
.honeypot-baseline {
  display: grid;
  grid-template-columns: 112px minmax(200px, 0.7fr) minmax(280px, 1.3fr);
  align-items: center;
  gap: var(--sp-5);
  min-height: 178px;
  padding: var(--sp-5);
}
.trap-glyph {
  position: relative;
  width: 92px;
  height: 92px;
  border: 1px solid var(--c-high);
  border-radius: 50%;
  box-shadow: inset 0 0 0 10px color-mix(in srgb, var(--c-high) 5%, transparent);
}
.trap-glyph::before,
.trap-glyph::after,
.trap-glyph i,
.trap-glyph span {
  position: absolute;
  content: '';
}
.trap-glyph::before {
  inset: 14px 45px;
  border-left: 1px solid var(--c-high);
}
.trap-glyph::after {
  inset: 45px 14px;
  border-top: 1px solid var(--c-high);
}
.trap-glyph i {
  inset: 28px;
  transform: rotate(45deg);
  border: 1px solid var(--c-high);
}
.trap-glyph span {
  inset: 40px;
  background: var(--c-high);
}
.honeypot-baseline strong,
.honeypot-visibility strong {
  display: block;
  margin: var(--sp-2) 0;
  color: var(--c-high);
  font: 700 2.35rem var(--font-mono);
}
.honeypot-baseline small,
.honeypot-baseline p,
.honeypot-visibility small,
.honeypot-visibility p {
  color: var(--c-text-muted);
}
.honeypot-baseline p {
  margin: 0;
  padding-left: var(--sp-5);
  border-left: 1px solid var(--c-border-strong);
  line-height: 1.8;
}
.honeypot-visibility {
  display: grid;
  grid-template-columns: repeat(2, minmax(180px, 0.65fr)) minmax(280px, 1fr);
  align-items: stretch;
}
.honeypot-visibility > div,
.honeypot-visibility > p {
  margin: 0;
  padding: var(--sp-5);
  border-left: 1px solid var(--c-border);
}
.honeypot-visibility > div:first-child {
  border-left: 0;
}
.honeypot-visibility > p {
  display: flex;
  align-items: center;
  line-height: 1.8;
}
.honeypot-tripwire-strip {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 72%, transparent);
}
.honeypot-tripwire-strip > div {
  display: flex;
  min-width: 0;
  flex-direction: column;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
  border-left: 1px solid var(--c-border);
}
.honeypot-tripwire-strip > div:first-child {
  border-left: 0;
}
.honeypot-tripwire-strip code,
.honeypot-tripwire-strip strong {
  overflow-wrap: anywhere;
}
.honeypot-path-row {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr);
  align-items: center;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
}
.honeypot-path-row code {
  overflow-wrap: anywhere;
}
.honeypot-delta-grid {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  border-bottom: 1px solid var(--c-border);
}
.honeypot-delta-grid.two {
  grid-template-columns: repeat(2, minmax(0, 1fr));
}
.honeypot-delta-grid > div {
  display: flex;
  min-width: 0;
  min-height: 96px;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
  border-left: 1px solid var(--c-border);
}
.honeypot-delta-grid > div:first-child {
  border-left: 0;
}
.honeypot-delta-grid span {
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
  letter-spacing: 0.08em;
}
.honeypot-delta-grid code,
.honeypot-delta-grid strong {
  overflow-wrap: anywhere;
}
.honeypot-safety-line {
  display: flex;
  align-items: baseline;
  gap: var(--sp-3);
  padding: var(--sp-3) var(--sp-5);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.65;
}
.honeypot-safety-line > span {
  flex: 0 0 auto;
}
.webshell-evidence {
  --webshell-ink: color-mix(in srgb, var(--c-critical) 72%, var(--c-high));
  position: relative;
  margin-bottom: var(--sp-5);
  overflow: hidden;
  border: 1px solid color-mix(in srgb, var(--webshell-ink) 62%, var(--c-border));
  background:
    linear-gradient(
      90deg,
      color-mix(in srgb, var(--webshell-ink) 7%, transparent),
      transparent 42%
    ),
    repeating-linear-gradient(
      90deg,
      transparent 0,
      transparent 79px,
      color-mix(in srgb, var(--c-border) 26%, transparent) 80px
    ),
    var(--c-surface-1);
}
.webshell-evidence.obfuscation_only {
  --webshell-ink: var(--c-high);
  border-style: dashed;
}
.webshell-evidence-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 90%, transparent);
}
.webshell-evidence-head > div > span,
.webshell-verdict-rail span,
.webshell-path-row > span,
.webshell-analysis-grid > div > span,
.webshell-safety-line > span {
  color: var(--webshell-ink);
  font: var(--fs-xs) var(--font-mono);
  letter-spacing: 0.13em;
}
.webshell-evidence-head h2 {
  margin: var(--sp-1) 0 0;
  font-size: 1rem;
}
.webshell-verdict-rail {
  display: grid;
  grid-template-columns: 88px minmax(220px, 1.3fr) repeat(2, minmax(150px, 0.7fr));
  align-items: stretch;
  border-bottom: 1px solid var(--c-border);
}
.webshell-verdict-rail > div:not(.webshell-verdict-mark) {
  display: flex;
  min-width: 0;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-2);
  min-height: 132px;
  padding: var(--sp-4) var(--sp-5);
  border-left: 1px solid var(--c-border);
}
.webshell-verdict-rail strong {
  overflow-wrap: anywhere;
  font-size: 1.25rem;
}
.webshell-verdict-rail small {
  color: var(--c-text-muted);
}
.webshell-verdict-mark {
  position: relative;
  min-height: 132px;
}
.webshell-verdict-mark::before,
.webshell-verdict-mark::after,
.webshell-verdict-mark i,
.webshell-verdict-mark span {
  position: absolute;
  content: '';
}
.webshell-verdict-mark::before {
  inset: 28px;
  transform: rotate(45deg);
  border: 1px solid var(--webshell-ink);
}
.webshell-verdict-mark::after {
  inset: 43px;
  border: 1px solid color-mix(in srgb, var(--webshell-ink) 70%, transparent);
  border-radius: 50%;
}
.webshell-verdict-mark i {
  top: 65px;
  right: 13px;
  left: 13px;
  border-top: 1px solid var(--webshell-ink);
}
.webshell-verdict-mark span {
  top: 18px;
  bottom: 18px;
  left: 43px;
  border-left: 1px solid var(--webshell-ink);
}
.webshell-counter strong {
  color: var(--webshell-ink);
  font: 700 1.8rem var(--font-mono);
}
.webshell-path-row {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr);
  align-items: center;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
}
.webshell-path-row code {
  overflow-wrap: anywhere;
}
.webshell-analysis-grid {
  display: grid;
  grid-template-columns: minmax(150px, 0.45fr) minmax(150px, 0.45fr) minmax(300px, 1.5fr);
  border-bottom: 1px solid var(--c-border);
}
.webshell-analysis-grid > div {
  display: flex;
  min-width: 0;
  min-height: 112px;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-3);
  padding: var(--sp-4) var(--sp-5);
  border-left: 1px solid var(--c-border);
}
.webshell-analysis-grid > div:first-child {
  border-left: 0;
}
.rule-ledger {
  display: flex;
  flex-wrap: wrap;
  gap: var(--sp-2);
}
.rule-ledger code {
  padding: 0.28rem 0.5rem;
  border: 1px solid color-mix(in srgb, var(--webshell-ink) 44%, var(--c-border));
  background: color-mix(in srgb, var(--webshell-ink) 7%, transparent);
  color: var(--c-text);
  font-size: var(--fs-xs);
}
.rule-ledger code.ast {
  border-style: dashed;
  border-color: var(--webshell-ink);
}
.ast-rule-notes {
  display: grid;
  gap: var(--sp-1);
  margin: 0;
  padding: 0;
  list-style: none;
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.ast-rule-notes li {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: var(--sp-2);
}
.ast-rule-notes code {
  color: var(--c-text);
}
.ast-rule-notes .ast-rule-scope {
  color: var(--c-text-faint);
}
.webshell-safety-line {
  display: flex;
  align-items: baseline;
  gap: var(--sp-3);
  padding: var(--sp-3) var(--sp-5);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.65;
}
.webshell-safety-line > span {
  flex: 0 0 auto;
}
.weblog-evidence {
  --weblog-ink: var(--c-high);
  margin-bottom: var(--sp-5);
  overflow: hidden;
  border: 1px solid color-mix(in srgb, var(--weblog-ink) 58%, var(--c-border));
  background:
    linear-gradient(90deg, color-mix(in srgb, var(--weblog-ink) 7%, transparent), transparent 46%),
    repeating-linear-gradient(
      0deg,
      transparent 0,
      transparent 31px,
      color-mix(in srgb, var(--c-border) 18%, transparent) 32px
    ),
    var(--c-surface-1);
}
.weblog-evidence[data-attack='rce'] {
  --weblog-ink: var(--c-critical);
}
.weblog-evidence[data-attack='scan'] {
  --weblog-ink: var(--c-accent);
  border-style: dashed;
}
.weblog-evidence-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 92%, transparent);
}
.weblog-evidence-head > div > span,
.weblog-signal-line span,
.weblog-match-ledger span,
.weblog-safety-line > span {
  color: var(--weblog-ink);
  font: var(--fs-xs) var(--font-mono);
  letter-spacing: 0.13em;
}
.weblog-evidence-head h2 {
  margin: var(--sp-1) 0 0;
  font-size: 1rem;
}
.weblog-signal-line {
  display: grid;
  grid-template-columns: minmax(180px, 1fr) minmax(230px, 1.35fr) repeat(3, minmax(110px, 0.65fr));
  border-bottom: 1px solid var(--c-border);
}
.weblog-signal-line > div {
  display: flex;
  min-width: 0;
  min-height: 116px;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
  border-left: 1px solid var(--c-border);
}
.weblog-signal-line > div:first-child {
  border-left: 0;
}
.weblog-signal-line strong,
.weblog-signal-line code {
  overflow-wrap: anywhere;
  font-size: 1.08rem;
}
.weblog-origin code {
  color: var(--weblog-ink);
  font-size: 1.18rem;
}
.weblog-origin.non-ip strong {
  color: var(--c-text-muted);
}
.weblog-origin.non-ip small {
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
  line-height: 1.6;
}
.weblog-verdict strong {
  font-size: 1.16rem;
}
.weblog-verdict code {
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.weblog-match-ledger {
  display: grid;
  grid-template-columns: minmax(0, 1.55fr) minmax(220px, 0.45fr);
  border-bottom: 1px solid var(--c-border);
}
.weblog-match-ledger > div {
  display: flex;
  min-width: 0;
  min-height: 104px;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-3);
  padding: var(--sp-4) var(--sp-5);
  border-left: 1px solid var(--c-border);
}
.weblog-match-ledger > div:first-child {
  border-left: 0;
}
.weblog-match-list {
  display: flex;
  flex-wrap: wrap;
  gap: var(--sp-2);
}
.weblog-match-list code {
  padding: 0.3rem 0.55rem;
  border: 1px solid color-mix(in srgb, var(--weblog-ink) 44%, var(--c-border));
  background: color-mix(in srgb, var(--weblog-ink) 7%, transparent);
  color: var(--c-text);
  font-size: var(--fs-xs);
}
.weblog-safety-line {
  display: flex;
  align-items: baseline;
  gap: var(--sp-3);
  padding: var(--sp-3) var(--sp-5);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.65;
}
.weblog-safety-line > span {
  flex: 0 0 auto;
}
.persistence-evidence {
  --persist-ink: color-mix(in srgb, var(--c-critical) 68%, var(--c-accent));
  margin-bottom: var(--sp-5);
  overflow: hidden;
  border: 1px solid color-mix(in srgb, var(--persist-ink) 60%, var(--c-border));
  background:
    linear-gradient(
      135deg,
      color-mix(in srgb, var(--persist-ink) 8%, transparent),
      transparent 38%
    ),
    repeating-linear-gradient(
      90deg,
      transparent 0,
      transparent 63px,
      color-mix(in srgb, var(--c-border) 20%, transparent) 64px
    ),
    var(--c-surface-1);
}
.persistence-evidence[data-category='account'] {
  --persist-ink: var(--c-critical);
}
.persistence-evidence[data-category='preload'] {
  --persist-ink: var(--c-high);
}
.persistence-evidence-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 92%, transparent);
}
.persistence-evidence-head > div > span,
.persistence-mechanism-rail span,
.persistence-artifact-row > span,
.persistence-fact-strip span,
.persistence-safety-line > span {
  color: var(--persist-ink);
  font: var(--fs-xs) var(--font-mono);
  letter-spacing: 0.13em;
}
.persistence-evidence-head h2 {
  margin: var(--sp-1) 0 0;
  font-size: 1rem;
}
.persistence-mechanism-rail {
  display: grid;
  grid-template-columns: 104px repeat(3, minmax(0, 1fr));
  border-bottom: 1px solid var(--c-border);
}
.persistence-mechanism-rail > div:not(.persistence-glyph) {
  display: flex;
  min-width: 0;
  min-height: 128px;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
  border-left: 1px solid var(--c-border);
}
.persistence-mechanism-rail strong {
  overflow-wrap: anywhere;
  font-size: 1.08rem;
}
.persistence-mechanism-rail code {
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.persistence-glyph {
  position: relative;
  min-height: 128px;
}
.persistence-glyph::before,
.persistence-glyph::after,
.persistence-glyph i,
.persistence-glyph span,
.persistence-glyph b {
  position: absolute;
  content: '';
}
.persistence-glyph::before {
  top: 22px;
  bottom: 22px;
  left: 50%;
  border-left: 1px solid var(--persist-ink);
}
.persistence-glyph::after {
  top: 32px;
  right: 24px;
  left: 24px;
  height: 62px;
  border: 1px solid color-mix(in srgb, var(--persist-ink) 70%, transparent);
  transform: rotate(45deg);
}
.persistence-glyph i,
.persistence-glyph span,
.persistence-glyph b {
  left: calc(50% - 4px);
  width: 9px;
  height: 9px;
  border: 1px solid var(--persist-ink);
  border-radius: 50%;
  background: var(--c-surface-1);
}
.persistence-glyph i {
  top: 18px;
}
.persistence-glyph span {
  top: 59px;
}
.persistence-glyph b {
  bottom: 18px;
}
.persistence-artifact-row {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) auto;
  align-items: center;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 68%, transparent);
}
.persistence-artifact-row code {
  overflow-wrap: anywhere;
}
.persistence-artifact-row strong {
  color: var(--persist-ink);
  font: 700 var(--fs-sm) var(--font-mono);
}
.persistence-fact-strip {
  border-bottom: 1px solid var(--c-border);
}
.persistence-fact-strip > div {
  display: grid;
  grid-template-columns: minmax(170px, 0.45fr) minmax(220px, 1fr) minmax(300px, 1.4fr);
  align-items: center;
  gap: var(--sp-4);
  min-height: 104px;
  padding: var(--sp-4) var(--sp-5);
}
.persistence-fact-strip strong {
  overflow-wrap: anywhere;
  color: var(--c-text);
  font-size: 1.08rem;
}
.persistence-fact-strip small {
  color: var(--c-text-muted);
  line-height: 1.6;
}
.persistence-signal strong {
  font-family: var(--font-mono);
  font-size: var(--fs-sm);
}
.persistence-safety-line {
  display: flex;
  align-items: baseline;
  gap: var(--sp-3);
  padding: var(--sp-3) var(--sp-5);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.65;
}
.persistence-safety-line > span {
  flex: 0 0 auto;
}
.ssh-residency-evidence {
  --residency-ink: var(--c-accent);
  margin-bottom: var(--sp-5);
  overflow: hidden;
  border: 1px solid color-mix(in srgb, var(--residency-ink) 58%, var(--c-border));
  background:
    linear-gradient(
      108deg,
      color-mix(in srgb, var(--residency-ink) 9%, transparent),
      transparent 42%
    ),
    repeating-linear-gradient(
      0deg,
      transparent 0,
      transparent 31px,
      color-mix(in srgb, var(--c-border) 18%, transparent) 32px
    ),
    var(--c-surface-1);
}
.ssh-residency-evidence[data-category='pam'] {
  --residency-ink: var(--c-high);
}
.ssh-residency-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 92%, transparent);
}
.ssh-residency-head > div > span,
.ssh-residency-trust-lane span,
.ssh-residency-artifact > span,
.ssh-residency-facts span,
.ssh-residency-safety-line > span {
  color: var(--residency-ink);
  font: var(--fs-xs) var(--font-mono);
  letter-spacing: 0.13em;
}
.ssh-residency-head h2 {
  margin: var(--sp-1) 0 0;
  font-size: 1rem;
}
.ssh-residency-trust-lane {
  display: grid;
  grid-template-columns: 104px repeat(3, minmax(0, 1fr));
  border-bottom: 1px solid var(--c-border);
}
.ssh-residency-trust-lane > div:not(.ssh-residency-glyph) {
  display: flex;
  min-width: 0;
  min-height: 128px;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
  border-left: 1px solid var(--c-border);
}
.ssh-residency-trust-lane strong {
  overflow-wrap: anywhere;
  font-size: 1.05rem;
}
.ssh-residency-trust-lane code {
  overflow-wrap: anywhere;
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.ssh-residency-glyph {
  position: relative;
  min-height: 128px;
}
.ssh-residency-glyph::before,
.ssh-residency-glyph::after,
.ssh-residency-glyph i,
.ssh-residency-glyph span,
.ssh-residency-glyph b {
  position: absolute;
  content: '';
}
.ssh-residency-glyph::before {
  top: 28px;
  left: 31px;
  width: 40px;
  height: 40px;
  border: 1px solid var(--residency-ink);
  border-radius: 50%;
  box-shadow: inset 0 0 0 9px color-mix(in srgb, var(--residency-ink) 12%, transparent);
}
.ssh-residency-glyph::after {
  top: 67px;
  left: 51px;
  width: 1px;
  height: 40px;
  background: var(--residency-ink);
}
.ssh-residency-glyph i,
.ssh-residency-glyph span,
.ssh-residency-glyph b {
  left: 51px;
  width: 22px;
  height: 1px;
  background: var(--residency-ink);
}
.ssh-residency-glyph i {
  top: 86px;
}
.ssh-residency-glyph span {
  top: 97px;
  width: 14px;
}
.ssh-residency-glyph b {
  top: 108px;
  width: 8px;
}
.ssh-residency-evidence[data-category='pam'] .ssh-residency-glyph::before {
  border-radius: 2px;
  transform: rotate(45deg);
}
.ssh-residency-artifact {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) auto;
  align-items: center;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 70%, transparent);
}
.ssh-residency-artifact code,
.ssh-residency-digest code {
  overflow-wrap: anywhere;
}
.ssh-residency-artifact strong {
  color: var(--residency-ink);
  font: 700 var(--fs-sm) var(--font-mono);
}
.ssh-residency-facts {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  border-bottom: 1px solid var(--c-border);
}
.ssh-residency-facts > div {
  display: flex;
  min-width: 0;
  min-height: 126px;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
  border-right: 1px solid var(--c-border);
}
.ssh-residency-facts strong,
.ssh-residency-facts code {
  overflow-wrap: anywhere;
  color: var(--c-text);
  font-size: 1rem;
}
.ssh-residency-facts small {
  color: var(--c-text-muted);
  line-height: 1.55;
}
.ssh-residency-digest {
  grid-column: span 2;
}
.ssh-residency-digest code {
  color: var(--residency-ink);
  font-size: var(--fs-sm);
}
.ssh-residency-safety-line {
  display: flex;
  align-items: baseline;
  gap: var(--sp-3);
  padding: var(--sp-3) var(--sp-5);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.65;
}
.ssh-residency-safety-line > span {
  flex: 0 0 auto;
}
.cms-core-evidence {
  --cms-core-ink: var(--c-accent);
  margin-bottom: var(--sp-5);
  overflow: hidden;
  border: 1px solid color-mix(in srgb, var(--cms-core-ink) 58%, var(--c-border));
  background:
    linear-gradient(
        90deg,
        color-mix(in srgb, var(--cms-core-ink) 5%, transparent) 1px,
        transparent 1px
      )
      0 0 / 32px 32px,
    var(--c-surface-1);
  box-shadow: inset 4px 0 0 var(--cms-core-ink);
}
.cms-core-evidence[data-product='eyoucms'] {
  --cms-core-ink: var(--c-high);
}
.cms-core-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 94%, transparent);
}
.cms-core-head > div > span,
.cms-core-ledger span,
.cms-core-artifact > span,
.cms-core-coverage span,
.cms-core-safety-line > span {
  color: var(--cms-core-ink);
  font: var(--fs-xs) var(--font-mono);
  letter-spacing: 0.13em;
}
.cms-core-head h2 {
  margin: var(--sp-1) 0 0;
  font-size: 1rem;
}
.cms-core-ledger {
  display: grid;
  grid-template-columns: 112px repeat(3, minmax(0, 1fr));
  border-bottom: 1px solid var(--c-border);
}
.cms-core-ledger > div:not(.cms-core-seal) {
  display: flex;
  min-width: 0;
  min-height: 132px;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
  border-left: 1px solid var(--c-border);
}
.cms-core-ledger strong,
.cms-core-ledger code {
  overflow-wrap: anywhere;
}
.cms-core-ledger strong {
  font-size: 1.05rem;
}
.cms-core-ledger code {
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.cms-core-seal {
  display: grid;
  align-content: center;
  justify-items: center;
  min-height: 132px;
  background: color-mix(in srgb, var(--cms-core-ink) 8%, transparent);
}
.cms-core-seal::before,
.cms-core-seal::after {
  width: 54px;
  height: 1px;
  background: var(--cms-core-ink);
  content: '';
}
.cms-core-seal strong {
  padding: var(--sp-2) 0 var(--sp-1);
  color: var(--cms-core-ink);
  font: 800 1.45rem var(--font-mono);
  letter-spacing: 0.08em;
}
.cms-core-seal span {
  padding-bottom: var(--sp-2);
  font-size: 0.58rem;
}
.cms-core-artifact {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) auto;
  align-items: center;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 72%, transparent);
}
.cms-core-artifact code,
.cms-core-artifact strong {
  overflow-wrap: anywhere;
}
.cms-core-artifact strong {
  color: var(--cms-core-ink);
  font: 700 var(--fs-xs) var(--font-mono);
}
.cms-core-coverage {
  display: grid;
  grid-template-columns: minmax(210px, 0.42fr) 1fr;
  gap: var(--sp-5);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
}
.cms-core-coverage > div {
  display: flex;
  flex-direction: column;
  gap: var(--sp-2);
}
.cms-core-coverage p {
  margin: 0;
  color: var(--c-text-muted);
  line-height: 1.65;
}
.cms-core-coverage.cut {
  border-left: 4px solid var(--c-high);
  background: color-mix(in srgb, var(--c-high) 7%, transparent);
}
.cms-core-coverage.cut span,
.cms-core-coverage.cut strong {
  color: var(--c-high);
}
.cms-core-safety-line {
  display: flex;
  align-items: baseline;
  gap: var(--sp-3);
  padding: var(--sp-4) var(--sp-5);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.65;
}
.cms-core-safety-line > span {
  flex: 0 0 auto;
}
.wordpress-integrity-evidence {
  --wp-ink: #ffb23f;
  margin-bottom: var(--sp-5);
  overflow: hidden;
  border: 1px solid color-mix(in srgb, var(--wp-ink) 62%, var(--c-border));
  background:
    repeating-linear-gradient(
      135deg,
      color-mix(in srgb, var(--wp-ink) 5%, transparent) 0,
      color-mix(in srgb, var(--wp-ink) 5%, transparent) 1px,
      transparent 1px,
      transparent 14px
    ),
    var(--c-surface-1);
  box-shadow: inset 5px 0 0 var(--wp-ink);
}
.wordpress-integrity-evidence[data-category='content'] {
  --wp-ink: #ff7a4f;
}
.wordpress-integrity-evidence[data-category='extension'] {
  --wp-ink: #d69cff;
}
.wordpress-integrity-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 96%, transparent);
}
.wordpress-integrity-head > div > span,
.wordpress-integrity-strip span,
.wordpress-integrity-paths span,
.wordpress-integrity-readout span,
.wordpress-integrity-safety-line > span {
  color: var(--wp-ink);
  font: var(--fs-xs) var(--font-mono);
  letter-spacing: 0.13em;
}
.wordpress-integrity-head h2 {
  margin: var(--sp-1) 0 0;
  font-size: 1rem;
}
.wordpress-integrity-stamp {
  padding: 0.42rem 0.66rem;
  border: 1px solid var(--wp-ink);
  color: var(--wp-ink);
  font: 800 var(--fs-xs) var(--font-mono);
  letter-spacing: 0.1em;
  transform: rotate(-1deg);
}
.wordpress-integrity-strip {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  border-bottom: 1px solid var(--c-border);
}
.wordpress-integrity-strip > div {
  display: flex;
  min-width: 0;
  min-height: 126px;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
  border-left: 1px solid var(--c-border);
}
.wordpress-integrity-strip > div:first-child {
  border-left: 0;
}
.wordpress-integrity-strip strong,
.wordpress-integrity-strip code,
.wordpress-integrity-paths code {
  overflow-wrap: anywhere;
}
.wordpress-integrity-strip strong {
  font-size: 1.02rem;
}
.wordpress-integrity-strip code {
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.wordpress-integrity-paths {
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 72%, transparent);
}
.wordpress-integrity-paths > div {
  display: grid;
  grid-template-columns: minmax(230px, 0.35fr) minmax(0, 1fr);
  align-items: center;
  gap: var(--sp-4);
  padding: var(--sp-3) var(--sp-5);
}
.wordpress-integrity-paths > div + div {
  border-top: 1px dashed var(--c-border-strong);
}
.wordpress-integrity-readout {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 0.5fr));
  border-bottom: 1px solid var(--c-border);
}
.wordpress-integrity-readout > div {
  display: flex;
  min-height: 102px;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
  border-left: 1px solid var(--c-border);
}
.wordpress-integrity-readout > div:first-child {
  border-left: 0;
}
.wordpress-integrity-readout p {
  grid-column: 1 / -1;
  margin: 0;
  padding: var(--sp-4) var(--sp-5);
  color: var(--c-text-muted);
}
.wordpress-integrity-safety-line {
  display: flex;
  align-items: baseline;
  gap: var(--sp-3);
  padding: var(--sp-4) var(--sp-5);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.7;
}
.wordpress-integrity-safety-line > span {
  flex: 0 0 auto;
}
.wordpress-integrity-safety-line code {
  color: var(--wp-ink);
}
.eyoucms-integrity-evidence {
  --ey-ink: #55d8e6;
  --ey-grid: color-mix(in srgb, var(--ey-ink) 10%, transparent);
  margin-bottom: var(--sp-5);
  overflow: hidden;
  border: 1px solid color-mix(in srgb, var(--ey-ink) 55%, var(--c-border));
  background:
    linear-gradient(var(--ey-grid) 1px, transparent 1px) 0 0 / 28px 28px,
    linear-gradient(90deg, var(--ey-grid) 1px, transparent 1px) 0 0 / 28px 28px,
    linear-gradient(145deg, color-mix(in srgb, var(--ey-ink) 5%, transparent), transparent 58%),
    var(--c-surface-1);
  box-shadow: inset 0 3px 0 color-mix(in srgb, var(--ey-ink) 72%, transparent);
}
.eyoucms-integrity-evidence :is(span, strong, code, p) {
  min-width: 0;
  overflow-wrap: anywhere;
}
.eyoucms-integrity-evidence[data-category='config'] {
  --ey-ink: #72c8ff;
}
.eyoucms-integrity-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid color-mix(in srgb, var(--ey-ink) 30%, var(--c-border));
  background: color-mix(in srgb, var(--c-surface-2) 90%, transparent);
}
.eyoucms-integrity-head > div > span,
.eyoucms-boundary-map span,
.eyoucms-location-grid span,
.eyoucms-verdict > span,
.eyoucms-integrity-safety-line > span {
  color: var(--ey-ink);
  font: var(--fs-xs) var(--font-mono);
  letter-spacing: 0.13em;
}
.eyoucms-integrity-head h2 {
  margin: var(--sp-1) 0 0;
  font-size: 1rem;
}
.eyoucms-integrity-seal {
  padding: 0.45rem 0.68rem;
  border: 1px solid var(--ey-ink);
  color: var(--ey-ink);
  font: 800 var(--fs-xs) var(--font-mono);
  letter-spacing: 0.08em;
  box-shadow: inset 0 0 0 3px var(--c-surface-2);
}
.eyoucms-boundary-map {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 48px minmax(0, 1fr) 48px minmax(0, 1fr);
  align-items: stretch;
  border-bottom: 1px solid var(--c-border);
}
.eyoucms-map-node {
  display: flex;
  min-width: 0;
  min-height: 132px;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
  background: color-mix(in srgb, var(--c-surface-1) 86%, transparent);
}
.eyoucms-map-node strong,
.eyoucms-map-node code,
.eyoucms-location-grid code {
  overflow-wrap: anywhere;
}
.eyoucms-map-node strong {
  font-size: 1rem;
}
.eyoucms-map-node code {
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.eyoucms-map-link {
  position: relative;
  background: color-mix(in srgb, var(--ey-ink) 4%, var(--c-surface-2));
}
.eyoucms-map-link::before,
.eyoucms-map-link::after,
.eyoucms-map-link i {
  position: absolute;
  content: '';
  background: var(--ey-ink);
}
.eyoucms-map-link i {
  top: 50%;
  left: 9px;
  width: 30px;
  height: 1px;
}
.eyoucms-map-link::before {
  top: calc(50% - 4px);
  right: 8px;
  width: 8px;
  height: 1px;
  transform: rotate(45deg);
}
.eyoucms-map-link::after {
  top: calc(50% + 4px);
  right: 8px;
  width: 8px;
  height: 1px;
  transform: rotate(-45deg);
}
.eyoucms-location-grid {
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 76%, transparent);
}
.eyoucms-location-grid > div {
  display: grid;
  grid-template-columns: minmax(245px, 0.35fr) minmax(0, 1fr);
  align-items: center;
  gap: var(--sp-4);
  padding: var(--sp-3) var(--sp-5);
}
.eyoucms-location-grid > div + div {
  border-top: 1px dashed color-mix(in srgb, var(--ey-ink) 25%, var(--c-border));
}
.eyoucms-verdict {
  display: grid;
  grid-template-columns: minmax(220px, 0.33fr) minmax(0, 1fr);
  gap: var(--sp-2) var(--sp-5);
  align-items: center;
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
}
.eyoucms-verdict > span {
  grid-row: span 2;
}
.eyoucms-verdict strong {
  color: var(--ey-ink);
}
.eyoucms-verdict p {
  margin: 0;
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.6;
}
.eyoucms-verdict code {
  color: var(--ey-ink);
}
.eyoucms-integrity-safety-line {
  display: flex;
  align-items: baseline;
  gap: var(--sp-3);
  padding: var(--sp-4) var(--sp-5);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.7;
}
.eyoucms-integrity-safety-line > span {
  flex: 0 0 auto;
}
.cms-db-audit-evidence {
  --cms-db-ink: var(--c-success);
  margin-bottom: var(--sp-5);
  overflow: hidden;
  border: 1px solid color-mix(in srgb, var(--cms-db-ink) 60%, var(--c-border));
  background:
    linear-gradient(
        135deg,
        color-mix(in srgb, var(--cms-db-ink) 6%, transparent) 25%,
        transparent 25%
      )
      0 0 / 22px 22px,
    var(--c-surface-1);
  box-shadow:
    inset 4px 0 0 var(--cms-db-ink),
    inset 0 1px 0 color-mix(in srgb, var(--cms-db-ink) 20%, transparent);
}
.cms-db-audit-evidence[data-classification='unexpected'] {
  --cms-db-ink: var(--c-high);
}
.cms-db-audit-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 94%, transparent);
}
.cms-db-audit-head > div > span,
.cms-db-audit-rail span,
.cms-db-audit-subject span,
.cms-db-audit-state span,
.cms-db-audit-safety-line > span {
  color: var(--cms-db-ink);
  font: var(--fs-xs) var(--font-mono);
  letter-spacing: 0.13em;
}
.cms-db-audit-head h2 {
  margin: var(--sp-1) 0 0;
  font-size: 1rem;
}
.cms-db-audit-rail {
  display: grid;
  grid-template-columns: 118px repeat(3, minmax(0, 1fr));
  border-bottom: 1px solid var(--c-border);
}
.cms-db-audit-rail > div:not(.cms-db-audit-seal) {
  display: flex;
  min-width: 0;
  min-height: 132px;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
  border-left: 1px solid var(--c-border);
}
.cms-db-audit-rail strong,
.cms-db-audit-rail code,
.cms-db-audit-subject code,
.cms-db-audit-subject strong {
  overflow-wrap: anywhere;
}
.cms-db-audit-rail strong {
  font-size: 1.03rem;
}
.cms-db-audit-rail code,
.cms-db-audit-subject small {
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.cms-db-audit-seal {
  display: grid;
  align-content: center;
  justify-items: center;
  min-height: 132px;
  background: color-mix(in srgb, var(--cms-db-ink) 9%, transparent);
}
.cms-db-audit-seal::before,
.cms-db-audit-seal::after {
  width: 58px;
  height: 1px;
  background: var(--cms-db-ink);
  content: '';
}
.cms-db-audit-seal strong {
  padding: var(--sp-2) 0 var(--sp-1);
  color: var(--cms-db-ink);
  font: 800 1.35rem var(--font-mono);
  letter-spacing: 0.08em;
}
.cms-db-audit-seal span {
  padding-bottom: var(--sp-2);
  font-size: 0.55rem;
}
.cms-db-audit-subject {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 72%, transparent);
}
.cms-db-audit-subject > div {
  display: flex;
  min-width: 0;
  min-height: 104px;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
}
.cms-db-audit-subject > div + div {
  border-left: 1px solid var(--c-border);
}
.cms-db-audit-state {
  display: grid;
  grid-template-columns: minmax(190px, 0.35fr) minmax(210px, 0.4fr) 1fr;
  align-items: center;
  gap: var(--sp-5);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
}
.cms-db-audit-state > div {
  display: flex;
  flex-direction: column;
  gap: var(--sp-2);
}
.cms-db-audit-state p {
  margin: 0;
  color: var(--c-text-muted);
  line-height: 1.65;
}
.cms-db-audit-state p code {
  color: var(--cms-db-ink);
}
.cms-db-audit-safety-line {
  display: flex;
  align-items: baseline;
  gap: var(--sp-3);
  padding: var(--sp-4) var(--sp-5);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.65;
}
.cms-db-audit-safety-line > span {
  flex: 0 0 auto;
}
.process-evidence-head h2 {
  margin: var(--sp-1) 0 0;
  font-size: 1rem;
}
.process-command-strip {
  display: grid;
  grid-template-columns: minmax(180px, 0.7fr) minmax(180px, 0.8fr) minmax(280px, 1.5fr);
  align-items: center;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 72%, transparent);
}
.process-command-strip div {
  display: flex;
  flex-direction: column;
  gap: var(--sp-1);
}
.process-command-strip > strong {
  color: var(--c-high);
  font-size: 1rem;
}
.process-command-strip > code {
  color: var(--c-text-muted);
  overflow-wrap: anywhere;
}
.process-signal-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
}
.process-signal {
  display: flex;
  min-width: 0;
  min-height: 120px;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
  border-left: 1px solid var(--c-border);
}
.process-signal:first-child {
  border-left: 0;
}
.process-signal > span {
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
  letter-spacing: 0.08em;
}
.process-signal strong,
.process-signal code {
  overflow-wrap: anywhere;
}
.process-signal code {
  color: var(--c-text-muted);
}
.process-primary {
  position: relative;
  background: color-mix(in srgb, var(--c-accent) 8%, transparent);
}
.process-primary::before {
  content: '';
  position: absolute;
  inset: 0 auto 0 0;
  width: 2px;
  background: var(--c-accent);
}
.process-executable-row {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) auto;
  align-items: center;
  gap: var(--sp-4);
  padding: var(--sp-3) var(--sp-5);
  border-top: 1px solid var(--c-border);
}
.process-executable-row code {
  overflow-wrap: anywhere;
}
.process-executable-row strong {
  padding: var(--sp-1) var(--sp-2);
  border: 1px solid color-mix(in srgb, var(--c-high) 55%, var(--c-border));
  color: var(--c-high);
  font-size: var(--fs-xs);
}
.process-safety-line {
  display: flex;
  align-items: baseline;
  gap: var(--sp-3);
  padding: var(--sp-3) var(--sp-5);
  border-top: 1px solid var(--c-border);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.65;
}
.process-safety-line > span {
  flex: 0 0 auto;
  color: var(--c-text-faint);
}
.facts-card dl {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  margin: 0;
}
.facts-card dl > div {
  min-width: 0;
  padding: var(--sp-4);
  border-top: 1px solid var(--c-border);
}
.facts-card dl > div:nth-child(2n) {
  border-left: 1px solid var(--c-border);
}
.facts-card dl > div.wide {
  grid-column: 1 / -1;
  border-left: 0;
}
.facts-card dt {
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
  letter-spacing: 0.08em;
  text-transform: uppercase;
}
.facts-card dd {
  margin: var(--sp-2) 0 0;
  overflow-wrap: anywhere;
}
.boundary-card {
  padding: var(--sp-5);
  border-top: 2px solid var(--c-accent);
}
.boundary-card h2 {
  font-size: 1rem;
}
.boundary-card p,
.boundary-card li {
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.7;
}
.boundary-card ul {
  padding-left: 1.2rem;
}
.scope-link {
  display: block;
  margin-top: var(--sp-3);
  font-size: var(--fs-sm);
  font-weight: 600;
}
.inventory-envelope-evidence {
  --inventory-accent: #7ee7b7;
  --inventory-line: rgba(126, 231, 183, 0.28);
  position: relative;
  margin-top: 18px;
  overflow: hidden;
  border: 1px solid var(--inventory-line);
  background:
    linear-gradient(90deg, rgba(126, 231, 183, 0.055) 1px, transparent 1px) 0 0 / 34px 34px,
    linear-gradient(rgba(126, 231, 183, 0.04) 1px, transparent 1px) 0 0 / 34px 34px,
    linear-gradient(135deg, rgba(10, 25, 28, 0.98), rgba(7, 13, 19, 0.98));
  box-shadow:
    inset 4px 0 0 var(--inventory-accent),
    0 18px 40px rgba(0, 0, 0, 0.18);
}

.inventory-envelope-evidence[data-kind='cms'] {
  --inventory-accent: #76cfff;
  --inventory-line: rgba(118, 207, 255, 0.28);
}

.inventory-envelope-evidence::after {
  position: absolute;
  top: 0;
  right: 22px;
  width: 74px;
  height: 5px;
  content: '';
  background: repeating-linear-gradient(90deg, var(--inventory-accent) 0 6px, transparent 6px 11px);
  opacity: 0.75;
}

.inventory-envelope-head,
.inventory-envelope-safety {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 24px;
}

.inventory-envelope-head {
  padding: 22px 26px 18px 30px;
  border-bottom: 1px solid var(--inventory-line);
}

.inventory-envelope-head span,
.inventory-envelope-count span,
.inventory-envelope-fields span,
.inventory-envelope-safety > span {
  color: var(--inventory-accent);
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.16em;
}

.inventory-envelope-head h2 {
  margin: 6px 0 0;
  color: var(--text-primary);
  font-family: var(--font-mono);
  font-size: 20px;
}

.inventory-envelope-seal {
  flex: 0 0 auto;
  padding: 7px 10px;
  border: 1px solid var(--inventory-line);
  background: rgba(0, 0, 0, 0.22);
}

.inventory-envelope-ledger {
  display: grid;
  grid-template-columns: minmax(180px, 0.62fr) minmax(0, 1.38fr);
}

.inventory-envelope-count {
  display: flex;
  min-height: 210px;
  padding: 28px 30px;
  border-right: 3px double var(--inventory-line);
  flex-direction: column;
  justify-content: center;
}

.inventory-envelope-count strong {
  margin-top: 10px;
  color: var(--inventory-accent);
  font-family: var(--font-mono);
  font-size: clamp(48px, 7vw, 82px);
  font-variant-numeric: tabular-nums;
  font-weight: 500;
  letter-spacing: -0.08em;
  line-height: 0.92;
}

.inventory-envelope-count small {
  margin-top: 13px;
  color: var(--text-muted);
  font-family: var(--font-mono);
  font-size: 11px;
  letter-spacing: 0.08em;
  text-transform: uppercase;
}

.inventory-envelope-fields {
  display: grid;
  grid-template-rows: repeat(3, 1fr);
}

.inventory-envelope-fields > div {
  display: grid;
  min-width: 0;
  padding: 16px 22px;
  grid-template-columns: minmax(118px, 0.7fr) minmax(0, 1.4fr) minmax(112px, 0.8fr);
  align-items: center;
  gap: 16px;
}

.inventory-envelope-fields > div + div {
  border-top: 1px dashed var(--inventory-line);
}

.inventory-envelope-fields strong {
  min-width: 0;
  color: var(--text-primary);
  overflow-wrap: anywhere;
}

.inventory-envelope-fields code {
  color: var(--text-muted);
  font-size: 11px;
  overflow-wrap: anywhere;
  text-align: right;
}

.inventory-envelope-safety {
  padding: 18px 26px 20px 30px;
  border-top: 1px solid var(--inventory-line);
  background: rgba(0, 0, 0, 0.22);
}

.inventory-envelope-safety > span {
  max-width: 210px;
  flex: 0 0 210px;
}

.inventory-envelope-safety p {
  max-width: 760px;
  margin: 0;
  color: var(--text-secondary);
  font-size: 12px;
  line-height: 1.75;
}

.inventory-envelope-safety code {
  color: var(--inventory-accent);
  font-size: 11px;
}

@media (max-width: 760px) {
  .inventory-envelope-head,
  .inventory-envelope-safety {
    flex-direction: column;
    gap: 12px;
  }

  .inventory-envelope-ledger {
    grid-template-columns: 1fr;
  }

  .inventory-envelope-count {
    min-height: 142px;
    border-right: 0;
    border-bottom: 3px double var(--inventory-line);
  }

  .inventory-envelope-fields > div {
    grid-template-columns: 1fr;
    gap: 6px;
  }

  .inventory-envelope-fields code {
    text-align: left;
  }

  .inventory-envelope-safety > span {
    max-width: none;
    flex-basis: auto;
  }
}

.privilege-surface-evidence {
  --privilege-ink: #ffca58;
  --privilege-hot: #ff6a88;
  position: relative;
  overflow: hidden;
  margin: 16px 0;
  border: 1px solid color-mix(in srgb, var(--privilege-ink) 34%, var(--border));
  border-radius: 4px;
  background:
    linear-gradient(115deg, rgba(255, 202, 88, 0.055), transparent 38%),
    repeating-linear-gradient(135deg, transparent 0 18px, rgba(255, 255, 255, 0.014) 18px 19px),
    var(--surface-1);
}

.privilege-surface-evidence[data-category='capability'] {
  --privilege-ink: #78e6c7;
  --privilege-hot: #33bfa9;
}

.privilege-surface-evidence[data-category='sudo'] {
  --privilege-ink: #ff8aa2;
  --privilege-hot: #ff536f;
}

.privilege-surface-head,
.privilege-surface-safety-line {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 24px;
  padding: 18px 20px;
}

.privilege-surface-head {
  border-bottom: 1px solid color-mix(in srgb, var(--privilege-ink) 25%, var(--border));
}

.privilege-surface-head span,
.privilege-surface-target span,
.privilege-surface-facts span,
.privilege-capability-strip > span,
.privilege-policy-strip span,
.privilege-surface-safety-line > span {
  color: var(--text-muted);
  font-family: var(--font-mono);
  font-size: 10px;
  letter-spacing: 0.12em;
}

.privilege-surface-head h2 {
  margin: 4px 0 0;
  font-family: var(--font-display);
  font-size: 19px;
  letter-spacing: 0.03em;
}

.privilege-surface-seal {
  flex: none;
  padding: 6px 9px;
  border: 1px solid color-mix(in srgb, var(--privilege-ink) 48%, transparent);
  color: var(--privilege-ink) !important;
}

.privilege-ladder {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 0;
  padding: 24px 20px 18px;
}

.privilege-ladder > div {
  position: relative;
  display: grid;
  min-width: 0;
  grid-template-columns: 28px 1fr;
  grid-template-rows: auto auto;
  align-items: center;
  padding: 12px 14px;
  border-bottom: 2px solid color-mix(in srgb, var(--border) 88%, transparent);
  color: var(--text-muted);
}

.privilege-ladder > div::after {
  position: absolute;
  right: -1px;
  bottom: -2px;
  width: 10px;
  height: 10px;
  border-top: 2px solid var(--border);
  border-right: 2px solid var(--border);
  content: '';
  transform: rotate(45deg) translateY(4px);
}

.privilege-ladder > div:last-child::after {
  display: none;
}

.privilege-ladder > div.active {
  border-color: var(--privilege-hot);
  color: var(--text-primary);
  background: linear-gradient(
    90deg,
    color-mix(in srgb, var(--privilege-ink) 10%, transparent),
    transparent
  );
  box-shadow: 0 10px 22px -20px var(--privilege-hot);
}

.privilege-ladder span {
  grid-row: 1 / 3;
  color: var(--text-muted);
  font-family: var(--font-mono);
  font-size: 11px;
}

.privilege-ladder .active span,
.privilege-ladder .active strong {
  color: var(--privilege-ink);
}

.privilege-ladder i {
  display: none;
}

.privilege-ladder strong,
.privilege-ladder small {
  overflow: hidden;
  font-family: var(--font-mono);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.privilege-ladder strong {
  font-size: 11px;
  letter-spacing: 0.08em;
}

.privilege-ladder small {
  color: var(--text-muted);
  font-size: 10px;
}

.privilege-surface-target {
  display: flex;
  min-width: 0;
  align-items: center;
  justify-content: space-between;
  gap: 18px;
  margin: 0 20px 20px;
  padding: 14px 16px;
  border: 1px solid color-mix(in srgb, var(--privilege-ink) 22%, var(--border));
  background: rgba(0, 0, 0, 0.13);
}

.privilege-surface-target code {
  min-width: 0;
  overflow-wrap: anywhere;
  color: var(--privilege-ink);
  text-align: right;
}

.privilege-surface-facts,
.privilege-policy-strip {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  border-top: 1px solid var(--border);
}

.privilege-surface-facts > div,
.privilege-policy-strip > div {
  display: flex;
  min-width: 0;
  flex-direction: column;
  gap: 7px;
  padding: 16px 20px;
}

.privilege-surface-facts > div + div,
.privilege-policy-strip > div + div {
  border-left: 1px solid var(--border);
}

.privilege-surface-facts strong,
.privilege-policy-strip strong {
  color: var(--text-primary);
}

.privilege-surface-facts code,
.privilege-policy-strip code {
  overflow: hidden;
  color: var(--privilege-ink);
  font-size: 11px;
  overflow-wrap: anywhere;
  text-overflow: ellipsis;
}

.privilege-capability-strip {
  display: grid;
  grid-template-columns: 180px minmax(0, 1fr);
  gap: 8px 18px;
  align-items: start;
  padding: 17px 20px;
  border-top: 1px solid var(--border);
}

.privilege-capability-strip > div {
  display: flex;
  min-width: 0;
  flex-wrap: wrap;
  gap: 7px;
}

.privilege-capability-strip code {
  padding: 4px 7px;
  border: 1px solid color-mix(in srgb, var(--privilege-ink) 30%, var(--border));
  color: var(--privilege-ink);
  font-size: 10px;
}

.privilege-capability-strip small {
  grid-column: 2;
  color: var(--text-muted);
  font-size: 10px;
}

.privilege-policy-strip {
  background: color-mix(in srgb, var(--privilege-hot) 4%, transparent);
}

.privilege-surface-safety-line {
  border-top: 1px solid var(--border);
  color: var(--text-secondary);
  font-size: 12px;
  line-height: 1.75;
}

.privilege-surface-safety-line > span {
  max-width: 260px;
  color: var(--privilege-ink);
}

.site-isolation-evidence {
  --fault: #ff6b5f;
  --lane: #65d8cf;
  position: relative;
  overflow: hidden;
  margin-top: 16px;
  border: 1px solid color-mix(in srgb, var(--fault) 32%, var(--border));
  border-radius: 4px;
  background:
    linear-gradient(
      90deg,
      rgba(101, 216, 207, 0.035) 0 47%,
      transparent 47% 53%,
      rgba(255, 107, 95, 0.045) 53%
    ),
    var(--surface-1);
  box-shadow: inset 0 1px rgba(255, 255, 255, 0.025);
}

.site-isolation-evidence[data-category='ownership'] {
  --fault: #f5b85b;
}

.site-isolation-evidence[data-category='permission'] {
  --fault: #ff876f;
}

.site-isolation-head,
.site-isolation-safety-line {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 20px;
  padding: 18px 20px;
}

.site-isolation-head {
  border-bottom: 1px solid color-mix(in srgb, var(--fault) 24%, var(--border));
}

.site-isolation-head span,
.site-lane span,
.site-isolation-facts span,
.site-isolation-safety-line span {
  color: var(--text-muted);
  font-family: var(--font-mono);
  font-size: 10px;
  letter-spacing: 0.12em;
}

.site-isolation-head h2 {
  margin: 4px 0 0;
  font-family: var(--font-display);
  font-size: 19px;
  letter-spacing: 0.03em;
}

.site-isolation-seal {
  flex: none;
  padding: 6px 9px;
  border: 1px solid color-mix(in srgb, var(--fault) 48%, transparent);
  color: var(--fault) !important;
}

.site-isolation-topology {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 96px minmax(0, 1fr);
  min-height: 154px;
  padding: 22px 20px;
}

.site-lane {
  display: flex;
  min-width: 0;
  flex-direction: column;
  justify-content: center;
  padding: 18px;
  border: 1px solid color-mix(in srgb, var(--lane) 26%, var(--border));
  background: linear-gradient(145deg, rgba(101, 216, 207, 0.07), rgba(8, 16, 22, 0.12));
}

.site-lane-peer {
  border-color: color-mix(in srgb, var(--fault) 30%, var(--border));
  background: linear-gradient(
    215deg,
    color-mix(in srgb, var(--fault) 8%, transparent),
    rgba(8, 16, 22, 0.12)
  );
  text-align: right;
}

.site-lane strong {
  overflow: hidden;
  margin: 8px 0 12px;
  color: var(--text-primary);
  font-size: 17px;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.site-lane code {
  overflow-wrap: anywhere;
  color: var(--lane);
  font-size: 11px;
}

.site-lane-peer code {
  color: var(--fault);
}

.site-fault-line {
  display: grid;
  grid-template-rows: 1fr auto 1fr;
  justify-items: center;
  color: var(--fault);
}

.site-fault-line i {
  width: 1px;
  background: repeating-linear-gradient(to bottom, var(--fault) 0 4px, transparent 4px 9px);
}

.site-fault-line b {
  padding: 8px 0;
  font-family: var(--font-mono);
  font-size: 9px;
  line-height: 1.35;
  text-align: center;
}

.site-isolation-facts {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  border-top: 1px solid var(--border);
}

.site-isolation-facts > div {
  display: flex;
  min-width: 0;
  flex-direction: column;
  gap: 7px;
  padding: 16px 20px;
}

.site-isolation-facts > div + div {
  border-left: 1px solid var(--border);
}

.site-isolation-facts strong {
  color: var(--text-primary);
}

.site-isolation-facts code {
  overflow: hidden;
  color: var(--fault);
  font-size: 11px;
  text-overflow: ellipsis;
}

.site-isolation-safety-line {
  border-top: 1px solid var(--border);
  color: var(--text-secondary);
  font-size: 12px;
  line-height: 1.75;
}

.site-isolation-safety-line span {
  max-width: 240px;
  color: var(--fault);
}

.security-baseline-evidence {
  --baseline-ink: #f2b84b;
  --baseline-paper: color-mix(in srgb, var(--baseline-ink) 5%, var(--c-surface-1));
  margin-bottom: var(--sp-5);
  overflow: hidden;
  border: 1px solid color-mix(in srgb, var(--baseline-ink) 58%, var(--c-border));
  background:
    repeating-linear-gradient(
      90deg,
      transparent 0,
      transparent 39px,
      color-mix(in srgb, var(--baseline-ink) 8%, transparent) 39px,
      color-mix(in srgb, var(--baseline-ink) 8%, transparent) 40px
    ),
    var(--baseline-paper);
  box-shadow:
    inset 0 4px 0 var(--baseline-ink),
    inset 0 -1px 0 color-mix(in srgb, var(--baseline-ink) 24%, transparent);
}
.security-baseline-evidence[data-category='perms'] {
  --baseline-ink: #f08a5d;
}
.security-baseline-evidence :is(span, strong, code, small) {
  min-width: 0;
  overflow-wrap: anywhere;
}
.security-baseline-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-4) var(--sp-5);
  border-bottom: 1px solid color-mix(in srgb, var(--baseline-ink) 35%, var(--c-border));
  background: color-mix(in srgb, var(--c-surface-2) 93%, transparent);
}
.security-baseline-head > div > span,
.security-baseline-gauges span,
.security-baseline-target span,
.security-baseline-safety-line > span {
  color: var(--baseline-ink);
  font: var(--fs-xs) var(--font-mono);
  letter-spacing: 0.13em;
}
.security-baseline-head h2 {
  margin: var(--sp-1) 0 0;
  font-size: 1rem;
}
.security-baseline-seal {
  padding: 0.46rem 0.72rem;
  border: 1px solid var(--baseline-ink);
  outline: 1px solid color-mix(in srgb, var(--baseline-ink) 35%, transparent);
  outline-offset: 3px;
  color: var(--baseline-ink);
  font: 800 var(--fs-xs) var(--font-mono);
  letter-spacing: 0.09em;
}
.security-baseline-gauges {
  display: grid;
  grid-template-columns: 0.85fr 0.85fr 1.3fr;
  border-bottom: 1px solid var(--c-border);
}
.security-baseline-gauges > div {
  position: relative;
  display: flex;
  min-height: 132px;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
  border-left: 1px solid var(--c-border);
}
.security-baseline-gauges > div:first-child {
  border-left: 0;
}
.security-baseline-gauges > div::after {
  position: absolute;
  right: var(--sp-4);
  bottom: var(--sp-3);
  width: 28px;
  height: 5px;
  border-right: 8px solid var(--baseline-ink);
  border-left: 2px solid color-mix(in srgb, var(--baseline-ink) 45%, transparent);
  content: '';
  opacity: 0.7;
}
.security-baseline-gauges strong {
  color: var(--c-text);
  font-size: 1.02rem;
}
.security-baseline-gauges code {
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.security-baseline-target {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(220px, 0.34fr);
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-surface-2) 72%, transparent);
}
.security-baseline-target > div {
  display: flex;
  min-width: 0;
  min-height: 108px;
  flex-direction: column;
  justify-content: center;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
}
.security-baseline-target > div + div {
  border-left: 1px solid var(--c-border);
}
.security-baseline-target code {
  color: var(--c-text);
  font-size: 0.92rem;
}
.security-baseline-mode strong {
  color: var(--baseline-ink);
  font: 800 1.45rem var(--font-mono);
  letter-spacing: 0.08em;
}
.security-baseline-mode small {
  color: var(--c-text-muted);
  line-height: 1.5;
}
.security-baseline-safety-line {
  display: flex;
  min-width: 0;
  align-items: baseline;
  gap: var(--sp-3);
  padding: var(--sp-4) var(--sp-5);
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
  line-height: 1.72;
  overflow-wrap: anywhere;
}
.security-baseline-safety-line > span {
  flex: 0 0 auto;
}

@media (max-width: 1050px) {
  .lineage-map {
    grid-template-columns: 1fr;
  }
  .lineage-wire {
    min-height: 30px;
  }
  .lineage-wire span {
    width: 1px;
    height: 100%;
  }
  .dossier-grid {
    grid-template-columns: 1fr;
  }
  .ssh-signal-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .ssh-signal:nth-child(3) {
    border-left: 0;
  }
  .process-command-strip {
    grid-template-columns: 1fr 1fr;
  }
  .process-command-strip > code {
    grid-column: 1 / -1;
  }
  .process-signal-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .network-rule-strip {
    grid-template-columns: 1fr 1fr;
  }
  .network-rule-strip > code {
    grid-column: 1 / -1;
  }
  .network-process-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .fim-baseline-seal {
    grid-template-columns: 96px minmax(0, 1fr);
  }
  .fim-baseline-seal p {
    grid-column: 1 / -1;
    padding-top: var(--sp-4);
    padding-left: 0;
    border-top: 1px solid var(--c-border-strong);
    border-left: 0;
  }
  .fim-metadata-grid {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
  .fim-metadata-grid > div:nth-child(4) {
    border-top: 1px solid var(--c-border);
    border-left: 0;
  }
  .fim-metadata-grid > div:nth-child(5) {
    border-top: 1px solid var(--c-border);
  }
  .honeypot-baseline {
    grid-template-columns: 96px minmax(0, 1fr);
  }
  .honeypot-baseline p {
    grid-column: 1 / -1;
    padding-top: var(--sp-4);
    padding-left: 0;
    border-top: 1px solid var(--c-border-strong);
    border-left: 0;
  }
  .honeypot-visibility {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .honeypot-visibility > p {
    grid-column: 1 / -1;
    border-top: 1px solid var(--c-border);
    border-left: 0;
  }
  .webshell-verdict-rail {
    grid-template-columns: 88px minmax(200px, 1fr) minmax(140px, 0.65fr);
  }
  .webshell-verdict-rail > .webshell-counter:last-child {
    grid-column: 2 / -1;
    min-height: 88px;
    border-top: 1px solid var(--c-border);
  }
  .webshell-analysis-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .webshell-rules {
    grid-column: 1 / -1;
    border-top: 1px solid var(--c-border);
    border-left: 0 !important;
  }
  .weblog-signal-line {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
  .weblog-origin,
  .weblog-verdict {
    grid-column: span 1;
  }
  .weblog-signal-line > div:nth-child(4) {
    border-top: 1px solid var(--c-border);
    border-left: 0;
  }
  .weblog-signal-line > div:nth-child(5) {
    grid-column: span 2;
    border-top: 1px solid var(--c-border);
  }
  .persistence-mechanism-rail {
    grid-template-columns: 88px repeat(2, minmax(0, 1fr));
  }
  .persistence-mechanism-rail > div:last-child {
    grid-column: 2 / -1;
    min-height: 88px;
    border-top: 1px solid var(--c-border);
  }
  .persistence-fact-strip > div {
    grid-template-columns: minmax(150px, 0.45fr) minmax(220px, 1fr);
  }
  .persistence-fact-strip small {
    grid-column: 1 / -1;
  }
  .network-process-grid > div:nth-child(3) {
    border-top: 1px solid var(--c-border);
    border-left: 0;
  }
  .network-process-grid > div:nth-child(4) {
    border-top: 1px solid var(--c-border);
  }
  .process-signal:nth-child(3) {
    border-left: 0;
    border-top: 1px solid var(--c-border);
  }
  .process-signal:nth-child(4) {
    border-top: 1px solid var(--c-border);
  }
}
@media (max-width: 620px) {
  .event-hero {
    grid-template-columns: 1fr;
  }
  .hero-signal {
    flex-wrap: wrap;
  }
  .facts-card dl {
    grid-template-columns: 1fr;
  }
  .facts-card dl > div:nth-child(2n) {
    border-left: 0;
  }
  .ssh-evidence-head,
  .ssh-safety-line,
  .process-evidence-head,
  .process-safety-line,
  .network-evidence-head,
  .network-safety-line,
  .fim-evidence-head,
  .fim-safety-line,
  .honeypot-evidence-head,
  .honeypot-safety-line,
  .webshell-evidence-head,
  .webshell-safety-line,
  .weblog-evidence-head,
  .weblog-safety-line,
  .persistence-evidence-head,
  .persistence-safety-line,
  .ssh-residency-head,
  .ssh-residency-safety-line,
  .cms-core-head,
  .cms-core-safety-line,
  .wordpress-integrity-head,
  .wordpress-integrity-safety-line,
  .eyoucms-integrity-head,
  .eyoucms-integrity-safety-line,
  .security-baseline-head,
  .security-baseline-safety-line,
  .site-isolation-head,
  .site-isolation-safety-line,
  .privilege-surface-head,
  .privilege-surface-safety-line,
  .cms-db-audit-head,
  .cms-db-audit-safety-line {
    align-items: flex-start;
    flex-direction: column;
  }
  .ssh-signal-grid {
    grid-template-columns: 1fr;
  }
  .ssh-signal {
    border-top: 1px solid var(--c-border);
    border-left: 0;
  }
  .ssh-signal:first-child {
    border-top: 0;
  }
  .process-command-strip,
  .process-signal-grid,
  .process-executable-row,
  .network-rule-strip,
  .connection-rail,
  .network-process-grid {
    grid-template-columns: 1fr;
  }
  .fim-baseline-seal,
  .fim-change-strip,
  .fim-path-row,
  .fim-metadata-grid,
  .fim-hash-ledger {
    grid-template-columns: 1fr;
  }
  .honeypot-baseline,
  .honeypot-visibility,
  .honeypot-tripwire-strip,
  .honeypot-path-row,
  .honeypot-delta-grid,
  .honeypot-delta-grid.two {
    grid-template-columns: 1fr;
  }
  .webshell-verdict-rail,
  .webshell-path-row,
  .webshell-analysis-grid {
    grid-template-columns: 1fr;
  }
  .webshell-verdict-mark {
    min-height: 96px;
  }
  .webshell-verdict-rail > div:not(.webshell-verdict-mark),
  .webshell-verdict-rail > .webshell-counter:last-child,
  .webshell-analysis-grid > div,
  .webshell-rules {
    grid-column: auto;
    min-height: 0;
    border-top: 1px solid var(--c-border);
    border-left: 0 !important;
  }
  .webshell-path-row {
    align-items: flex-start;
  }
  .weblog-signal-line,
  .weblog-match-ledger {
    grid-template-columns: 1fr;
  }
  .weblog-signal-line > div,
  .weblog-signal-line > div:nth-child(4),
  .weblog-signal-line > div:nth-child(5),
  .weblog-match-ledger > div {
    grid-column: auto;
    min-height: 0;
    border-top: 1px solid var(--c-border);
    border-left: 0;
  }
  .weblog-signal-line > div:first-child,
  .weblog-match-ledger > div:first-child {
    border-top: 0;
  }
  .persistence-mechanism-rail,
  .persistence-artifact-row,
  .persistence-fact-strip > div {
    grid-template-columns: 1fr;
  }
  .persistence-glyph {
    min-height: 88px;
  }
  .persistence-mechanism-rail > div:not(.persistence-glyph),
  .persistence-mechanism-rail > div:last-child {
    grid-column: auto;
    min-height: 0;
    border-top: 1px solid var(--c-border);
    border-left: 0;
  }
  .persistence-artifact-row {
    align-items: flex-start;
  }
  .persistence-fact-strip small {
    grid-column: auto;
  }
  .ssh-residency-trust-lane,
  .ssh-residency-artifact,
  .ssh-residency-facts,
  .cms-core-ledger,
  .cms-core-artifact,
  .cms-core-coverage,
  .cms-db-audit-rail,
  .cms-db-audit-subject,
  .cms-db-audit-state {
    grid-template-columns: 1fr;
  }
  .wordpress-integrity-strip,
  .wordpress-integrity-readout {
    grid-template-columns: 1fr;
  }
  .wordpress-integrity-strip > div,
  .wordpress-integrity-readout > div {
    min-height: 96px;
    border-top: 1px solid var(--c-border);
    border-left: 0;
  }
  .wordpress-integrity-strip > div:first-child,
  .wordpress-integrity-readout > div:first-child {
    border-top: 0;
  }
  .wordpress-integrity-paths > div {
    grid-template-columns: 1fr;
  }
  .eyoucms-boundary-map,
  .eyoucms-location-grid > div,
  .eyoucms-verdict {
    grid-template-columns: 1fr;
  }
  .eyoucms-map-link {
    display: none;
  }
  .eyoucms-map-node {
    min-height: 96px;
    padding: var(--sp-3);
    border-top: 1px solid var(--c-border);
  }
  .eyoucms-map-node:first-child {
    border-top: 0;
  }
  .eyoucms-verdict > span {
    grid-row: auto;
  }
  .eyoucms-integrity-head,
  .eyoucms-location-grid > div,
  .eyoucms-verdict,
  .eyoucms-integrity-safety-line {
    padding-right: var(--sp-3);
    padding-left: var(--sp-3);
  }
  .eyoucms-integrity-seal {
    max-width: 100%;
  }
  .security-baseline-gauges,
  .security-baseline-target {
    grid-template-columns: 1fr;
  }
  .security-baseline-gauges > div,
  .security-baseline-target > div + div {
    min-height: 92px;
    border-top: 1px solid var(--c-border);
    border-left: 0;
  }
  .security-baseline-gauges > div:first-child {
    border-top: 0;
  }
  .security-baseline-head,
  .security-baseline-gauges > div,
  .security-baseline-target > div,
  .security-baseline-safety-line {
    padding-right: var(--sp-3);
    padding-left: var(--sp-3);
  }
  .security-baseline-safety-line > span {
    width: 100%;
    max-width: 100%;
    flex: 0 1 auto;
  }
  .site-isolation-topology {
    grid-template-columns: 1fr;
    padding: var(--sp-3);
  }
  .site-fault-line {
    grid-template-rows: none;
    grid-template-columns: 1fr auto 1fr;
    align-items: center;
    min-height: 58px;
  }
  .site-fault-line i {
    width: 100%;
    height: 1px;
    background: repeating-linear-gradient(to right, var(--fault) 0 4px, transparent 4px 9px);
  }
  .site-fault-line b {
    padding: 0 10px;
  }
  .site-lane-peer {
    text-align: left;
  }
  .site-isolation-facts {
    grid-template-columns: 1fr;
  }
  .site-isolation-facts > div + div {
    border-top: 1px solid var(--border);
    border-left: 0;
  }
  .site-isolation-head,
  .site-isolation-facts > div,
  .site-isolation-safety-line {
    padding-right: var(--sp-3);
    padding-left: var(--sp-3);
  }
  .site-isolation-safety-line > span {
    width: 100%;
    max-width: 100%;
  }
  .privilege-ladder,
  .privilege-surface-facts,
  .privilege-policy-strip {
    grid-template-columns: 1fr;
  }
  .privilege-ladder {
    gap: 4px;
    padding: var(--sp-3);
  }
  .privilege-ladder > div {
    min-height: 58px;
    border: 1px solid var(--border);
  }
  .privilege-ladder > div::after {
    display: none;
  }
  .privilege-surface-target {
    align-items: flex-start;
    flex-direction: column;
    margin-right: var(--sp-3);
    margin-left: var(--sp-3);
  }
  .privilege-surface-target code {
    width: 100%;
    text-align: left;
  }
  .privilege-surface-facts > div + div,
  .privilege-policy-strip > div + div {
    border-top: 1px solid var(--border);
    border-left: 0;
  }
  .privilege-capability-strip {
    grid-template-columns: 1fr;
    padding-right: var(--sp-3);
    padding-left: var(--sp-3);
  }
  .privilege-capability-strip small {
    grid-column: 1;
  }
  .privilege-surface-head,
  .privilege-surface-facts > div,
  .privilege-policy-strip > div,
  .privilege-surface-safety-line {
    padding-right: var(--sp-3);
    padding-left: var(--sp-3);
  }
  .privilege-surface-safety-line > span {
    width: 100%;
    max-width: 100%;
  }
  .ssh-residency-glyph {
    min-height: 96px;
  }
  .ssh-residency-trust-lane > div:not(.ssh-residency-glyph) {
    min-height: 0;
    border-top: 1px solid var(--c-border);
    border-left: 0;
  }
  .ssh-residency-artifact {
    align-items: flex-start;
  }
  .ssh-residency-facts > div,
  .ssh-residency-digest {
    grid-column: auto;
    min-height: 0;
    border-top: 1px solid var(--c-border);
    border-right: 0;
  }
  .cms-core-ledger > div:not(.cms-core-seal) {
    min-height: 0;
    border-top: 1px solid var(--c-border);
    border-left: 0;
  }
  .cms-core-seal {
    min-height: 96px;
  }
  .cms-core-artifact {
    align-items: flex-start;
  }
  .cms-db-audit-rail > div:not(.cms-db-audit-seal) {
    min-height: 0;
    border-top: 1px solid var(--c-border);
    border-left: 0;
  }
  .cms-db-audit-seal {
    min-height: 96px;
  }
  .cms-db-audit-subject > div {
    min-height: 0;
  }
  .cms-db-audit-subject > div + div {
    border-top: 1px solid var(--c-border);
    border-left: 0;
  }
  .trap-glyph {
    margin: var(--sp-3) auto;
  }
  .honeypot-baseline p,
  .honeypot-visibility > p {
    grid-column: auto;
  }
  .honeypot-visibility > div,
  .honeypot-visibility > p,
  .honeypot-tripwire-strip > div,
  .honeypot-delta-grid > div {
    min-height: 0;
    border-top: 1px solid var(--c-border);
    border-left: 0;
  }
  .honeypot-visibility > div:first-child,
  .honeypot-tripwire-strip > div:first-child,
  .honeypot-delta-grid > div:first-child {
    border-top: 0;
  }
  .honeypot-path-row {
    align-items: flex-start;
  }
  .baseline-mark {
    margin: var(--sp-3) auto;
  }
  .fim-baseline-seal p {
    grid-column: auto;
  }
  .fim-change-strip > strong {
    text-align: left;
  }
  .fim-path-row {
    align-items: flex-start;
  }
  .fim-metadata-grid > div,
  .fim-metadata-grid > div:nth-child(4),
  .fim-metadata-grid > div:nth-child(5),
  .fim-hash-ledger > div {
    min-height: 0;
    border-top: 1px solid var(--c-border);
    border-left: 0;
  }
  .fim-metadata-grid > div:first-child,
  .fim-hash-ledger > div:first-child {
    border-top: 0;
  }
  .process-command-strip > code {
    grid-column: auto;
  }
  .process-signal {
    min-height: 0;
    border-top: 1px solid var(--c-border);
    border-left: 0;
  }
  .process-signal:first-child {
    border-top: 0;
  }
  .network-rule-strip > code {
    grid-column: auto;
  }
  .endpoint,
  .connection-state,
  .network-process-grid > div {
    min-height: 0;
    border-top: 1px solid var(--c-border);
    border-left: 0;
    border-right: 0;
  }
  .local-endpoint,
  .network-process-grid > div:first-child {
    border-top: 0;
  }
}
</style>
