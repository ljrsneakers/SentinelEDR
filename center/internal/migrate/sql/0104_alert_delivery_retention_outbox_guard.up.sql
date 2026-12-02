-- M4.480a: 关闭 0085 历史清理函数与 0089 密文外发信箱之间的跨迁移外键回归。
--
-- 背景: 0089 在 alert_delivery_outbox.source_attempt_id 上补了指向
-- alert_delivery_attempts(id,org_id) 的复合外键且不带 ON DELETE 子句(默认 NO
-- ACTION),而更早写就的 0085 清理函数无条件 DELETE alert_delivery_attempts。当某条
-- 仍被未过期"重试"信箱行(source_attempt_id 非空)引用的 attempt 落入 over_capacity
-- (每组新 10 万行之外)清理窗口时,DELETE 触发 foreign_key_violation,使整支清理语句
-- ——连同其中所有组织的 90 天过期清理——在被引用行存续期间(≤7 天 payload TTL)每拍
-- 失败;attempts 表因此对全体组织停止收敛,无界增长。管理员对即将越过容量线的 unknown
-- 投递发起一次合法重试即可触发,且单组织的这一状态会阻断所有组织的历史保留。
--
-- 修复: 对称补上 0089 信箱清理函数已有的引用守卫——挑选 victim 时跳过仍被 outbox 引用
-- 的 attempt。守卫置于两个来源 CTE 的 WHERE(与 0089 同构),因此被引用行根本不进入
-- FOR UPDATE 选择,窗口由可删行填满(优于仅在 DELETE 处过滤时"窗口被 pin 行占满而空
-- 转"的退化)。语义安全: over_capacity 仅按未被引用行排序后取第 10 万名之后者,被跳过
-- 的行其 unpinned-rank>10 万 ⟹ overall-rank>10 万,故从不多删本应保留的最新 10 万行;
-- 被引用行只在其重试信箱行过期并被 0089 清走后于后续拍次转为可删,最终收敛。
CREATE OR REPLACE FUNCTION public.sentineledr_sweep_alert_delivery_history()
RETURNS BIGINT
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
  WITH over_cap_org AS (
    SELECT org_id
    FROM public.alert_delivery_attempts
    GROUP BY org_id
    HAVING count(*) > 100000
    ORDER BY org_id
    LIMIT 1
  ), expired AS (
    SELECT ctid
    FROM public.alert_delivery_attempts AS attempts
    WHERE attempted_at < statement_timestamp() - interval '90 days'
      AND NOT EXISTS (
        SELECT 1 FROM public.alert_delivery_outbox AS o
         WHERE o.source_attempt_id=attempts.id AND o.org_id=attempts.org_id
      )
    ORDER BY attempted_at,id
    LIMIT 1000
    FOR UPDATE SKIP LOCKED
  ), over_capacity AS (
    SELECT ctid
    FROM public.alert_delivery_attempts AS attempts
    WHERE org_id=(SELECT org_id FROM over_cap_org)
      AND NOT EXISTS (
        SELECT 1 FROM public.alert_delivery_outbox AS o
         WHERE o.source_attempt_id=attempts.id AND o.org_id=attempts.org_id
      )
    ORDER BY attempted_at DESC,id DESC
    LIMIT 1000 OFFSET 100000
    FOR UPDATE SKIP LOCKED
  ), victims AS (
    SELECT ctid FROM expired
    UNION
    SELECT ctid FROM over_capacity
    LIMIT 1000
  ), deleted AS (
    DELETE FROM public.alert_delivery_attempts AS attempts
    USING victims
    WHERE attempts.ctid=victims.ctid
    RETURNING 1
  )
  SELECT count(*)::BIGINT FROM deleted;
$function$;

REVOKE ALL ON FUNCTION public.sentineledr_sweep_alert_delivery_history() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_sweep_alert_delivery_history()
  TO "sentineledr-worker";
