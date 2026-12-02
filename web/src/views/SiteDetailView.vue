<script setup lang="ts">
import { computed, onMounted } from 'vue'
import { useRoute } from 'vue-router'
import { getSite } from '@/api'
import type { SiteAsset } from '@/api'
import { useAsync } from '@/composables/useAsync'
import { formatDateTime, shortId } from '@/utils/format'
import AsyncState from '@/components/AsyncState.vue'

const route = useRoute()
const id = route.params.id as string
const { data: site, loading, error, reload } = useAsync<SiteAsset>(() => getSite(id))

const runtime = computed(() => {
  if (!site.value) return '—'
  return (
    [site.value.cms, site.value.php_version ? `PHP ${site.value.php_version}` : '']
      .filter(Boolean)
      .join(' / ') || '未识别运行栈'
  )
})

onMounted(reload)
</script>

<template>
  <div class="page site-dossier">
    <header class="page-head">
      <div class="head-left">
        <RouterLink to="/sites" class="back-link">← 返回站点资产</RouterLink>
        <div class="dossier-kicker">SITE DOSSIER / READ ONLY</div>
        <h1 class="page-title">{{ site?.domain || '站点详情' }}</h1>
        <p class="page-subtitle">清册身份、父 Server 血缘与运行时事实</p>
      </div>
      <button class="btn btn-sm" type="button" :disabled="loading" @click="reload">刷新</button>
    </header>

    <AsyncState :loading="loading && !site" :error="error" @retry="reload">
      <template v-if="site">
        <section class="topology-plate">
          <div class="topology-node parent">
            <span>SERVER</span>
            <strong>{{ site.hostname }}</strong>
            <RouterLink :to="`/servers/${site.server_id}`" class="mono">
              {{ shortId(site.server_id) }} ↗
            </RouterLink>
          </div>
          <div class="topology-wire" aria-hidden="true"><span></span></div>
          <div class="topology-node current">
            <span>SITE</span>
            <strong>{{ site.domain }}</strong>
            <code>{{ shortId(site.id) }}</code>
          </div>
          <div class="topology-wire" aria-hidden="true"><span></span></div>
          <div class="topology-node runtime">
            <span>RUNTIME</span>
            <strong>{{ site.cms || '未识别 CMS' }}</strong>
            <code>{{ site.php_version ? `PHP ${site.php_version}` : 'PHP —' }}</code>
          </div>
        </section>

        <div class="dossier-grid">
          <section class="card facts-card">
            <div class="card-header">
              <span class="card-title">站点身份档案</span>
              <span class="faint">Agent 清册事实</span>
            </div>
            <dl>
              <div class="wide">
                <dt>Site UUID</dt>
                <dd>
                  <code>{{ site.id }}</code>
                </dd>
              </div>
              <div>
                <dt>域名</dt>
                <dd>{{ site.domain }}</dd>
              </div>
              <div>
                <dt>系统用户</dt>
                <dd>
                  <code>{{ site.system_user || '—' }}</code>
                </dd>
              </div>
              <div class="wide">
                <dt>文档根目录</dt>
                <dd>
                  <code>{{ site.doc_root }}</code>
                </dd>
              </div>
              <div>
                <dt>运行栈</dt>
                <dd>{{ runtime }}</dd>
              </div>
              <div>
                <dt>首次入册</dt>
                <dd>{{ formatDateTime(site.created_at) }}</dd>
              </div>
            </dl>
          </section>

          <aside class="card boundary-card">
            <div class="boundary-label">VISIBILITY BOUNDARY</div>
            <h2>只读清册投影</h2>
            <p>此页仅展示同组织且父 Server 仍活跃的站点事实。</p>
            <ul>
              <li>不包含 Worker 内部 labels</li>
              <li>不提供重扫、编辑或删除入口</li>
              <li>父 Server 不可见时本站点同步不可见</li>
            </ul>
            <RouterLink
              :to="{ name: 'sites', query: { server_id: site.server_id } }"
              class="server-sites-link"
            >
              查看该 Server 的全部站点 →
            </RouterLink>
            <RouterLink
              :to="{ name: 'events', query: { site_id: site.id } }"
              class="server-sites-link"
            >
              查看该 Site 的原始事件 →
            </RouterLink>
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
  letter-spacing: 0.15em;
  margin: var(--sp-3) 0 var(--sp-2);
}
.topology-plate {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 80px minmax(0, 1.25fr) 80px minmax(0, 1fr);
  align-items: stretch;
  margin-bottom: var(--sp-5);
  border: 1px solid var(--c-border-strong);
  background: var(--c-surface-1);
}
.topology-node {
  padding: var(--sp-5);
  min-width: 0;
}
.topology-node > span {
  display: block;
  color: var(--c-text-faint);
  font-family: var(--font-mono);
  font-size: var(--fs-xs);
  letter-spacing: 0.14em;
}
.topology-node strong {
  display: block;
  margin: var(--sp-3) 0 var(--sp-2);
  overflow: hidden;
  text-overflow: ellipsis;
}
.topology-node code,
.topology-node a {
  font-size: var(--fs-sm);
}
.topology-node.current {
  background: linear-gradient(
    135deg,
    color-mix(in srgb, var(--c-accent) 14%, var(--c-surface-2)),
    var(--c-surface-2)
  );
  border-inline: 1px solid var(--c-accent);
}
.topology-wire {
  display: flex;
  align-items: center;
  padding: 0 var(--sp-3);
}
.topology-wire span {
  position: relative;
  width: 100%;
  height: 1px;
  background: var(--c-border-strong);
}
.topology-wire span::after {
  content: '';
  position: absolute;
  right: -1px;
  top: -3px;
  width: 7px;
  height: 7px;
  border-top: 1px solid var(--c-accent);
  border-right: 1px solid var(--c-accent);
  transform: rotate(45deg);
}
.dossier-grid {
  display: grid;
  grid-template-columns: minmax(0, 2fr) minmax(260px, 0.8fr);
  gap: var(--sp-4);
}
.facts-card dl {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  margin: 0;
}
.facts-card dl > div {
  padding: var(--sp-4);
  border-top: 1px solid var(--c-border);
  min-width: 0;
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
  text-transform: uppercase;
  letter-spacing: 0.08em;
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
  margin: var(--sp-4) 0;
}
.server-sites-link {
  font-size: var(--fs-sm);
  font-weight: 600;
}
@media (max-width: 1100px) {
  .topology-plate {
    grid-template-columns: 1fr;
  }
  .topology-wire {
    min-height: 36px;
    padding: 0 var(--sp-5);
  }
  .topology-wire span {
    width: 1px;
    height: 100%;
    margin: 0 auto;
  }
  .topology-wire span::after {
    right: -3px;
    top: auto;
    bottom: 0;
    transform: rotate(135deg);
  }
  .topology-node.current {
    border-inline: 0;
    border-block: 1px solid var(--c-accent);
  }
  .dossier-grid {
    grid-template-columns: 1fr;
  }
}
</style>
