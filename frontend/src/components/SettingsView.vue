<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import OptionField from './OptionField.vue'
import { rpc } from '../rpc/client'
import type { OptionDescriptor, UpnpStatus } from '../types'

const props = defineProps<{
  globalOpts: Record<string, string>
  optionSpecs: OptionDescriptor[]
  metaError: string
  upnpStatus: UpnpStatus | null
}>()

const emit = defineEmits<{
  saved: [message: string]
  error: [message: string]
  refresh: []
}>()

interface CuratedEntry {
  name: string
  label?: string
}

interface CuratedGroup {
  id: string
  title: string
  hint?: string
  items: CuratedEntry[]
}

const CURATED_GROUPS: CuratedGroup[] = [
  {
    id: 'basic',
    title: '常规与分段',
    items: [
      { name: 'dir', label: '默认保存目录' },
      { name: 'max-concurrent-downloads', label: '最大同时下载数' },
      { name: 'split', label: '单任务分段数' },
      { name: 'max-connection-per-server', label: '单服务器最大连接数' },
      { name: 'min-split-size', label: '最小分段大小' },
      { name: 'max-overall-download-limit', label: '全局下载限速' },
      { name: 'max-overall-upload-limit', label: '全局上传限速' },
      { name: 'enable-eta-tail-split', label: 'ETA 动态尾段切分' }
    ]
  },
  {
    id: 'http',
    title: 'HTTP / TLS / 代理',
    items: [
      { name: 'enable-http2', label: '启用 HTTP/2' },
      { name: 'enable-http3', label: '启用 HTTP/3 (QUIC)' },
      { name: 'user-agent', label: 'User-Agent' },
      { name: 'referer', label: 'Referer' },
      { name: 'connect-timeout', label: '连接超时' },
      { name: 'timeout', label: '读写超时' },
      { name: 'max-tries', label: '最大重试次数' },
      { name: 'retry-wait', label: '重试等待秒数' },
      { name: 'all-proxy', label: '全局代理' },
      { name: 'all-proxy-user', label: '全局代理用户名' },
      { name: 'all-proxy-passwd', label: '全局代理密码' },
      { name: 'no-proxy', label: '代理排除列表' },
      { name: 'proxy-method', label: '代理方法' },
      { name: 'http-user', label: 'HTTP 用户名' },
      { name: 'http-passwd', label: 'HTTP 密码' },
      { name: 'min-tls-version', label: '最低 TLS 版本（启动项）' },
      { name: 'check-certificate', label: '校验证书（启动项）' },
      { name: 'ca-certificate', label: 'CA 证书路径（启动项）' }
    ]
  },
  {
    id: 'file',
    title: '文件、续传与校验',
    items: [
      { name: 'continue', label: '断点续传' },
      { name: 'always-resume', label: '始终尝试续传' },
      { name: 'allow-overwrite', label: '允许覆盖目标文件' },
      { name: 'auto-file-renaming', label: '自动重命名冲突文件' },
      { name: 'file-allocation', label: '文件预分配方式' },
      { name: 'no-file-allocation-limit', label: '跳过预分配阈值' },
      { name: 'realtime-chunk-checksum', label: '实时分块校验' },
      { name: 'disk-cache', label: '磁盘写缓存（启动项）' },
      { name: 'io-threads', label: '下载 I/O 线程数（启动项）' },
      { name: 'blocking-threads', label: '阻塞线程池大小（启动项）' },
      { name: 'resume-db', label: 'SQLite 续传库路径（启动项）' }
    ]
  },
  {
    id: 'bt',
    title: 'BitTorrent 与做种',
    hint: '原生调度策略、做种缓冲保护与启动项自动按当前构建能力展示。',
    items: [
      { name: 'bt-backend', label: 'BT 后端（启动项）' },
      { name: 'max-bt-download-limit', label: 'BT 总下载限速' },
      { name: 'max-bt-upload-limit', label: 'BT 总上传限速' },
      { name: 'seed-ratio', label: '做种分享率' },
      { name: 'seed-time', label: '做种时长（分钟）' },
      { name: 'bt-max-peers', label: '单任务最大节点数' },
      { name: 'bt-tracker', label: '附加 Tracker' },
      { name: 'bt-save-metadata', label: '保存 Magnet 元数据' },
      { name: 'bt-super-seeding', label: '超级做种（BEP 16）' },
      { name: 'bt-enable-peer-priority', label: 'BEP 40 节点优先级' },
      { name: 'bt-enable-smart-ban', label: '块级 Smart Ban' },
      { name: 'bt-enable-fast-ext', label: 'BEP 6 Fast Extension' },
      { name: 'bt-enable-tit-for-tat', label: 'Tit-for-Tat / 乐观解锁' },
      { name: 'bt-sequential-download', label: '顺序下载模式' },
      { name: 'bt-enable-endgame', label: 'Endgame 尾段抢块' },
      { name: 'bt-max-global-unchoked', label: '全局 Unchoke 上限' },
      { name: 'bt-ip-filter', label: 'IP 过滤' },
      { name: 'bt-seed-cache-size', label: '做种共享读缓存' },
      { name: 'bt-seed-choking-algorithm', label: '做种 Choking 策略' },
      { name: 'bt-enable-holepunch', label: 'BEP 55 NAT 打洞' },
      { name: 'bt-dht-enforce-bep42', label: 'BEP 42 DHT 校验（启动项）' },
      { name: 'enable-dht', label: '启用 DHT IPv4（启动项）' },
      { name: 'enable-dht6', label: '启用 DHT IPv6（启动项）' },
      { name: 'bt-enable-upnp', label: '启用 UPnP 映射（启动项）' },
      { name: 'bt-seed-buffer-guard', label: '启用做种缓冲保护' },
      { name: 'bt-seed-max-time-wait', label: 'TIME_WAIT 临界阈值' },
      { name: 'bt-seed-max-nonpaged-mib', label: '非分页池上限 MiB' },
      { name: 'bt-seed-max-tcp-fail-rate', label: '10s 建连失败增量阈值' },
      { name: 'bt-seed-min-avail-mem-mib', label: '最低可用物理内存 MiB' }
    ]
  },
  {
    id: 'other',
    title: 'Metalink / 日志与会话',
    items: [
      { name: 'follow-metalink', label: '自动跟随 Metalink' },
      { name: 'metalink-preferred-protocol', label: 'Metalink 首选协议' },
      { name: 'metalink-enable-unique-protocol', label: 'Metalink 单协议去重' },
      { name: 'log', label: '日志文件路径（启动项）' },
      { name: 'log-level', label: '文件日志级别' },
      { name: 'console-log-level', label: '控制台日志级别' },
      { name: 'save-session', label: '会话文件路径（启动项）' },
      { name: 'save-session-interval', label: '定时保存会话间隔（启动项）' },
      { name: 'auto-save-interval', label: '自动保存控制文件间隔' },
      { name: 'disable-ipv6', label: '禁用 IPv6（启动项）' },
      { name: 'socket-recv-buffer-size', label: 'Socket 接收缓冲区（启动项）' }
    ]
  }
]

const subTab = ref<'curated' | 'all'>('curated')
const searchQuery = ref('')
const selectedTag = ref('#all')
const filterHotOnly = ref(false)
const filterDirtyOnly = ref(false)
const filterReadOnlyOnly = ref(false)
const saving = ref(false)

const baseline = ref<Record<string, string>>({})
const draft = reactive<Record<string, string>>({})
const dirtyKeys = reactive(new Set<string>())

// Legacy fallback state when backend lacks aria2next.listOptions
const fallbackDraft = reactive<Record<string, string>>({})
const fallbackDirty = reactive(new Set<string>())

const createTorrentPath = ref('')
const createTorrentOutput = ref('')
const createTorrentTrackers = ref('')
const createTorrentPrivate = ref(false)
const createTorrentResult = ref('')

const specsByName = computed(() => {
  const map = new Map<string, OptionDescriptor>()
  for (const spec of props.optionSpecs) {
    map.set(spec.name, spec)
  }
  return map
})

const hasMetadata = computed(() => props.optionSpecs.length > 0)

function syncFromGlobalOpts(): void {
  const nextBase: Record<string, string> = {}
  for (const spec of props.optionSpecs) {
    nextBase[spec.name] = spec.writeOnly || spec.cumulative
      ? ''
      : (props.globalOpts[spec.name] ?? spec.defaultValue ?? '')
  }
  baseline.value = nextBase
  for (const spec of props.optionSpecs) {
    if (!dirtyKeys.has(spec.name)) {
      draft[spec.name] = nextBase[spec.name] ?? ''
    }
  }
  for (const [k, v] of Object.entries(props.globalOpts)) {
    if (!fallbackDirty.has(k)) {
      fallbackDraft[k] = v
    }
  }
}

watch(() => [props.globalOpts, props.optionSpecs], syncFromGlobalOpts, { immediate: true })

const availableTags = computed(() => {
  const set = new Set<string>()
  for (const spec of props.optionSpecs) {
    for (const tag of spec.tags) set.add(tag)
  }
  return ['#all', ...Array.from(set).sort()]
})

const visibleCuratedGroups = computed(() => {
  const map = specsByName.value
  return CURATED_GROUPS.map((group) => ({
    ...group,
    entries: group.items
      .map((item) => {
        const spec = map.get(item.name)
        return spec ? { spec, label: item.label ?? '' } : null
      })
      .filter((x): x is { spec: OptionDescriptor; label: string } => x !== null)
  })).filter((g) => g.entries.length > 0)
})

const filteredAllSpecs = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  return props.optionSpecs.filter((spec) => {
    if (selectedTag.value !== '#all' && !spec.tags.includes(selectedTag.value)) return false
    if (filterHotOnly.value && !spec.mutableGlobal) return false
    if (filterReadOnlyOnly.value && spec.mutableGlobal) return false
    if (filterDirtyOnly.value && !dirtyKeys.has(spec.name)) return false
    if (q) {
      const hay = `${spec.name} ${spec.shortName} ${spec.description} ${spec.tags.join(' ')}`.toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })
})

const dirtyCount = computed(() => (hasMetadata.value ? dirtyKeys.size : fallbackDirty.size))

const fallbackKeys = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  return Object.keys(props.globalOpts)
    .sort()
    .filter((k) => !q || k.toLowerCase().includes(q))
})

function onFieldInput(spec: OptionDescriptor, next: string): void {
  draft[spec.name] = next
  if (spec.writeOnly) {
    if (next !== '') dirtyKeys.add(spec.name)
    else dirtyKeys.delete(spec.name)
    return
  }
  if (spec.cumulative) {
    if (next.trim() !== '') dirtyKeys.add(spec.name)
    else dirtyKeys.delete(spec.name)
    return
  }
  if (next !== (baseline.value[spec.name] ?? '')) {
    dirtyKeys.add(spec.name)
  } else {
    dirtyKeys.delete(spec.name)
  }
}

function onFallbackInput(key: string, next: string): void {
  fallbackDraft[key] = next
  if (next !== (props.globalOpts[key] ?? '')) {
    fallbackDirty.add(key)
  } else {
    fallbackDirty.delete(key)
  }
}

function resetDraft(): void {
  dirtyKeys.clear()
  fallbackDirty.clear()
  syncFromGlobalOpts()
}

async function saveChanges(): Promise<void> {
  if (saving.value || dirtyCount.value === 0) return
  const payload: Record<string, string> = {}
  if (hasMetadata.value) {
    for (const name of dirtyKeys) {
      payload[name] = draft[name] ?? ''
    }
  } else {
    for (const name of fallbackDirty) {
      payload[name] = fallbackDraft[name] ?? ''
    }
  }
  saving.value = true
  try {
    await rpc.changeGlobalOption(payload)
    const count = Object.keys(payload).length
    for (const name of Object.keys(payload)) {
      const spec = specsByName.value.get(name)
      if (spec?.writeOnly || spec?.cumulative) {
        draft[name] = ''
      }
      dirtyKeys.delete(name)
      fallbackDirty.delete(name)
    }
    emit('saved', `已保存 ${count} 项全局设置并写回配置文件（--no-conf 时不落盘）`)
    emit('refresh')
  } catch (err) {
    emit('error', err instanceof Error ? err.message : String(err))
  } finally {
    saving.value = false
  }
}

async function onCreateTorrent(): Promise<void> {
  try {
    const trackers = createTorrentTrackers.value
      .split(/\r?\n|,/)
      .map((s) => s.trim())
      .filter(Boolean)
    const res = await rpc.createTorrent({
      path: createTorrentPath.value.trim(),
      output: createTorrentOutput.value.trim(),
      trackers,
      private: createTorrentPrivate.value
    })
    createTorrentResult.value = `已生成 ${res.output}（infoHash: ${res.infoHash}，${res.pieces} 块）`
    emit('saved', '种子创建成功')
  } catch (err) {
    emit('error', err instanceof Error ? err.message : String(err))
  }
}
</script>

<template>
  <div class="settings-shell">
    <div class="settings-header-bar">
      <div>
        <h3 style="margin: 0 0 4px">全局下载设置</h3>
        <div class="task-meta">
          仅提交实际修改项；保存后立即生效并写回 <code>aria2-next.conf</code> 或 <code>--conf-path</code>（<code>--no-conf</code> 时不落盘）。
        </div>
      </div>
      <div class="settings-header-actions">
        <span v-if="dirtyCount > 0" class="opt-pill opt-pill-dirty">未保存 {{ dirtyCount }} 项</span>
        <button class="btn" :disabled="dirtyCount === 0 || saving" @click="resetDraft">
          放弃修改
        </button>
        <button class="btn" :disabled="saving" @click="emit('refresh')">刷新</button>
        <button
          class="btn btn-primary"
          :disabled="dirtyCount === 0 || saving"
          @click="saveChanges"
        >
          {{ saving ? '保存中…' : `保存修改 (${dirtyCount})` }}
        </button>
      </div>
    </div>

    <div v-if="metaError" class="settings-banner">
      无法拉取 <code>aria2next.listOptions</code>（可能连接了旧版后端）：{{ metaError }}。已回退为基础键值编辑模式。
    </div>

    <template v-if="hasMetadata">
      <div class="subtab-bar">
        <button
          class="subtab-btn"
          :class="{ active: subTab === 'curated' }"
          @click="subTab = 'curated'"
        >
          高频精选面板
        </button>
        <button
          class="subtab-btn"
          :class="{ active: subTab === 'all' }"
          @click="subTab = 'all'"
        >
          全部选项（{{ optionSpecs.length }}）
        </button>
      </div>

      <template v-if="subTab === 'curated'">
        <section v-for="group in visibleCuratedGroups" :key="group.id" class="settings-section">
          <div class="settings-section-head">
            <h4>{{ group.title }}</h4>
            <span v-if="group.hint" class="task-meta">{{ group.hint }}</span>
          </div>
          <div class="opt-grid">
            <OptionField
              v-for="entry in group.entries"
              :key="entry.spec.name"
              :spec="entry.spec"
              :label="entry.label"
              :model-value="draft[entry.spec.name] ?? ''"
              :readonly="!entry.spec.mutableGlobal"
              :dirty="dirtyKeys.has(entry.spec.name)"
              @update:model-value="onFieldInput(entry.spec, $event)"
            />
          </div>
        </section>
      </template>

      <template v-else>
        <section class="settings-section">
          <div class="filter-bar">
            <input
              v-model="searchQuery"
              class="filter-search"
              placeholder="搜索选项名、短参数、说明或标签…"
            />
            <label class="filter-check">
              <input v-model="filterHotOnly" type="checkbox" />
              仅可热改
            </label>
            <label class="filter-check">
              <input v-model="filterDirtyOnly" type="checkbox" />
              仅已修改
            </label>
            <label class="filter-check">
              <input v-model="filterReadOnlyOnly" type="checkbox" />
              仅启动项/只读
            </label>
            <span class="task-meta">匹配 {{ filteredAllSpecs.length }} / {{ optionSpecs.length }}</span>
          </div>

          <div class="tag-chips">
            <button
              v-for="tag in availableTags"
              :key="tag"
              type="button"
              class="chip"
              :class="{ active: selectedTag === tag }"
              @click="selectedTag = tag"
            >
              {{ tag === '#all' ? '全部' : tag }}
            </button>
          </div>

          <div v-if="filteredAllSpecs.length === 0" class="empty-state" style="padding: 32px 16px">
            没有匹配的选项
          </div>
          <div v-else class="opt-grid">
            <OptionField
              v-for="spec in filteredAllSpecs"
              :key="spec.name"
              :spec="spec"
              :model-value="draft[spec.name] ?? ''"
              :readonly="!spec.mutableGlobal"
              :dirty="dirtyKeys.has(spec.name)"
              show-tags
              @update:model-value="onFieldInput(spec, $event)"
            />
          </div>
        </section>
      </template>
    </template>

    <section v-else class="settings-section">
      <div class="filter-bar">
        <input v-model="searchQuery" class="filter-search" placeholder="过滤全局配置键名…" />
      </div>
      <div class="opt-grid">
        <div
          v-for="key in fallbackKeys"
          :key="key"
          class="opt-field"
          :class="{ 'is-dirty': fallbackDirty.has(key) }"
        >
          <div class="opt-head">
            <code class="opt-name">{{ key }}</code>
            <span v-if="fallbackDirty.has(key)" class="opt-pill opt-pill-dirty">已修改</span>
          </div>
          <div class="opt-control">
            <input
              :value="fallbackDraft[key] ?? ''"
              @input="onFallbackInput(key, ($event.target as HTMLInputElement).value)"
            />
          </div>
        </div>
      </div>
    </section>

    <section v-if="upnpStatus !== null" class="settings-section">
      <h4 style="margin-top: 0">制作种子（createTorrent）</h4>
      <div class="opt-grid">
        <div class="field">
          <label>源路径（文件或目录）</label>
          <input v-model="createTorrentPath" placeholder="例如 D:\data\folder" />
        </div>
        <div class="field">
          <label>输出 .torrent 路径</label>
          <input v-model="createTorrentOutput" placeholder="例如 D:\out\sample.torrent" />
        </div>
        <div class="field" style="grid-column: 1 / -1">
          <label>Tracker 列表（逗号或换行分隔，可选）</label>
          <input v-model="createTorrentTrackers" placeholder="http://tracker.example/announce" />
        </div>
      </div>
      <label class="filter-check" style="margin-bottom: 10px">
        <input v-model="createTorrentPrivate" type="checkbox" />
        设为私有种子（private=1）
      </label>
      <div style="display: flex; gap: 8px; align-items: center; margin-bottom: 16px">
        <button class="btn" @click="onCreateTorrent">生成 .torrent</button>
        <span v-if="createTorrentResult" class="task-meta">{{ createTorrentResult }}</span>
      </div>

      <h4>端口映射状态（UPnP / PCP / NAT-PMP，只读）</h4>
      <div class="task-meta" style="margin-bottom: 8px">
        <span>状态：{{ upnpStatus.enabled ? '已启用' : '未启用' }}</span>
        <span>（<code>--bt-enable-upnp</code> 仅支持启动时配置）</span>
      </div>
      <div v-if="upnpStatus.enabled && upnpStatus.mappings.length === 0" class="task-meta">
        当前暂无活跃端口映射记录。
      </div>
      <div
        v-for="(m, idx) in upnpStatus.mappings"
        :key="idx"
        class="task-meta"
        style="padding: 4px 0; border-top: 1px solid var(--border)"
      >
        <span class="tag">{{ m.method || 'upnp' }}</span>
        <span>{{ m.protocol }} {{ m.internalPort }} → {{ m.externalPort }}</span>
        <span>{{ m.state }}</span>
        <span v-if="Number(m.leaseRemaining) > 0">剩余 {{ m.leaseRemaining }}s</span>
        <span v-if="m.error" style="color: var(--danger)">{{ m.error }}</span>
      </div>
    </section>
  </div>
</template>
