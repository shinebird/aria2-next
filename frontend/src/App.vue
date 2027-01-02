<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import ReplaceUriModal from './components/ReplaceUriModal.vue'
import SettingsView from './components/SettingsView.vue'
import TaskDetailModal from './components/TaskDetailModal.vue'
import TaskModal, { type ModalMode } from './components/TaskModal.vue'
import { rpc } from './rpc/client'
import type {
  GlobalStat,
  OptionDescriptor,
  SeedPressureStatus,
  TaskStatus,
  UpnpStatus,
  VersionInfo
} from './types'
import { formatBytes, formatEta, formatSpeed, progressPercent, taskDisplayName } from './utils/format'
import {
  hasDesktopShell,
  notifyDesktop,
  onDesktopMessage,
  openLocalPath,
  revealInExplorer
} from './utils/desktop'

type Tab = 'active' | 'waiting' | 'paused' | 'stopped' | 'settings'

const desktop = hasDesktopShell()

const tab = ref<Tab>('active')
const connected = ref(false)
const version = ref<VersionInfo | null>(null)
const stat = ref<GlobalStat>({
  downloadSpeed: '0',
  uploadSpeed: '0',
  numActive: '0',
  numWaiting: '0',
  numStopped: '0'
})
const activeTasks = ref<TaskStatus[]>([])
const waitingTasks = ref<TaskStatus[]>([])
const stoppedTasks = ref<TaskStatus[]>([])
const globalOpts = ref<Record<string, string>>({})
const optionSpecs = ref<OptionDescriptor[]>([])
const metaError = ref('')
const upnpStatus = ref<UpnpStatus | null>(null)
const seedPressure = ref<SeedPressureStatus | null>(null)

const trackerPanelGid = ref<string | null>(null)
const newTrackerUrl = ref('')
const newTrackerTier = ref('0')

const modalMode = ref<ModalMode | null>(null)
const modalGid = ref('')
const modalDir = ref('')
const modalOut = ref('')
const modalUris = ref<string[]>([])
const replacementGid = ref('')
const replacementTask = computed(() => pausedTasks.value.find(t => t.gid === replacementGid.value))
const detailGid = ref<string | null>(null)
const pickedDir = ref('')
let prevActiveGids = new Map<string, string>()
let stopDesktopListener: (() => void) | null = null

const toast = ref<{ msg: string; error: boolean } | null>(null)
let toastTimer: number | null = null
let pollTimer: number | null = null

const pausedTasks = computed(() => waitingTasks.value.filter((t) => t.status === 'paused'))
const queuedTasks = computed(() => waitingTasks.value.filter((t) => t.status === 'waiting'))

const visibleTasks = computed(() => {
  if (tab.value === 'active') return activeTasks.value
  if (tab.value === 'waiting') return queuedTasks.value
  if (tab.value === 'paused') return pausedTasks.value
  if (tab.value === 'stopped') return stoppedTasks.value
  return []
})

const detailTask = computed(() => {
  if (!detailGid.value) return null
  return (
    activeTasks.value.find((t) => t.gid === detailGid.value) ??
    waitingTasks.value.find((t) => t.gid === detailGid.value) ??
    stoppedTasks.value.find((t) => t.gid === detailGid.value) ??
    null
  )
})

const seedPressureLabel = computed(() => {
  const sp = seedPressure.value
  if (!sp || !sp.enabled) return ''
  if (sp.level === 'critical') return `缓冲 紧张 (${sp.reason})`
  if (sp.level === 'soft') return `缓冲 预警 (${sp.reason})`
  return sp.sampled ? '缓冲 正常' : '缓冲 待机'
})

const seedPressureTooltip = computed(() => {
  const sp = seedPressure.value
  if (!sp) return ''
  if (!sp.sampled) return '尚无活跃做种/监听任务，暂未采样'
  const lines = [`状态: ${sp.level} (${sp.reason})`, `TIME_WAIT: ${sp.timeWaitCount}`]
  if (Number(sp.nonpagedUsedBytes) > 0) {
    const used = formatBytes(sp.nonpagedUsedBytes)
    const lim = Number(sp.nonpagedLimitBytes) > 0 ? ` / ${formatBytes(sp.nonpagedLimitBytes)}` : ''
    lines.push(`非分页池: ${used}${lim}`)
  }
  if (Number(sp.availPhysBytes) > 0) {
    lines.push(`可用内存: ${formatBytes(sp.availPhysBytes)} / ${formatBytes(sp.totalPhysBytes)}`)
  }
  return lines.join('\n')
})

function showToast(msg: string, error = false): void {
  toast.value = { msg, error }
  if (toastTimer !== null) window.clearTimeout(toastTimer)
  toastTimer = window.setTimeout(() => {
    toast.value = null
  }, 3000)
}

async function ensureOptionSpecs(): Promise<void> {
  if (optionSpecs.value.length > 0) return
  try {
    optionSpecs.value = await rpc.listOptions()
    metaError.value = ''
  } catch (err) {
    metaError.value = err instanceof Error ? err.message : String(err)
  }
}

async function refresh(): Promise<void> {
  try {
    const [gs, act, wait, stop, sp] = await Promise.all([
      rpc.getGlobalStat(),
      rpc.tellActive(),
      rpc.tellWaiting(0, 200),
      rpc.tellStopped(0, 200),
      rpc.getSeedPressure().catch(() => null)
    ])
    stat.value = gs
    seedPressure.value = sp
    if (desktop) {
      for (const t of stop) {
        if (t.status === 'complete' && prevActiveGids.has(t.gid)) {
          notifyDesktop('下载完成', prevActiveGids.get(t.gid) ?? taskDisplayName(t))
        }
      }
      const nextActive = new Map<string, string>()
      for (const t of act) nextActive.set(t.gid, taskDisplayName(t))
      prevActiveGids = nextActive
    }
    activeTasks.value = act
    waitingTasks.value = wait
    if (!replacementTask.value) replacementGid.value = ''
    stoppedTasks.value = stop
    if (!version.value) {
      version.value = await rpc.getVersion()
    }
    connected.value = true
  } catch (err) {
    connected.value = false
    if (err instanceof Error && err.message.includes('Unauthorized')) {
      modalMode.value = 'rpc'
    }
  }
}

async function loadSettings(): Promise<void> {
  try {
    const [opts, upnp] = await Promise.all([
      rpc.getGlobalOption(),
      rpc.getUpnpStatus().catch(() => null),
      ensureOptionSpecs()
    ])
    globalOpts.value = opts
    upnpStatus.value = upnp
  } catch (err) {
    showToast(err instanceof Error ? err.message : String(err), true)
  }
}

function selectTab(next: Tab): void {
  tab.value = next
  if (next === 'settings') void loadSettings()
}

function openNewModal(): void {
  void ensureOptionSpecs()
  modalMode.value = 'new'
}

function openDetailModal(task: TaskStatus): void {
  void ensureOptionSpecs()
  detailGid.value = task.gid
}

function taskTrackers(task: TaskStatus): Array<{ url: string; tier: number }> {
  const list = task.bittorrent?.announceList ?? []
  const out: Array<{ url: string; tier: number }> = []
  list.forEach((group, tier) => {
    for (const url of group) {
      out.push({ url, tier })
    }
  })
  return out
}

function toggleTrackerPanel(task: TaskStatus): void {
  if (trackerPanelGid.value === task.gid) {
    trackerPanelGid.value = null
    return
  }
  trackerPanelGid.value = task.gid
  newTrackerUrl.value = ''
  newTrackerTier.value = '0'
}

async function onAddTracker(gid: string): Promise<void> {
  const url = newTrackerUrl.value.trim()
  if (!url) {
    showToast('请输入 Tracker URL', true)
    return
  }
  try {
    const tier = Math.max(0, Number.parseInt(newTrackerTier.value, 10) || 0)
    const res = await rpc.addTracker(gid, url, tier)
    newTrackerUrl.value = ''
    showToast(res === 'OK' ? '已添加 Tracker' : 'Tracker 已存在')
    await refresh()
  } catch (err) {
    showToast(err instanceof Error ? err.message : String(err), true)
  }
}

async function onRemoveTracker(gid: string, url: string): Promise<void> {
  try {
    const res = await rpc.removeTracker(gid, url)
    showToast(res === 'OK' ? '已移除 Tracker' : 'Tracker 正在请求中或不存在', res !== 'OK')
    await refresh()
  } catch (err) {
    showToast(err instanceof Error ? err.message : String(err), true)
  }
}

async function openChangeUri(task: TaskStatus): Promise<void> {
  try {
    const uris = await rpc.getUris(task.gid)
    modalGid.value = task.gid
    modalUris.value = uris.map((u) => u.uri)
    detailGid.value = null
    if (task.status === 'paused' && uris.length && uris.every(u => /^https?:\/\//i.test(u.uri))) {
      replacementGid.value = task.gid
    } else {
      modalMode.value = 'changeUri'
    }
  } catch (err) {
    showToast(err instanceof Error ? err.message : String(err), true)
  }
}

function openRelocate(task: TaskStatus): void {
  const leaf = task.files?.[0]?.path?.split(/[/\\]/).pop() ?? ''
  modalGid.value = task.gid
  modalDir.value = task.dir
  modalOut.value = task.bittorrent ? '' : leaf
  modalMode.value = 'relocate'
}

async function onSubmitNew(payload: {
  uris: string[]
  torrentBase64: string
  metalinkBase64: string
  options: Record<string, string>
}): Promise<void> {
  try {
    if (payload.torrentBase64) {
      await rpc.addTorrent(payload.torrentBase64, payload.options)
    } else if (payload.metalinkBase64) {
      await rpc.addMetalink(payload.metalinkBase64, payload.options)
    } else if (payload.uris.length > 0) {
      await rpc.addUri(payload.uris, payload.options)
    } else {
      showToast('请输入链接或选择 .torrent / .metalink 文件', true)
      return
    }
    modalMode.value = null
    showToast('已添加任务')
    await refresh()
  } catch (err) {
    showToast(err instanceof Error ? err.message : String(err), true)
  }
}

async function onSubmitChangeUri(payload: {
  gid: string
  delUris: string[]
  addUris: string[]
}): Promise<void> {
  try {
    if (!payload.addUris.length || payload.addUris.some(raw => {
      try {
        const u = new URL(raw)
        return !u.hostname || !['http:', 'https:', 'ftp:', 'ftps:', 'sftp:'].includes(u.protocol) || /\s/.test(raw)
      } catch { return true }
    })) throw new Error('请输入有效的下载地址')
    const [removed, added] = await rpc.changeUri(payload.gid, payload.delUris, payload.addUris, 0)
    if (removed !== payload.delUris.length || added !== payload.addUris.length) {
      throw new Error('地址列表已变化，请重新打开检查')
    }
    modalMode.value = null
    showToast('已更换下载地址并同步断点')
    await refresh()
  } catch (err) {
    showToast(err instanceof Error ? err.message : String(err), true)
  }
}

async function onSubmitRelocate(payload: {
  gid: string
  dir?: string
  out?: string
}): Promise<void> {
  try {
    await rpc.relocate(payload.gid, { dir: payload.dir, out: payload.out })
    modalMode.value = null
    showToast('已更新文件路径与 resume.db')
    await refresh()
  } catch (err) {
    showToast(err instanceof Error ? err.message : String(err), true)
  }
}

function onSubmitRpc(payload: { endpoint: string; token: string }): void {
  rpc.token = payload.token
  optionSpecs.value = []
  metaError.value = ''
  if (payload.endpoint) rpc.endpoint = payload.endpoint
  modalMode.value = null
  showToast('已更新 RPC 设置')
  void refresh()
}

async function runAction(fn: () => Promise<unknown>, okMsg: string): Promise<void> {
  try {
    await fn()
    showToast(okMsg)
    await refresh()
  } catch (err) {
    showToast(err instanceof Error ? err.message : String(err), true)
  }
}

onMounted(() => {
  rpc.onStatusChange = (ok) => {
    connected.value = ok
    if (ok) void refresh()
  }
  stopDesktopListener = onDesktopMessage((msg) => {
    if (msg.type === 'pickedDir' && msg.path) {
      pickedDir.value = msg.path
    } else if (msg.type === 'torrentDrop' && msg.data) {
      void runAction(() => rpc.addTorrent(msg.data!), `已拖入种子：${msg.name ?? 'torrent'}`)
    }
  })
  rpc.connect()
  void refresh()
  pollTimer = window.setInterval(() => {
    void refresh()
  }, 1000)
})

onBeforeUnmount(() => {
  if (pollTimer !== null) window.clearInterval(pollTimer)
  if (toastTimer !== null) window.clearTimeout(toastTimer)
  stopDesktopListener?.()
  rpc.disconnect()
})
</script>

<template>
  <div class="layout">
    <aside class="sidebar">
      <div class="brand">
        <span class="brand-dot" :class="{ offline: !connected }" />
        <span>aria2-next</span>
      </div>

      <button class="nav-item" :class="{ active: tab === 'active' }" @click="selectTab('active')">
        <span>正在下载</span>
        <span class="badge">{{ activeTasks.length }}</span>
      </button>
      <button class="nav-item" :class="{ active: tab === 'waiting' }" @click="selectTab('waiting')">
        <span>等待中</span>
        <span class="badge">{{ queuedTasks.length }}</span>
      </button>
      <button class="nav-item" :class="{ active: tab === 'paused' }" @click="selectTab('paused')">
        <span>已暂停</span>
        <span class="badge">{{ pausedTasks.length }}</span>
      </button>
      <button class="nav-item" :class="{ active: tab === 'stopped' }" @click="selectTab('stopped')">
        <span>已完成 / 停止</span>
        <span class="badge">{{ stoppedTasks.length }}</span>
      </button>
      <button class="nav-item" :class="{ active: tab === 'settings' }" @click="selectTab('settings')">
        <span>全局设置</span>
      </button>

      <div class="sidebar-footer">
        <div>↓ {{ formatSpeed(stat.downloadSpeed) }}</div>
        <div>↑ {{ formatSpeed(stat.uploadSpeed) }}</div>
        <div v-if="version">v{{ version.version }}</div>
      </div>
    </aside>

    <div class="main">
      <header class="toolbar">
        <button class="btn btn-primary" @click="openNewModal">+ 新建任务</button>
        <button class="btn" @click="runAction(() => rpc.unpauseAll(), '已全部继续')">全部开始</button>
        <button class="btn" @click="runAction(() => rpc.pauseAll(), '已全部暂停')">全部暂停</button>
        <button class="btn" @click="runAction(() => rpc.purgeDownloadResult(), '已清空停止列表')">
          清空已完成
        </button>
        <button class="btn" @click="runAction(() => rpc.saveSession(), '已保存会话')">
          保存会话
        </button>
        <div class="toolbar-spacer" />
        <span
          v-if="seedPressure && seedPressure.enabled"
          class="pressure-pill"
          :class="seedPressure.level"
          :title="seedPressureTooltip"
        >
          {{ seedPressureLabel }}
        </span>
        <button class="btn" @click="modalMode = 'rpc'">
          {{ connected ? 'RPC 已连接' : 'RPC 未连接' }}
        </button>
      </header>

      <main class="content">
        <SettingsView
          v-if="tab === 'settings'"
          :global-opts="globalOpts"
          :option-specs="optionSpecs"
          :meta-error="metaError"
          :upnp-status="upnpStatus"
          @saved="(msg) => showToast(msg, false)"
          @error="(msg) => showToast(msg, true)"
          @refresh="loadSettings"
        />

        <template v-else>
          <div v-if="visibleTasks.length === 0" class="empty-state">当前列表暂无任务</div>
          <div v-for="task in visibleTasks" :key="task.gid" class="task-card">
            <div class="task-header">
              <div class="task-title" :title="taskDisplayName(task)">
                {{ taskDisplayName(task) }}
              </div>
              <div class="task-actions">
                <button class="btn btn-sm" @click="openDetailModal(task)">详情</button>
                <button
                  v-if="task.status === 'active'"
                  class="btn btn-sm"
                  @click="runAction(() => rpc.pause(task.gid), '已暂停')"
                >
                  暂停
                </button>
                <button
                  v-if="task.status === 'paused' || task.status === 'waiting'"
                  class="btn btn-sm btn-primary"
                  @click="runAction(() => rpc.unpause(task.gid), '已恢复')"
                >
                  开始
                </button>
                <button
                  v-if="!task.bittorrent && (task.status === 'paused' || task.status === 'waiting')"
                  class="btn btn-sm"
                  @click="openChangeUri(task)"
                >
                  {{ task.status === 'paused' ? '更新下载链接' : '编辑地址' }}
                </button>
                <button
                  v-if="task.bittorrent && task.status !== 'removed' && task.status !== 'error'"
                  class="btn btn-sm"
                  @click="toggleTrackerPanel(task)"
                >
                  Tracker
                </button>
                <button
                  v-if="task.status === 'paused' || task.status === 'waiting'"
                  class="btn btn-sm"
                  @click="openRelocate(task)"
                >
                  移文件
                </button>
                <button
                  v-if="desktop && task.files?.[0]?.path"
                  class="btn btn-sm"
                  @click="revealInExplorer(task.files[0].path)"
                >
                  定位
                </button>
                <button
                  v-if="desktop && task.status === 'complete' && task.files?.[0]?.path"
                  class="btn btn-sm"
                  @click="openLocalPath(task.files[0].path)"
                >
                  打开
                </button>
                <button
                  v-if="task.status === 'complete' || task.status === 'error' || task.status === 'removed'"
                  class="btn btn-sm btn-danger"
                  @click="runAction(() => rpc.removeDownloadResult(task.gid), '已移除记录')"
                >
                  移除记录
                </button>
                <button
                  v-else
                  class="btn btn-sm btn-danger"
                  @click="runAction(() => rpc.remove(task.gid), '已移除任务')"
                >
                  删除
                </button>
              </div>
            </div>

            <div class="progress-track">
              <div
                class="progress-fill"
                :class="task.status"
                :style="{ width: `${progressPercent(task.totalLength, task.completedLength).toFixed(1)}%` }"
              />
            </div>

            <div class="task-meta">
              <span>{{ progressPercent(task.totalLength, task.completedLength).toFixed(1) }}%</span>
              <span>{{ formatBytes(task.completedLength) }} / {{ formatBytes(task.totalLength) }}</span>
              <span v-if="task.status === 'active'">↓ {{ formatSpeed(task.downloadSpeed) }}</span>
              <span v-if="task.status === 'active' && Number(task.uploadSpeed) > 0">
                ↑ {{ formatSpeed(task.uploadSpeed ?? 0) }}
              </span>
              <span v-if="task.status === 'active'">
                ETA {{ formatEta(task.totalLength, task.completedLength, task.downloadSpeed) }}
              </span>
              <span v-if="task.btBackend" class="tag">BT: {{ task.btBackend }}</span>
              <span v-if="task.scrapeSeeders !== undefined" class="tag">
                S/L: {{ task.scrapeSeeders }}/{{ task.scrapeLeechers ?? '0' }}
              </span>
              <span v-if="task.errorMessage" style="color: var(--danger)">{{ task.errorMessage }}</span>
              <span class="tag">{{ task.gid }}</span>
            </div>
            <div
              v-if="trackerPanelGid === task.gid && task.bittorrent"
              style="
                margin-top: 8px;
                padding: 8px;
                border-top: 1px solid var(--border);
                display: flex;
                flex-direction: column;
                gap: 6px;
              "
            >
              <div style="display: flex; gap: 6px; align-items: center">
                <input
                  v-model="newTrackerUrl"
                  placeholder="http(s):// 或 udp:// Tracker URL"
                  style="flex: 1"
                />
                <input v-model="newTrackerTier" placeholder="tier" style="width: 56px" />
                <button class="btn btn-sm btn-primary" @click="onAddTracker(task.gid)">添加</button>
              </div>
              <div v-if="taskTrackers(task).length === 0" class="task-meta">暂无 Tracker</div>
              <div
                v-for="tr in taskTrackers(task)"
                :key="`${tr.tier}:${tr.url}`"
                class="task-meta"
                style="justify-content: space-between; display: flex; gap: 8px; align-items: center"
              >
                <span style="word-break: break-all">[tier {{ tr.tier }}] {{ tr.url }}</span>
                <button class="btn btn-sm" @click="onRemoveTracker(task.gid, tr.url)">删除</button>
              </div>
            </div>
          </div>
        </template>
      </main>
    </div>

    <TaskModal
      :mode="modalMode"
      :gid="modalGid"
      :initial-dir="modalDir"
      :initial-out="modalOut"
      :initial-uris="modalUris"
      :initial-endpoint="rpc.endpoint"
      :initial-token="rpc.token"
      :picked-dir="pickedDir"
      :option-specs="optionSpecs"
      @close="modalMode = null"
      @submit-new="onSubmitNew"
      @submit-change-uri="onSubmitChangeUri"
      @submit-relocate="onSubmitRelocate"
      @submit-rpc="onSubmitRpc"
    />

    <ReplaceUriModal
      v-if="replacementTask"
      :key="replacementTask.gid"
      :task="replacementTask"
      :original="modalUris"
      @close="replacementGid = ''"
      @updated="(resume) => { replacementGid = ''; showToast(resume ? '链接已更新，任务已加入队列' : '链接已更新，任务保持暂停'); refresh() }"
    />

    <TaskDetailModal
      @replace="openChangeUri"
      :task="detailTask"
      :option-specs="optionSpecs"
      @close="detailGid = null"
      @changed="refresh"
      @notify="(msg, error) => showToast(msg, error ?? false)"
    />

    <div v-if="toast" class="toast" :class="{ error: toast.error }">{{ toast.msg }}</div>
  </div>
</template>
