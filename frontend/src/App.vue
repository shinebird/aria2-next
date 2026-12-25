<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import TaskModal, { type ModalMode } from './components/TaskModal.vue'
import { rpc } from './rpc/client'
import type { GlobalStat, SeedPressureStatus, TaskStatus, UpnpStatus, VersionInfo } from './types'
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
const settingsDir = ref('')
const settingsMaxConcurrent = ref('')
const settingsDownLimit = ref('')
const settingsUpLimit = ref('')
const settingsEtaSplit = ref('true')
const settingsSuperSeeding = ref('false')
const settingsPeerPriority = ref('true')
const settingsSmartBan = ref('true')
const settingsFastExt = ref('true')
const settingsTitForTat = ref('true')
const settingsSequential = ref('false')
const settingsEndgame = ref('true')
const settingsMaxGlobalUnchoked = ref('16')
const settingsIpFilter = ref('')
const settingsSeedCacheSize = ref('16M')
const settingsSeedChoking = ref('round_robin')
const settingsHolepunch = ref('true')
const settingsDhtBep42 = ref('false')
const createTorrentPath = ref('')
const createTorrentOutput = ref('')
const createTorrentTrackers = ref('')
const createTorrentPrivate = ref(false)
const createTorrentResult = ref('')
const trackerPanelGid = ref<string | null>(null)
const newTrackerUrl = ref('')
const newTrackerTier = ref('0')
const settingsSeedGuard = ref('true')
const settingsMaxTimeWait = ref('12000')
const settingsMaxNonpaged = ref('0')
const settingsMaxTcpFail = ref('0')
const settingsMinAvailMem = ref('0')
const seedPressure = ref<SeedPressureStatus | null>(null)
const hasSeedGuardOpts = ref(false)
const hasBtSchedOpts = ref(false)
const upnpStatus = ref<UpnpStatus | null>(null)

const modalMode = ref<ModalMode | null>(null)
const modalGid = ref('')
const modalDir = ref('')
const modalOut = ref('')
const modalUris = ref<string[]>([])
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
      rpc.getUpnpStatus().catch(() => null)
    ])
    globalOpts.value = opts
    upnpStatus.value = upnp
    settingsDir.value = opts.dir ?? ''
    settingsMaxConcurrent.value = opts['max-concurrent-downloads'] ?? ''
    settingsDownLimit.value = opts['max-overall-download-limit'] ?? ''
    settingsUpLimit.value = opts['max-overall-upload-limit'] ?? ''
    settingsEtaSplit.value = opts['enable-eta-tail-split'] ?? 'true'
    hasBtSchedOpts.value =
      'bt-super-seeding' in opts ||
      'bt-enable-peer-priority' in opts ||
      'bt-enable-smart-ban' in opts ||
      'bt-enable-fast-ext' in opts ||
      'bt-enable-tit-for-tat' in opts ||
      'bt-sequential-download' in opts ||
      'bt-enable-endgame' in opts ||
      'bt-max-global-unchoked' in opts ||
      'bt-ip-filter' in opts ||
      'bt-seed-cache-size' in opts ||
      'bt-seed-choking-algorithm' in opts ||
      'bt-enable-holepunch' in opts ||
      'bt-dht-enforce-bep42' in opts
    if (hasBtSchedOpts.value) {
      settingsSuperSeeding.value = opts['bt-super-seeding'] ?? 'false'
      settingsPeerPriority.value = opts['bt-enable-peer-priority'] ?? 'true'
      settingsSmartBan.value = opts['bt-enable-smart-ban'] ?? 'true'
      settingsFastExt.value = opts['bt-enable-fast-ext'] ?? 'true'
      settingsTitForTat.value = opts['bt-enable-tit-for-tat'] ?? 'true'
      settingsSequential.value = opts['bt-sequential-download'] ?? 'false'
      settingsEndgame.value = opts['bt-enable-endgame'] ?? 'true'
      settingsMaxGlobalUnchoked.value = opts['bt-max-global-unchoked'] ?? '16'
      settingsIpFilter.value = opts['bt-ip-filter'] ?? ''
      settingsSeedCacheSize.value = opts['bt-seed-cache-size'] ?? '16M'
      settingsSeedChoking.value = opts['bt-seed-choking-algorithm'] ?? 'round_robin'
      settingsHolepunch.value = opts['bt-enable-holepunch'] ?? 'true'
      settingsDhtBep42.value = opts['bt-dht-enforce-bep42'] ?? 'false'
    }
    hasSeedGuardOpts.value = 'bt-seed-buffer-guard' in opts
    if (hasSeedGuardOpts.value) {
      settingsSeedGuard.value = opts['bt-seed-buffer-guard'] ?? 'true'
      settingsMaxTimeWait.value = opts['bt-seed-max-time-wait'] ?? '12000'
      settingsMaxNonpaged.value = opts['bt-seed-max-nonpaged-mib'] ?? '0'
      settingsMaxTcpFail.value = opts['bt-seed-max-tcp-fail-rate'] ?? '0'
      settingsMinAvailMem.value = opts['bt-seed-min-avail-mem-mib'] ?? '0'
    }
  } catch (err) {
    showToast(String(err), true)
  }
}

function selectTab(next: Tab): void {
  tab.value = next
  if (next === 'settings') void loadSettings()
}

async function saveGlobalSettings(): Promise<void> {
  try {
    const payload: Record<string, string> = {
      dir: settingsDir.value,
      'max-concurrent-downloads': settingsMaxConcurrent.value,
      'max-overall-download-limit': settingsDownLimit.value,
      'max-overall-upload-limit': settingsUpLimit.value,
      'enable-eta-tail-split': settingsEtaSplit.value
    }
    if (hasBtSchedOpts.value) {
      if ('bt-super-seeding' in globalOpts.value) {
        payload['bt-super-seeding'] = settingsSuperSeeding.value
      }
      if ('bt-enable-peer-priority' in globalOpts.value) {
        payload['bt-enable-peer-priority'] = settingsPeerPriority.value
      }
      if ('bt-enable-smart-ban' in globalOpts.value) {
        payload['bt-enable-smart-ban'] = settingsSmartBan.value
      }
      if ('bt-enable-fast-ext' in globalOpts.value) {
        payload['bt-enable-fast-ext'] = settingsFastExt.value
      }
      if ('bt-enable-tit-for-tat' in globalOpts.value) {
        payload['bt-enable-tit-for-tat'] = settingsTitForTat.value
      }
      if ('bt-sequential-download' in globalOpts.value) {
        payload['bt-sequential-download'] = settingsSequential.value
      }
      if ('bt-enable-endgame' in globalOpts.value) {
        payload['bt-enable-endgame'] = settingsEndgame.value
      }
      if ('bt-max-global-unchoked' in globalOpts.value) {
        payload['bt-max-global-unchoked'] = settingsMaxGlobalUnchoked.value
      }
      if ('bt-ip-filter' in globalOpts.value) {
        payload['bt-ip-filter'] = settingsIpFilter.value
      }
      if ('bt-seed-cache-size' in globalOpts.value) {
        payload['bt-seed-cache-size'] = settingsSeedCacheSize.value
      }
      if ('bt-seed-choking-algorithm' in globalOpts.value) {
        payload['bt-seed-choking-algorithm'] = settingsSeedChoking.value
      }
      if ('bt-enable-holepunch' in globalOpts.value) {
        payload['bt-enable-holepunch'] = settingsHolepunch.value
      }
    }
    if (hasSeedGuardOpts.value) {
      payload['bt-seed-buffer-guard'] = settingsSeedGuard.value
      payload['bt-seed-max-time-wait'] = settingsMaxTimeWait.value
      payload['bt-seed-max-nonpaged-mib'] = settingsMaxNonpaged.value
      payload['bt-seed-max-tcp-fail-rate'] = settingsMaxTcpFail.value
      payload['bt-seed-min-avail-mem-mib'] = settingsMinAvailMem.value
    }
    await rpc.changeGlobalOption(payload)
    showToast('全局设置已生效并写入配置文件（--no-conf 时不落盘）')
  } catch (err) {
    showToast(err instanceof Error ? err.message : String(err), true)
  }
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
    showToast('种子创建成功')
  } catch (err) {
    showToast(err instanceof Error ? err.message : String(err), true)
  }
}

async function openChangeUri(task: TaskStatus): Promise<void> {
  try {
    const uris = await rpc.getUris(task.gid)
    modalGid.value = task.gid
    modalUris.value = uris.map((u) => u.uri)
    modalMode.value = 'changeUri'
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
  options: Record<string, string>
}): Promise<void> {
  try {
    if (payload.torrentBase64) {
      await rpc.addTorrent(payload.torrentBase64, payload.options)
    } else if (payload.uris.length > 0) {
      await rpc.addUri(payload.uris, payload.options)
    } else {
      showToast('请输入链接或选择 .torrent 文件', true)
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
    await rpc.changeUri(payload.gid, payload.delUris, payload.addUris, 0)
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
        <button class="btn btn-primary" @click="modalMode = 'new'">+ 新建任务</button>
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
        <div v-if="tab === 'settings'" class="settings-card">
          <h3 style="margin-top: 0">全局下载设置</h3>
          <div class="task-meta" style="margin-bottom: 12px">
            修改后立即生效，并写回 <code>aria2-next.conf</code> 或启动时指定的 <code>--conf-path</code>（<code>--no-conf</code> 时跳过写入）。
          </div>
          <div class="field">
            <label>默认保存目录（dir）</label>
            <input v-model="settingsDir" />
          </div>
          <div class="field">
            <label>最大同时下载数（max-concurrent-downloads）</label>
            <input v-model="settingsMaxConcurrent" />
          </div>
          <div class="field">
            <label>全局下载限速（max-overall-download-limit，0 为不限速）</label>
            <input v-model="settingsDownLimit" />
          </div>
          <div class="field">
            <label>全局上传限速（max-overall-upload-limit，0 为不限速）</label>
            <input v-model="settingsUpLimit" />
          </div>
          <div class="field">
            <label>ETA 动态尾段切分（enable-eta-tail-split：true / false）</label>
            <input v-model="settingsEtaSplit" />
          </div>
          <template v-if="hasBtSchedOpts">
            <h4 style="margin: 16px 0 10px">BT 高级调度策略（仅原生后端）</h4>
            <div v-if="'bt-super-seeding' in globalOpts" class="field">
              <label>超级做种（bt-super-seeding，BEP 16：true / false）</label>
              <input v-model="settingsSuperSeeding" />
            </div>
            <div v-if="'bt-enable-peer-priority' in globalOpts" class="field">
              <label>BEP 40 节点优先级排序（bt-enable-peer-priority：true / false）</label>
              <input v-model="settingsPeerPriority" />
            </div>
            <div v-if="'bt-enable-smart-ban' in globalOpts" class="field">
              <label>块级 Smart Ban（bt-enable-smart-ban：true / false）</label>
              <input v-model="settingsSmartBan" />
            </div>
            <div v-if="'bt-enable-fast-ext' in globalOpts" class="field">
              <label>BEP 6 Fast Extension（bt-enable-fast-ext：true / false）</label>
              <input v-model="settingsFastExt" />
            </div>
            <div v-if="'bt-enable-tit-for-tat' in globalOpts" class="field">
              <label>Tit-for-Tat / 乐观解锁 / 反阻塞（bt-enable-tit-for-tat：true / false）</label>
              <input v-model="settingsTitForTat" />
            </div>
            <div v-if="'bt-sequential-download' in globalOpts" class="field">
              <label>顺序下载模式（bt-sequential-download：true / false）</label>
              <input v-model="settingsSequential" />
            </div>
            <div v-if="'bt-enable-endgame' in globalOpts" class="field">
              <label>Endgame 尾段抢块（bt-enable-endgame：true / false）</label>
              <input v-model="settingsEndgame" />
            </div>
            <div v-if="'bt-max-global-unchoked' in globalOpts" class="field">
              <label>跨任务全局 Unchoke 上限（bt-max-global-unchoked，0 为不限）</label>
              <input v-model="settingsMaxGlobalUnchoked" />
            </div>
            <div v-if="'bt-ip-filter' in globalOpts" class="field">
              <label>IP 过滤（bt-ip-filter：ipfilter.dat 路径或逗号分隔 CIDR）</label>
              <input v-model="settingsIpFilter" placeholder="例如 192.0.2.0/24,2001:db8::/32" />
            </div>
            <div v-if="'bt-seed-cache-size' in globalOpts" class="field">
              <label>做种共享 LRU 读缓存（bt-seed-cache-size，0 关闭）</label>
              <input v-model="settingsSeedCacheSize" />
            </div>
            <div v-if="'bt-seed-choking-algorithm' in globalOpts" class="field">
              <label>做种 Choking 策略（bt-seed-choking-algorithm）</label>
              <select v-model="settingsSeedChoking">
                <option value="round_robin">round_robin（轮转公平）</option>
                <option value="fastest_upload">fastest_upload（高速优先）</option>
                <option value="anti_leech">anti_leech（防吸血）</option>
              </select>
            </div>
            <div v-if="'bt-enable-holepunch' in globalOpts" class="field">
              <label>BEP 55 NAT 打洞（bt-enable-holepunch：true / false）</label>
              <input v-model="settingsHolepunch" />
            </div>
            <div v-if="'bt-dht-enforce-bep42' in globalOpts" class="field">
              <label>BEP 42 DHT 节点校验（bt-dht-enforce-bep42，只读，仅支持启动时配置）</label>
              <input :value="settingsDhtBep42" disabled />
            </div>
          </template>
          <template v-if="hasSeedGuardOpts">
            <h4 style="margin: 16px 0 10px">做种缓冲保护</h4>
            <div class="field">
              <label>启用做种缓冲保护（bt-seed-buffer-guard：true / false）</label>
              <input v-model="settingsSeedGuard" />
            </div>
            <div class="field">
              <label>TIME_WAIT 临界阈值（bt-seed-max-time-wait，0 关闭）</label>
              <input v-model="settingsMaxTimeWait" />
            </div>
            <div class="field">
              <label>非分页池上限 MiB（bt-seed-max-nonpaged-mib，0 自动读取注册表）</label>
              <input v-model="settingsMaxNonpaged" />
            </div>
            <div class="field">
              <label>10 秒建连失败增量阈值（bt-seed-max-tcp-fail-rate，0 关闭）</label>
              <input v-model="settingsMaxTcpFail" />
            </div>
            <div class="field">
              <label>最低可用物理内存 MiB（bt-seed-min-avail-mem-mib，0 关闭）</label>
              <input v-model="settingsMinAvailMem" />
            </div>
          </template>
          <div style="display: flex; gap: 8px; align-items: center; margin-top: 12px">
            <button class="btn btn-primary" @click="saveGlobalSettings">保存设置</button>
          </div>

          <template v-if="upnpStatus !== null">
            <h4 style="margin: 20px 0 8px">制作种子（createTorrent）</h4>
            <div class="field">
              <label>源路径（文件或目录）</label>
              <input v-model="createTorrentPath" placeholder="例如 D:\data\folder" />
            </div>
            <div class="field">
              <label>输出 .torrent 路径</label>
              <input v-model="createTorrentOutput" placeholder="例如 D:\out\sample.torrent" />
            </div>
            <div class="field">
              <label>Tracker 列表（逗号或换行分隔，可选）</label>
              <input v-model="createTorrentTrackers" placeholder="http://tracker.example/announce" />
            </div>
            <label class="field" style="display: flex; gap: 6px; align-items: center">
              <input v-model="createTorrentPrivate" type="checkbox" style="width: auto" />
              <span>设为私有种子（private=1）</span>
            </label>
            <div style="display: flex; gap: 8px; align-items: center; margin-bottom: 8px">
              <button class="btn" @click="onCreateTorrent">生成 .torrent</button>
              <span v-if="createTorrentResult" class="task-meta">{{ createTorrentResult }}</span>
            </div>

            <h4 style="margin: 20px 0 8px">端口映射状态（UPnP / PCP / NAT-PMP，只读）</h4>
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
          </template>
        </div>

        <template v-else>
          <div v-if="visibleTasks.length === 0" class="empty-state">当前列表暂无任务</div>
          <div v-for="task in visibleTasks" :key="task.gid" class="task-card">
            <div class="task-header">
              <div class="task-title" :title="taskDisplayName(task)">
                {{ taskDisplayName(task) }}
              </div>
              <div class="task-actions">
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
                  换地址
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
      @close="modalMode = null"
      @submit-new="onSubmitNew"
      @submit-change-uri="onSubmitChangeUri"
      @submit-relocate="onSubmitRelocate"
      @submit-rpc="onSubmitRpc"
    />

    <div v-if="toast" class="toast" :class="{ error: toast.error }">{{ toast.msg }}</div>
  </div>
</template>
