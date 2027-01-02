<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import OptionField from './OptionField.vue'
import { rpc } from '../rpc/client'
import { masked } from '../utils/browserCapture'
import type {
  OptionDescriptor,
  TaskFile,
  TaskPeer,
  TaskServerGroup,
  TaskStatus
} from '../types'
import { formatBytes, formatSpeed, progressPercent, taskDisplayName } from '../utils/format'

type DetailTab = 'overview' | 'files' | 'peers' | 'options'

const props = defineProps<{
  task: TaskStatus | null
  optionSpecs: OptionDescriptor[]
}>()

const emit = defineEmits<{
  close: []
  changed: []
  replace: [task: TaskStatus]
  notify: [msg: string, error?: boolean]
}>()

const detailTab = ref<DetailTab>('overview')
const loading = ref(false)
const files = ref<TaskFile[]>([])
const selectedFileIds = ref<Set<string>>(new Set())
const peers = ref<TaskPeer[]>([])
const serverGroups = ref<TaskServerGroup[]>([])

const taskBaseline = ref<Record<string, string>>({})
const taskDraft = reactive<Record<string, string>>({})
const taskDirty = reactive(new Set<string>())
const optSearch = ref('')
const optEditableOnly = ref(true)

const isActive = computed(() => props.task?.status === 'active')
const isQueuedOrPaused = computed(
  () => props.task?.status === 'waiting' || props.task?.status === 'paused'
)
const isFinished = computed(
  () =>
    props.task?.status === 'complete' ||
    props.task?.status === 'error' ||
    props.task?.status === 'removed'
)
const isBt = computed(() => Boolean(props.task?.bittorrent || props.task?.infoHash))

function isSpecEditable(spec: OptionDescriptor): boolean {
  if (isActive.value) return spec.mutableActive
  if (isQueuedOrPaused.value) return spec.mutableReserved
  return false
}

const selectFileEditable = computed(() => {
  const spec = props.optionSpecs.find((s) => s.name === 'select-file')
  if (!spec || files.value.length === 0) return false
  return isSpecEditable(spec)
})

const filteredOptions = computed(() => {
  const q = optSearch.value.trim().toLowerCase()
  return props.optionSpecs.filter((spec) => {
    if (optEditableOnly.value && !isSpecEditable(spec)) return false
    if (!q) return true
    const hay = `${spec.name} ${spec.shortName} ${spec.description} ${spec.tags.join(' ')}`.toLowerCase()
    return hay.includes(q)
  })
})

async function loadDetails(): Promise<void> {
  if (!props.task) return
  const gid = props.task.gid
  loading.value = true
  try {
    const [fileList, opts] = await Promise.all([
      rpc.getFiles(gid).catch(() => [] as TaskFile[]),
      rpc.getOption(gid).catch(() => ({}) as Record<string, string>)
    ])
    files.value = fileList
    selectedFileIds.value = new Set(
      fileList.filter((f) => f.selected === 'true').map((f) => f.index)
    )
    const nextBase: Record<string, string> = {}
    for (const spec of props.optionSpecs) {
      nextBase[spec.name] =
        spec.writeOnly || spec.cumulative ? '' : (opts[spec.name] ?? spec.defaultValue ?? '')
      if (!taskDirty.has(spec.name)) {
        taskDraft[spec.name] = nextBase[spec.name] ?? ''
      }
    }
    taskBaseline.value = nextBase

    if (isBt.value) {
      peers.value = await rpc.getPeers(gid).catch(() => [] as TaskPeer[])
      serverGroups.value = []
    } else {
      serverGroups.value = await rpc.getServers(gid).catch(() => [] as TaskServerGroup[])
      peers.value = []
    }
  } finally {
    loading.value = false
  }
}

watch(
  () => props.task?.gid,
  (gid) => {
    if (!gid) return
    detailTab.value = 'overview'
    optSearch.value = ''
    optEditableOnly.value = !isFinished.value
    taskDirty.clear()
    for (const k of Object.keys(taskDraft)) delete taskDraft[k]
    void loadDetails()
  },
  { immediate: true }
)

function onOptInput(spec: OptionDescriptor, next: string): void {
  taskDraft[spec.name] = next
  if (spec.writeOnly) {
    if (next !== '') taskDirty.add(spec.name)
    else taskDirty.delete(spec.name)
    return
  }
  if (spec.cumulative) {
    if (next.trim() !== '') taskDirty.add(spec.name)
    else taskDirty.delete(spec.name)
    return
  }
  if (next !== (taskBaseline.value[spec.name] ?? '')) {
    taskDirty.add(spec.name)
  } else {
    taskDirty.delete(spec.name)
  }
}

async function saveTaskOptions(): Promise<void> {
  if (!props.task || taskDirty.size === 0) return
  const payload: Record<string, string> = {}
  for (const name of taskDirty) {
    payload[name] = taskDraft[name] ?? ''
  }
  try {
    await rpc.changeOption(props.task.gid, payload)
    taskDirty.clear()
    emit('notify', `已更新 ${Object.keys(payload).length} 项任务选项`)
    emit('changed')
    await loadDetails()
  } catch (err) {
    emit('notify', err instanceof Error ? err.message : String(err), true)
  }
}

function toggleFileSelection(index: string, checked: boolean): void {
  const next = new Set(selectedFileIds.value)
  if (checked) next.add(index)
  else next.delete(index)
  selectedFileIds.value = next
}

async function applySelectFiles(): Promise<void> {
  if (!props.task) return
  const indices = Array.from(selectedFileIds.value)
    .map((s) => Number.parseInt(s, 10))
    .filter((n) => Number.isFinite(n) && n > 0)
    .sort((a, b) => a - b)
  if (indices.length === 0) {
    emit('notify', '至少需要勾选一个文件', true)
    return
  }
  try {
    await rpc.changeOption(props.task.gid, { 'select-file': indices.join(',') })
    emit('notify', `已更新文件选择：${indices.join(',')}`)
    emit('changed')
    await loadDetails()
  } catch (err) {
    emit('notify', err instanceof Error ? err.message : String(err), true)
  }
}

async function runTaskAction(fn: () => Promise<unknown>, msg: string): Promise<void> {
  try {
    await fn()
    emit('notify', msg)
    emit('changed')
    await loadDetails()
  } catch (err) {
    emit('notify', err instanceof Error ? err.message : String(err), true)
  }
}
</script>

<template>
  <div v-if="task" class="modal-backdrop" @click.self="emit('close')">
    <div class="modal modal-lg modal-detail">
      <div class="detail-head">
        <div>
          <h3 style="margin: 0 0 4px">{{ taskDisplayName(task) }}</h3>
          <div class="task-meta">
            <span class="tag">{{ task.status }}</span>
            <span class="tag">{{ task.gid }}</span>
            <span v-if="task.btBackend" class="tag">BT: {{ task.btBackend }}</span>
          </div>
        </div>
        <div style="display: flex; gap: 6px">
          <button class="btn btn-sm" :disabled="loading" @click="loadDetails">刷新</button>
          <button class="btn btn-sm" @click="emit('close')">关闭</button>
        </div>
      </div>

      <div class="subtab-bar">
        <button class="subtab-btn" :class="{ active: detailTab === 'overview' }" @click="detailTab = 'overview'">
          概览与队列
        </button>
        <button class="subtab-btn" :class="{ active: detailTab === 'files' }" @click="detailTab = 'files'">
          文件 ({{ files.length }})
        </button>
        <button class="subtab-btn" :class="{ active: detailTab === 'peers' }" @click="detailTab = 'peers'">
          {{ isBt ? `节点 (${peers.length})` : `服务器 (${serverGroups.reduce((n, g) => n + g.servers.length, 0)})` }}
        </button>
        <button class="subtab-btn" :class="{ active: detailTab === 'options' }" @click="detailTab = 'options'">
          任务选项<span v-if="taskDirty.size > 0"> ({{ taskDirty.size }})</span>
        </button>
      </div>

      <div class="detail-body">
        <template v-if="detailTab === 'overview'">
          <div class="detail-grid">
            <div><span class="detail-label">进度</span>{{ progressPercent(task.totalLength, task.completedLength).toFixed(1) }}%（{{ formatBytes(task.completedLength) }} / {{ formatBytes(task.totalLength) }}）</div>
            <div><span class="detail-label">下载速度</span>{{ formatSpeed(task.downloadSpeed) }}</div>
            <div><span class="detail-label">上传速度</span>{{ formatSpeed(task.uploadSpeed ?? 0) }}</div>
            <div><span class="detail-label">连接 / 做种</span>{{ task.connections ?? '0' }} / {{ task.numSeeders ?? '0' }}</div>
            <div style="grid-column: 1 / -1"><span class="detail-label">目录</span><code class="break-all">{{ task.dir }}</code></div>
            <div v-if="task.infoHash" style="grid-column: 1 / -1"><span class="detail-label">InfoHash</span><code class="break-all">{{ task.infoHash }}</code></div>
            <div v-if="task.errorMessage" style="grid-column: 1 / -1; color: var(--danger)"><span class="detail-label">错误</span>{{ task.errorMessage }}</div>
          </div>

          <div v-if="!isFinished" class="detail-actions-box">
            <div v-if="isQueuedOrPaused" class="detail-action-group">
              <span class="detail-label">队列位置</span>
              <button class="btn btn-sm" @click="runTaskAction(() => rpc.changePosition(task!.gid, 0, 'POS_SET'), '已置顶')">置顶</button>
              <button class="btn btn-sm" @click="runTaskAction(() => rpc.changePosition(task!.gid, -1, 'POS_CUR'), '已上移')">上移</button>
              <button class="btn btn-sm" @click="runTaskAction(() => rpc.changePosition(task!.gid, 1, 'POS_CUR'), '已下移')">下移</button>
              <button class="btn btn-sm" @click="runTaskAction(() => rpc.changePosition(task!.gid, 0, 'POS_END'), '已置底')">置底</button>
            </div>
            <div class="detail-action-group">
              <button v-if="task.status === 'paused' && !task.bittorrent" class="btn btn-sm"
                @click="emit('replace', task!)">更新下载链接</button>
              <span class="detail-label">强制控制</span>
              <button
                v-if="isActive || task.status === 'waiting'"
                class="btn btn-sm"
                @click="runTaskAction(() => rpc.forcePause(task!.gid), '已强制暂停')"
              >
                强制暂停
              </button>
              <button
                class="btn btn-sm btn-danger"
                @click="runTaskAction(() => rpc.forceRemove(task!.gid), '已强制移除')"
              >
                强制移除
              </button>
            </div>
          </div>
        </template>

        <template v-else-if="detailTab === 'files'">
          <div v-if="selectFileEditable" style="margin-bottom: 8px; display: flex; justify-content: flex-end">
            <button class="btn btn-sm btn-primary" @click="applySelectFiles">
              应用文件选择 (select-file)
            </button>
          </div>
          <div v-if="files.length === 0" class="empty-state" style="padding: 24px">暂无文件信息</div>
          <table v-else class="detail-table">
            <thead>
              <tr>
                <th v-if="selectFileEditable" style="width: 36px">选</th>
                <th style="width: 44px">#</th>
                <th>路径</th>
                <th style="width: 90px">进度</th>
                <th style="width: 96px">大小</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="f in files" :key="f.index">
                <td v-if="selectFileEditable">
                  <input
                    type="checkbox"
                    :checked="selectedFileIds.has(f.index)"
                    @change="toggleFileSelection(f.index, ($event.target as HTMLInputElement).checked)"
                  />
                </td>
                <td>{{ f.index }}</td>
                <td class="break-all">{{ f.path }}</td>
                <td>{{ progressPercent(f.length, f.completedLength).toFixed(1) }}%</td>
                <td>{{ formatBytes(f.length) }}</td>
              </tr>
            </tbody>
          </table>
        </template>

        <template v-else-if="detailTab === 'peers'">
          <template v-if="isBt">
            <div v-if="peers.length === 0" class="empty-state" style="padding: 24px">暂无活跃节点</div>
            <table v-else class="detail-table">
              <thead>
                <tr>
                  <th>节点地址</th>
                  <th>下载</th>
                  <th>上传</th>
                  <th>状态</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="(p, idx) in peers" :key="`${p.ip}:${p.port}:${idx}`">
                  <td>{{ p.ip }}:{{ p.port }}</td>
                  <td>{{ formatSpeed(p.downloadSpeed) }}</td>
                  <td>{{ formatSpeed(p.uploadSpeed) }}</td>
                  <td>
                    <span v-if="p.seeder === 'true'" class="tag">Seeder</span>
                    <span v-if="p.amChoking === 'true'" class="tag">我方阻塞</span>
                    <span v-if="p.peerChoking === 'true'" class="tag">对方阻塞</span>
                  </td>
                </tr>
              </tbody>
            </table>
          </template>
          <template v-else>
            <div v-if="serverGroups.length === 0" class="empty-state" style="padding: 24px">
              暂无活跃服务器连接
            </div>
            <table v-else class="detail-table">
              <thead>
                <tr>
                  <th>原始 URI</th>
                  <th>当前 URI</th>
                  <th style="width: 110px">速度</th>
                </tr>
              </thead>
              <tbody>
                <template v-for="grp in serverGroups" :key="grp.index">
                  <tr v-for="(srv, idx) in grp.servers" :key="`${grp.index}:${idx}`">
                    <td class="break-all">{{ masked(srv.uri) }}</td>
                    <td class="break-all">{{ masked(srv.currentUri) }}</td>
                    <td>{{ formatSpeed(srv.downloadSpeed) }}</td>
                  </tr>
                </template>
              </tbody>
            </table>
          </template>
        </template>

        <template v-else-if="detailTab === 'options'">
          <div class="filter-bar">
            <input
              v-model="optSearch"
              class="filter-search"
              placeholder="搜索任务选项…"
            />
            <label v-if="!isFinished" class="filter-check">
              <input v-model="optEditableOnly" type="checkbox" />
              仅显示当前状态可改项
            </label>
            <button
              v-if="!isFinished"
              class="btn btn-sm btn-primary"
              :disabled="taskDirty.size === 0"
              @click="saveTaskOptions"
            >
              保存选项 ({{ taskDirty.size }})
            </button>
          </div>
          <div v-if="optionSpecs.length === 0" class="empty-state" style="padding: 24px">
            后端未提供 <code>aria2next.listOptions</code> 元数据。
          </div>
          <div v-else-if="filteredOptions.length === 0" class="empty-state" style="padding: 24px">
            没有匹配的选项
          </div>
          <div v-else class="opt-grid opt-grid-modal">
            <OptionField
              v-for="spec in filteredOptions"
              :key="spec.name"
              :spec="spec"
              :model-value="taskDraft[spec.name] ?? ''"
              :readonly="!isSpecEditable(spec)"
              :dirty="taskDirty.has(spec.name)"
              @update:model-value="onOptInput(spec, $event)"
            />
          </div>
        </template>
      </div>
    </div>
  </div>
</template>
