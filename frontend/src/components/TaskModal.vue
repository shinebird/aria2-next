<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { hasDesktopShell, requestPickDir } from '../utils/desktop'

export type ModalMode = 'new' | 'changeUri' | 'relocate' | 'rpc'

const props = defineProps<{
  mode: ModalMode | null
  gid?: string
  initialDir?: string
  initialOut?: string
  initialUris?: string[]
  initialEndpoint?: string
  initialToken?: string
  pickedDir?: string
}>()

const desktop = hasDesktopShell()

const emit = defineEmits<{
  close: []
  submitNew: [payload: { uris: string[]; torrentBase64: string; options: Record<string, string> }]
  submitChangeUri: [payload: { gid: string; delUris: string[]; addUris: string[] }]
  submitRelocate: [payload: { gid: string; dir?: string; out?: string }]
  submitRpc: [payload: { endpoint: string; token: string }]
}>()

const uriText = ref('')
const dir = ref('')
const out = ref('')
const split = ref('')
const speedLimit = ref('')
const uploadLimit = ref('')
const superSeeding = ref('false')
const sequentialDownload = ref('false')
const filePriority = ref('')
const torrentBase64 = ref('')
const torrentName = ref('')
const oldUris = ref<string[]>([])
const newUri = ref('')
const endpoint = ref('')
const token = ref('')

const isBtNewTask = computed(
  () => Boolean(torrentBase64.value) || /(^|\n)\s*magnet:/i.test(uriText.value)
)

watch(
  () => props.pickedDir,
  (val) => {
    if (val) dir.value = val
  }
)

watch(
  () => props.mode,
  (m) => {
    if (!m) return
    uriText.value = ''
    torrentBase64.value = ''
    torrentName.value = ''
    split.value = ''
    speedLimit.value = ''
    uploadLimit.value = ''
    superSeeding.value = 'false'
    sequentialDownload.value = 'false'
    filePriority.value = ''
    dir.value = props.initialDir ?? ''
    out.value = props.initialOut ?? ''
    oldUris.value = [...(props.initialUris ?? [])]
    newUri.value = props.initialUris?.[0] ?? ''
    endpoint.value = props.initialEndpoint ?? ''
    token.value = props.initialToken ?? ''
  }
)

function onTorrentFile(evt: Event): void {
  const input = evt.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  torrentName.value = file.name
  const reader = new FileReader()
  reader.onload = () => {
    const result = typeof reader.result === 'string' ? reader.result : ''
    const comma = result.indexOf(',')
    torrentBase64.value = comma >= 0 ? result.slice(comma + 1) : result
  }
  reader.readAsDataURL(file)
}

function submit(): void {
  if (props.mode === 'new') {
    const options: Record<string, string> = {}
    if (dir.value.trim()) options.dir = dir.value.trim()
    if (out.value.trim()) options.out = out.value.trim()
    if (split.value.trim()) options.split = split.value.trim()
    if (speedLimit.value.trim()) options['max-download-limit'] = speedLimit.value.trim()
    if (uploadLimit.value.trim()) options['max-upload-limit'] = uploadLimit.value.trim()
    if (isBtNewTask.value && superSeeding.value === 'true') {
      options['bt-super-seeding'] = 'true'
    }
    if (isBtNewTask.value && sequentialDownload.value === 'true') {
      options['bt-sequential-download'] = 'true'
    }
    if (isBtNewTask.value && filePriority.value.trim()) {
      options['bt-file-priority'] = filePriority.value.trim()
    }
    const uris = uriText.value
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean)
    emit('submitNew', { uris, torrentBase64: torrentBase64.value, options })
  } else if (props.mode === 'changeUri' && props.gid) {
    const add = newUri.value
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean)
    emit('submitChangeUri', { gid: props.gid, delUris: oldUris.value, addUris: add })
  } else if (props.mode === 'relocate' && props.gid) {
    const payload: { gid: string; dir?: string; out?: string } = { gid: props.gid }
    if (dir.value.trim()) payload.dir = dir.value.trim()
    if (out.value.trim()) payload.out = out.value.trim()
    emit('submitRelocate', payload)
  } else if (props.mode === 'rpc') {
    emit('submitRpc', { endpoint: endpoint.value.trim(), token: token.value.trim() })
  }
}
</script>

<template>
  <div v-if="mode" class="modal-backdrop" @click.self="emit('close')">
    <div class="modal">
      <h3 v-if="mode === 'new'">新建下载任务</h3>
      <h3 v-else-if="mode === 'changeUri'">更换下载地址（保留断点）</h3>
      <h3 v-else-if="mode === 'relocate'">移动 / 重命名任务文件</h3>
      <h3 v-else>RPC 连接设置</h3>

      <template v-if="mode === 'new'">
        <div class="field">
          <label>下载链接 / Magnet（每行一个，作为同一文件镜像）</label>
          <textarea v-model="uriText" placeholder="https://example.com/file.iso" />
        </div>
        <div class="field">
          <label>或上传 .torrent 文件</label>
          <input type="file" accept=".torrent" @change="onTorrentFile" />
          <div v-if="torrentName" class="task-meta" style="margin-top: 4px">{{ torrentName }}</div>
        </div>
        <div class="field">
          <label>保存目录（dir，可选）</label>
          <div style="display: flex; gap: 6px">
            <input v-model="dir" placeholder="留空使用全局默认目录" />
            <button v-if="desktop" class="btn" type="button" @click="requestPickDir()">浏览</button>
          </div>
        </div>
        <div class="field">
          <label>文件名（out，可选）</label>
          <input v-model="out" placeholder="留空自动识别" />
        </div>
        <div style="display: flex; gap: 10px">
          <div class="field" style="flex: 1">
            <label>分段数（split）</label>
            <input v-model="split" placeholder="默认" />
          </div>
          <div class="field" style="flex: 1">
            <label>下载限速（如 2M）</label>
            <input v-model="speedLimit" placeholder="0 = 不限速" />
          </div>
          <div class="field" style="flex: 1">
            <label>上传限速（如 512K）</label>
            <input v-model="uploadLimit" placeholder="0 = 不限速" />
          </div>
        </div>
        <div v-if="isBtNewTask" style="display: flex; gap: 10px">
          <div class="field" style="flex: 1">
            <label>超级做种（bt-super-seeding，BEP 16）</label>
            <select v-model="superSeeding">
              <option value="false">关闭（默认）</option>
              <option value="true">开启</option>
            </select>
          </div>
          <div class="field" style="flex: 1">
            <label>顺序下载（bt-sequential-download）</label>
            <select v-model="sequentialDownload">
              <option value="false">关闭（默认）</option>
              <option value="true">开启</option>
            </select>
          </div>
        </div>
        <div v-if="isBtNewTask" class="field">
          <label>文件优先级（bt-file-priority，可选，如 1=top,2=low）</label>
          <input v-model="filePriority" placeholder="1=top,2=high,3=normal,4=low" />
        </div>
      </template>

      <template v-else-if="mode === 'changeUri'">
        <div class="field">
          <label>原有地址（将被替换，保留 SQLite 断点进度）</label>
          <textarea :value="oldUris.join('\n')" disabled style="min-height: 54px" />
        </div>
        <div class="field">
          <label>新地址（每行一个）</label>
          <textarea v-model="newUri" placeholder="https://mirror.example.com/file.iso" />
        </div>
      </template>

      <template v-else-if="mode === 'relocate'">
        <div class="field">
          <label>新目录（dir）</label>
          <div style="display: flex; gap: 6px">
            <input v-model="dir" placeholder="例如 D:/Downloads/Archive" />
            <button v-if="desktop" class="btn" type="button" @click="requestPickDir()">浏览</button>
          </div>
        </div>
        <div class="field">
          <label>新文件名（out，BT 任务请留空）</label>
          <input v-model="out" placeholder="例如 renamed.iso" />
        </div>
      </template>

      <template v-else-if="mode === 'rpc'">
        <div class="field">
          <label>RPC WebSocket 地址</label>
          <input v-model="endpoint" placeholder="ws://127.0.0.1:6800/jsonrpc" />
        </div>
        <div class="field">
          <label>RPC Secret Token（未设置可留空）</label>
          <input v-model="token" type="password" placeholder="token" />
        </div>
      </template>

      <div class="modal-actions">
        <button class="btn" @click="emit('close')">取消</button>
        <button class="btn btn-primary" @click="submit">确定</button>
      </div>
    </div>
  </div>
</template>
