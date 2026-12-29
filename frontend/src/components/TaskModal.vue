<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import OptionField from './OptionField.vue'
import type { OptionDescriptor } from '../types'
import { hasDesktopShell, requestPickDir } from '../utils/desktop'

export type ModalMode = 'new' | 'changeUri' | 'relocate' | 'rpc'

const props = withDefaults(
  defineProps<{
    mode: ModalMode | null
    gid?: string
    initialDir?: string
    initialOut?: string
    initialUris?: string[]
    initialEndpoint?: string
    initialToken?: string
    pickedDir?: string
    optionSpecs?: OptionDescriptor[]
  }>(),
  {
    optionSpecs: () => []
  }
)

const desktop = hasDesktopShell()

const emit = defineEmits<{
  close: []
  submitNew: [
    payload: {
      uris: string[]
      torrentBase64: string
      metalinkBase64: string
      options: Record<string, string>
    }
  ]
  submitChangeUri: [payload: { gid: string; delUris: string[]; addUris: string[] }]
  submitRelocate: [payload: { gid: string; dir?: string; out?: string }]
  submitRpc: [payload: { endpoint: string; token: string }]
}>()

const BUILTIN_NEW_OPTIONS = new Set([
  'dir',
  'out',
  'split',
  'max-download-limit',
  'max-upload-limit',
  'checksum',
  'select-file',
  'index-out',
  'bt-super-seeding',
  'bt-sequential-download',
  'bt-file-priority'
])

const uriText = ref('')
const dir = ref('')
const out = ref('')
const split = ref('')
const speedLimit = ref('')
const uploadLimit = ref('')
const checksum = ref('')
const selectFile = ref('')
const indexOut = ref('')
const superSeeding = ref(false)
const sequentialDownload = ref(false)
const filePriority = ref('')
const torrentBase64 = ref('')
const torrentName = ref('')
const metalinkBase64 = ref('')
const metalinkName = ref('')
const oldUris = ref<string[]>([])
const newUri = ref('')
const endpoint = ref('')
const token = ref('')
const extraFilter = ref('')
const extraValues = reactive<Record<string, string>>({})
const extraDirty = reactive(new Set<string>())

const isBtNewTask = computed(
  () => Boolean(torrentBase64.value) || /(^|\n)\s*magnet:/i.test(uriText.value)
)

const extraSpecs = computed(() => {
  const q = extraFilter.value.trim().toLowerCase()
  return props.optionSpecs.filter((spec) => {
    if (!spec.initial || BUILTIN_NEW_OPTIONS.has(spec.name)) return false
    if (!q) return true
    const hay = `${spec.name} ${spec.shortName} ${spec.description} ${spec.tags.join(' ')}`.toLowerCase()
    return hay.includes(q)
  })
})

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
    metalinkBase64.value = ''
    metalinkName.value = ''
    split.value = ''
    speedLimit.value = ''
    uploadLimit.value = ''
    checksum.value = ''
    selectFile.value = ''
    indexOut.value = ''
    superSeeding.value = false
    sequentialDownload.value = false
    filePriority.value = ''
    extraFilter.value = ''
    for (const k of Object.keys(extraValues)) delete extraValues[k]
    extraDirty.clear()
    dir.value = props.initialDir ?? ''
    out.value = props.initialOut ?? ''
    oldUris.value = [...(props.initialUris ?? [])]
    newUri.value = props.initialUris?.[0] ?? ''
    endpoint.value = props.initialEndpoint ?? ''
    token.value = props.initialToken ?? ''
  }
)

function readBase64File(file: File, onLoad: (b64: string) => void): void {
  const reader = new FileReader()
  reader.onload = () => {
    const result = typeof reader.result === 'string' ? reader.result : ''
    const comma = result.indexOf(',')
    onLoad(comma >= 0 ? result.slice(comma + 1) : result)
  }
  reader.readAsDataURL(file)
}

function onTorrentFile(evt: Event): void {
  const input = evt.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  metalinkBase64.value = ''
  metalinkName.value = ''
  torrentName.value = file.name
  readBase64File(file, (b64) => {
    torrentBase64.value = b64
  })
}

function onMetalinkFile(evt: Event): void {
  const input = evt.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  torrentBase64.value = ''
  torrentName.value = ''
  metalinkName.value = file.name
  readBase64File(file, (b64) => {
    metalinkBase64.value = b64
  })
}

function onExtraInput(spec: OptionDescriptor, next: string): void {
  extraValues[spec.name] = next
  if (next === '' && !spec.defaultValue) {
    extraDirty.delete(spec.name)
  } else {
    extraDirty.add(spec.name)
  }
}

function submit(): void {
  if (props.mode === 'new') {
    const options: Record<string, string> = {}
    for (const key of extraDirty) {
      const val = extraValues[key]
      if (val !== undefined && (val !== '' || !props.optionSpecs.find((s) => s.name === key)?.cumulative)) {
        options[key] = val
      }
    }
    if (dir.value.trim()) options.dir = dir.value.trim()
    if (out.value.trim()) options.out = out.value.trim()
    if (split.value.trim()) options.split = split.value.trim()
    if (speedLimit.value.trim()) options['max-download-limit'] = speedLimit.value.trim()
    if (uploadLimit.value.trim()) options['max-upload-limit'] = uploadLimit.value.trim()
    if (checksum.value.trim()) options.checksum = checksum.value.trim()
    if (selectFile.value.trim()) options['select-file'] = selectFile.value.trim()
    if (indexOut.value.trim()) options['index-out'] = indexOut.value.trim()
    if (isBtNewTask.value && superSeeding.value) {
      options['bt-super-seeding'] = 'true'
    }
    if (isBtNewTask.value && sequentialDownload.value) {
      options['bt-sequential-download'] = 'true'
    }
    if (isBtNewTask.value && filePriority.value.trim()) {
      options['bt-file-priority'] = filePriority.value.trim()
    }
    const uris = uriText.value
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean)
    emit('submitNew', {
      uris,
      torrentBase64: torrentBase64.value,
      metalinkBase64: metalinkBase64.value,
      options
    })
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
    <div class="modal" :class="{ 'modal-lg': mode === 'new' }">
      <h3 v-if="mode === 'new'">新建下载任务</h3>
      <h3 v-else-if="mode === 'changeUri'">更换下载地址（保留断点）</h3>
      <h3 v-else-if="mode === 'relocate'">移动 / 重命名任务文件</h3>
      <h3 v-else>RPC 连接设置</h3>

      <template v-if="mode === 'new'">
        <div class="field">
          <label>下载链接 / Magnet（每行一个，作为同一文件镜像）</label>
          <textarea v-model="uriText" placeholder="https://example.com/file.iso" />
        </div>
        <div class="row-2">
          <div class="field">
            <label>或上传 .torrent 文件</label>
            <input type="file" accept=".torrent" @change="onTorrentFile" />
            <div v-if="torrentName" class="task-meta" style="margin-top: 4px">{{ torrentName }}</div>
          </div>
          <div class="field">
            <label>或上传 .metalink / .meta4 文件</label>
            <input type="file" accept=".metalink,.meta4" @change="onMetalinkFile" />
            <div v-if="metalinkName" class="task-meta" style="margin-top: 4px">{{ metalinkName }}</div>
          </div>
        </div>
        <div class="row-2">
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
        </div>
        <div class="row-3">
          <div class="field">
            <label>分段数（split）</label>
            <input v-model="split" placeholder="默认" />
          </div>
          <div class="field">
            <label>下载限速（如 2M）</label>
            <input v-model="speedLimit" placeholder="0 = 不限速" />
          </div>
          <div class="field">
            <label>上传限速（如 512K）</label>
            <input v-model="uploadLimit" placeholder="0 = 不限速" />
          </div>
        </div>
        <div class="row-3">
          <div class="field">
            <label>完整性校验（checksum）</label>
            <input v-model="checksum" placeholder="sha-256=..." />
          </div>
          <div class="field">
            <label>选择文件（select-file）</label>
            <input v-model="selectFile" placeholder="如 1,3-5" />
          </div>
          <div class="field">
            <label>指定输出路径（index-out）</label>
            <input v-model="indexOut" placeholder="1=sub/file.bin" />
          </div>
        </div>
        <div v-if="isBtNewTask" class="row-2" style="margin-bottom: 12px">
          <label class="switch">
            <input v-model="superSeeding" type="checkbox" />
            <span class="switch-slider" />
            <span class="switch-text">超级做种（bt-super-seeding，BEP 16）</span>
          </label>
          <label class="switch">
            <input v-model="sequentialDownload" type="checkbox" />
            <span class="switch-slider" />
            <span class="switch-text">顺序下载（bt-sequential-download）</span>
          </label>
        </div>
        <div v-if="isBtNewTask" class="field">
          <label>文件优先级（bt-file-priority，可选，如 1=top,2=low）</label>
          <input v-model="filePriority" placeholder="1=top,2=high,3=normal,4=low" />
        </div>

        <details v-if="optionSpecs.length > 0" class="details-box">
          <summary>
            更多任务选项（按元数据自动生成，已覆盖 {{ extraDirty.size }} 项）
          </summary>
          <div class="filter-bar" style="margin-top: 10px">
            <input
              v-model="extraFilter"
              class="filter-search"
              placeholder="搜索任务选项（如 header、referer、proxy、seed-ratio）…"
            />
          </div>
          <div class="opt-grid opt-grid-modal">
            <OptionField
              v-for="spec in extraSpecs"
              :key="spec.name"
              :spec="spec"
              :model-value="extraValues[spec.name] ?? ''"
              :dirty="extraDirty.has(spec.name)"
              @update:model-value="onExtraInput(spec, $event)"
            />
          </div>
        </details>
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
