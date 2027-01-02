<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { rpc } from '../rpc/client'
import type { ReplacementCheck, TaskStatus } from '../types'
import { formatBytes, progressPercent, taskDisplayName } from '../utils/format'
import { beginCapture, masked, randomId, validLink, type Capture } from '../utils/browserCapture'

const props = defineProps<{ task: TaskStatus; original: string[] }>()
const emit = defineEmits<{ close: []; updated: [resume: boolean] }>()
const gid = props.task.gid
const dialog = ref<HTMLDialogElement>()
const input = ref('')
const editing = ref(false)
const full = ref(false)
const checking = ref(false)
const committing = ref(false)
const confirmed = ref(false)
const downgrade = ref(false)
const error = ref('')
const report = ref<ReplacementCheck>()
const progress = ref<ReplacementCheck>()
const retained = ref<number[]>([])
const capture = ref<Capture>()
const bound = ref(false)
const filename = computed(() => masked(taskDisplayName(props.task)))
const total = computed(() => report.value?.totalLength ?? props.task.totalLength)
const completed = computed(() => report.value?.completedLength ?? props.task.completedLength)
const percent = computed(() => progressPercent(total.value, completed.value))
const links = computed(() => [...input.value.split(/\r?\n/).map(s => s.trim()).filter(Boolean),
  ...retained.value.map(i => props.original[i])])
const canCommit = computed(() => report.value && !committing.value &&
  (!report.value.requiresConfirmation || confirmed.value) && (!report.value.downgrade || downgrade.value))
let request = ''
let controller: AbortController | undefined
let timer: number | undefined
let expiry: number | undefined

function invalidate() {
  if (committing.value) return
  const old = request
  request = ''
  window.clearTimeout(timer)
  window.clearTimeout(expiry)
  controller?.abort()
  if (old) void rpc.cancelReplacement(gid, old).catch(() => {})
  checking.value = confirmed.value = downgrade.value = false
  report.value = progress.value = undefined
  error.value = ''
}
watch([input, full, retained], () => {
  stopCapture()
  invalidate()
}, { flush: 'sync' })

function stopCapture() {
  capture.value?.close()
  capture.value = undefined
  bound.value = false
}
function arm() {
  invalidate()
  stopCapture()
  capture.value = beginCapture(gid, () => { bound.value = true }, url => {
    input.value = url
    stopCapture()
    void check()
  }, () => {
    stopCapture()
    error.value = '捕获已超时，请重新绑定'
  })
}
async function paste() {
  try { input.value = (await navigator.clipboard.readText()).trim() }
  catch { error.value = '无法访问剪贴板，请直接粘贴到输入框' }
}
async function check() {
  if (checking.value || committing.value) return
  invalidate()
  stopCapture()
  if (!input.value.trim() || !links.value.length || links.value.length > 32 ||
      !links.value.every(validLink)) {
    error.value = '请输入 1 至 32 个有效的 HTTP 或 HTTPS 地址，每行一个，不能包含账号、密码或片段'
    return
  }
  const id = request = randomId()
  checking.value = true
  controller = new AbortController()
  const poll = async () => {
    if (request !== id || !checking.value) return
    try {
      const value = await rpc.replacementProgress(gid, id)
      if (request === id && checking.value) progress.value = value
    } catch { /* The initial request may still be opening the connection. */ }
    if (request === id && checking.value) timer = window.setTimeout(poll, 600)
  }
  timer = window.setTimeout(poll, 600)
  try {
    const value = await rpc.checkReplacement(gid, links.value, full.value, id, controller.signal)
    if (request !== id) return
    report.value = value
    expiry = window.setTimeout(() => {
      if (request !== id || committing.value) return
      invalidate()
      error.value = '验证已过期，请重新验证'
    }, value.expiresIn * 1000)
  } catch (err) {
    if (request !== id) return
    // The validation WebSocket may have been lost while the control socket
    // is still healthy. Release only our own pending request on the server.
    invalidate()
    const detail = err instanceof Error ? err.message : ''
    error.value = detail.includes('Local file changed') ? '本地断点文件已修改，请完整验证已下载内容'
      : detail.includes('full verification required') ? '文件标识已改变，请选择完整验证'
      : detail.includes('Remote bytes differ') ? '新文件与已下载内容不同，已保留原断点'
      : detail.includes('Range') ? '链接不可用、大小不符或服务器不支持安全续传'
      : '验证失败，原任务未修改。' + detail.replace(/https?:\/\/\S+/gi, '…')
  } finally {
    if (request === id) {
      checking.value = false
      window.clearTimeout(timer)
    }
  }
}
async function commit(resume: boolean) {
  if (!report.value || !canCommit.value) return
  committing.value = true
  try {
    const result = await rpc.replaceUri(gid, report.value.ticket, resume, confirmed.value, downgrade.value)
    request = ''
    emit('updated', result.queued)
  } catch {
    committing.value = false
    invalidate()
    error.value = '未能确认更新结果。请检查任务状态和下载地址后重新验证。'
  }
}
function close() {
  if (!committing.value) emit('close')
}
function dispose() {
  stopCapture()
  invalidate()
}
onMounted(() => {
  dialog.value?.showModal()
  window.addEventListener('pagehide', dispose)
})
onBeforeUnmount(() => {
  dispose()
  window.removeEventListener('pagehide', dispose)
})
</script>

<template>
  <dialog ref="dialog" class="modal refresh-link" aria-labelledby="refresh-heading"
    @cancel.prevent="close">
    <div class="row">
      <h3 id="refresh-heading">更新下载链接</h3>
      <button class="btn btn-sm" :disabled="committing" aria-label="关闭" @click="close">×</button>
    </div>
    <div class="summary">
      <strong>{{ filename }}</strong>
      <progress :value="percent" max="100" />
      已下载 {{ formatBytes(completed) }} / {{ formatBytes(total) }} · {{ percent.toFixed(1) }}%
    </div>
    <p>更新后保留原文件名和路径。跨来源更新会移除原任务的自定义请求头和登录信息。</p>
    <details>
      <summary>原地址与镜像（{{ original.length }}）</summary>
      <p>默认替换全部地址。勾选要保留的镜像，每个地址都会重新验证。</p>
      <label v-for="(url, i) in original" :key="i" class="choice">
        <input v-model="retained" type="checkbox" :value="i" :disabled="committing || checking" />
        {{ masked(url) }}
      </label>
    </details>
    <div class="field">
      <label for="replacement-links">新下载地址</label>
      <textarea id="replacement-links" autofocus :value="editing ? input : input.split('\n').map(masked).join('\n')"
        autocomplete="off" spellcheck="false" placeholder="https://…  每行一个地址"
        :disabled="committing || checking" @focus="editing = true" @blur="editing = false"
        @input="input = ($event.target as HTMLTextAreaElement).value" />
    </div>
    <div v-if="!checking && !committing" class="row">
      <button class="btn btn-sm" @click="paste">从剪贴板粘贴</button>
      <button v-if="!capture" class="btn btn-sm" @click="arm">从浏览器捕获</button>
      <button v-else class="btn btn-sm" @click="stopCapture">停止捕获</button>
    </div>
    <div v-if="capture" class="summary" :data-aria2-capture="capture.nonce" :data-expires="capture.expires" :data-gid="gid"
      :data-filename="filename" :data-size="task.totalLength">
      {{ bound ? '已绑定。右键选择下载链接，或开始浏览器下载后在扩展中选择。' :
        '请在此标签页点击 aria2-next 扩展，绑定当前任务。两分钟内有效。' }}
    </div>
    <label class="choice">
      <input v-model="full" type="checkbox" :disabled="checking || committing" />
      完整验证已下载内容（每个地址重新读取全部已下载区间）
    </label>
    <p v-if="!full">快速验证仅比对已下载区间的样本，每个地址最多 256 KiB，无法证明整个文件相同。</p>
    <div v-if="checking" class="summary" role="status">
      正在验证 · 已比对 {{ formatBytes(progress?.checkedBytes ?? '0') }}
      <button class="btn btn-sm" @click="invalidate">取消验证</button>
    </div>
    <div v-if="report" class="summary" role="status">
      <strong class="success">{{ report.status === 'verified' ? '验证通过' : '抽样一致' }}</strong>
      {{ formatBytes(report.totalLength) }} · {{ report.rangeSupported ? '支持分段请求' : '仅可从头下载' }}
      · 已比对 {{ formatBytes(report.checkedBytes) }}
      <label v-if="report.requiresConfirmation" class="choice">
        <input v-model="confirmed" type="checkbox" /> 缺少一致的强 ETag，我确认新地址指向同一文件
      </label>
      <label v-if="report.downgrade" class="choice">
        <input v-model="downgrade" type="checkbox" /> 我同意使用未加密的 HTTP 下载
      </label>
    </div>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <div class="modal-actions">
      <button class="btn" :disabled="committing" @click="close">取消</button>
      <button v-if="!report" class="btn btn-primary" :disabled="checking || !input.trim()" @click="check">验证链接</button>
      <template v-else>
        <button class="btn" :disabled="!canCommit" @click="commit(false)">仅更新链接</button>
        <button class="btn btn-primary" :disabled="!canCommit" @click="commit(true)">更新并继续下载</button>
      </template>
    </div>
  </dialog>
</template>

<style scoped>
.refresh-link { width: min(560px, 94vw); max-height: 90vh; overflow: auto; color: var(--text); border: 1px solid var(--border); margin: auto; }
.refresh-link::backdrop { background: #0f172a80; }
.row, .choice { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.row h3 { margin: 0 auto 0 0; }
.summary { background: var(--surface-alt); padding: 14px; border-radius: 8px; margin: 14px 0; overflow-wrap: anywhere; }
.summary strong, progress { display: block; }
progress { accent-color: var(--primary); width: 100%; height: 8px; margin: 10px 0; }
details, .choice { margin: 12px 0; overflow-wrap: anywhere; }
summary { cursor: pointer; }
p, details { color: var(--muted); font-size: .88rem; }
.success { color: var(--success); }
.error { color: var(--danger); }
</style>
