import type {
  GlobalStat,
  ReplacementCheck,
  ReplacementResult,
  OptionDescriptor,
  SeedPressureStatus,
  TaskFile,
  TaskPeer,
  TaskServerGroup,
  TaskStatus,
  UpnpStatus,
  UriEntry,
  VersionInfo
} from '../types'

interface PendingCall {
  resolve: (value: unknown) => void
  reject: (err: Error) => void
}

interface JsonRpcResponse {
  id?: string | number | null
  result?: unknown
  error?: { code: number; message: string }
}

const STORAGE_TOKEN_KEY = 'aria2_next_rpc_token'
const STORAGE_ENDPOINT_KEY = 'aria2_next_rpc_endpoint'

export class RpcClient {
  private ws: WebSocket | null = null
  private pending = new Map<string, PendingCall>()
  private seq = 1
  private reconnectTimer: number | null = null
  private closed = false
  public onStatusChange: ((connected: boolean) => void) | null = null

  get token(): string {
    return localStorage.getItem(STORAGE_TOKEN_KEY) ?? ''
  }

  set token(value: string) {
    localStorage.setItem(STORAGE_TOKEN_KEY, value.trim())
  }

  get endpoint(): string {
    const saved = localStorage.getItem(STORAGE_ENDPOINT_KEY)
    if (saved) return saved
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    return `${proto}//${window.location.host}/jsonrpc`
  }

  set endpoint(value: string) {
    localStorage.setItem(STORAGE_ENDPOINT_KEY, value.trim())
    this.reconnect()
  }

  private httpEndpoint(): string {
    const ep = this.endpoint
    if (ep.startsWith('wss://')) return 'https://' + ep.slice(6)
    if (ep.startsWith('ws://')) return 'http://' + ep.slice(5)
    return ep
  }

  connect(): void {
    this.closed = false
    if (this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) {
      return
    }
    try {
      const ws = new WebSocket(this.endpoint)
      this.ws = ws
      ws.onopen = () => {
        this.onStatusChange?.(true)
      }
      ws.onclose = () => {
        this.onStatusChange?.(false)
        this.rejectAll(new Error('WebSocket disconnected'))
        if (!this.closed) {
          this.scheduleReconnect()
        }
      }
      ws.onerror = () => {
        ws.close()
      }
      ws.onmessage = (evt) => {
        try {
          const data = JSON.parse(String(evt.data)) as JsonRpcResponse
          if (data.id === undefined || data.id === null) return
          const key = String(data.id)
          const waiter = this.pending.get(key)
          if (!waiter) return
          this.pending.delete(key)
          if (data.error) {
            waiter.reject(new Error(`${data.error.message} (${data.error.code})`))
          } else {
            waiter.resolve(data.result)
          }
        } catch {
          // ignore malformed push frame
        }
      }
    } catch {
      this.onStatusChange?.(false)
      this.scheduleReconnect()
    }
  }

  reconnect(): void {
    this.disconnect()
    this.connect()
  }

  disconnect(): void {
    this.closed = true
    if (this.reconnectTimer !== null) {
      window.clearTimeout(this.reconnectTimer)
      this.reconnectTimer = null
    }
    if (this.ws) {
      this.ws.close()
      this.ws = null
    }
    this.rejectAll(new Error('Disconnected'))
  }

  private scheduleReconnect(): void {
    if (this.reconnectTimer !== null) return
    this.reconnectTimer = window.setTimeout(() => {
      this.reconnectTimer = null
      this.connect()
    }, 2000)
  }

  private rejectAll(err: Error): void {
    for (const waiter of this.pending.values()) {
      waiter.reject(err)
    }
    this.pending.clear()
  }

  async call<T>(method: string, params: unknown[] = []): Promise<T> {
    const authParams = this.token ? [`token:${this.token}`, ...params] : params
    const id = `ui-${this.seq++}`
    const payload = JSON.stringify({ jsonrpc: '2.0', id, method, params: authParams })

    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      return new Promise<T>((resolve, reject) => {
        this.pending.set(id, {
          resolve: (v) => resolve(v as T),
          reject
        })
        this.ws!.send(payload)
      })
    }

    const res = await fetch(this.httpEndpoint(), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: payload
    })
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`)
    }
    const data = (await res.json()) as JsonRpcResponse
    if (data.error) {
      throw new Error(`${data.error.message} (${data.error.code})`)
    }
    return data.result as T
  }

  getVersion(): Promise<VersionInfo> {
    return this.call('aria2.getVersion')
  }

  getGlobalStat(): Promise<GlobalStat> {
    return this.call('aria2.getGlobalStat')
  }

  getGlobalOption(): Promise<Record<string, string>> {
    return this.call('aria2.getGlobalOption')
  }

  changeGlobalOption(options: Record<string, string>): Promise<string> {
    return this.call('aria2.changeGlobalOption', [options])
  }

  listOptions(): Promise<OptionDescriptor[]> {
    return this.call('aria2next.listOptions')
  }

  getOption(gid: string): Promise<Record<string, string>> {
    return this.call('aria2.getOption', [gid])
  }

  changeOption(gid: string, options: Record<string, string>): Promise<string> {
    return this.call('aria2.changeOption', [gid, options])
  }

  tellStatus(gid: string, keys?: string[]): Promise<TaskStatus> {
    return this.call('aria2.tellStatus', keys ? [gid, keys] : [gid])
  }

  tellActive(): Promise<TaskStatus[]> {
    return this.call('aria2.tellActive')
  }

  tellWaiting(offset = 0, num = 100): Promise<TaskStatus[]> {
    return this.call('aria2.tellWaiting', [offset, num])
  }

  tellStopped(offset = 0, num = 100): Promise<TaskStatus[]> {
    return this.call('aria2.tellStopped', [offset, num])
  }

  getFiles(gid: string): Promise<TaskFile[]> {
    return this.call('aria2.getFiles', [gid])
  }

  getPeers(gid: string): Promise<TaskPeer[]> {
    return this.call('aria2.getPeers', [gid])
  }

  getServers(gid: string): Promise<TaskServerGroup[]> {
    return this.call('aria2.getServers', [gid])
  }

  getUris(gid: string): Promise<UriEntry[]> {
    return this.call('aria2.getUris', [gid])
  }

  addUri(uris: string[], options: Record<string, string> = {}): Promise<string> {
    return this.call('aria2.addUri', [uris, options])
  }

  addTorrent(base64: string, options: Record<string, string> = {}): Promise<string> {
    return this.call('aria2.addTorrent', [base64, [], options])
  }

  addMetalink(base64: string, options: Record<string, string> = {}): Promise<string[]> {
    return this.call('aria2.addMetalink', [base64, options])
  }

  changePosition(gid: string, pos: number, how: 'POS_SET' | 'POS_CUR' | 'POS_END'): Promise<number> {
    return this.call('aria2.changePosition', [gid, pos, how])
  }

  pause(gid: string): Promise<string> {
    return this.call('aria2.pause', [gid])
  }

  forcePause(gid: string): Promise<string> {
    return this.call('aria2.forcePause', [gid])
  }

  unpause(gid: string): Promise<string> {
    return this.call('aria2.unpause', [gid])
  }

  remove(gid: string): Promise<string> {
    return this.call('aria2.remove', [gid])
  }

  forceRemove(gid: string): Promise<string> {
    return this.call('aria2.forceRemove', [gid])
  }

  removeDownloadResult(gid: string): Promise<string> {
    return this.call('aria2.removeDownloadResult', [gid])
  }

  pauseAll(): Promise<string> {
    return this.call('aria2.pauseAll')
  }

  forcePauseAll(): Promise<string> {
    return this.call('aria2.forcePauseAll')
  }

  unpauseAll(): Promise<string> {
    return this.call('aria2.unpauseAll')
  }

  purgeDownloadResult(): Promise<string> {
    return this.call('aria2.purgeDownloadResult')
  }

  saveSession(): Promise<string> {
    return this.call('aria2.saveSession')
  }

  shutdown(): Promise<string> {
    return this.call('aria2.shutdown')
  }

  forceShutdown(): Promise<string> {
    return this.call('aria2.forceShutdown')
  }

  // A long validation must not occupy the socket used for cancellation and progress.
  async checkReplacement(gid: string, uris: string[], full: boolean, requestId: string,
                         signal: AbortSignal): Promise<ReplacementCheck> {
    const validation = new RpcClient()
    const close = () => validation.disconnect()
    try {
      signal.throwIfAborted()
      await new Promise<void>((resolve, reject) => {
        const finish = (ok: boolean) => {
          window.clearTimeout(timeout)
          signal.removeEventListener('abort', failed)
          validation.onStatusChange = null
          if (ok) resolve()
          else reject(new Error('无法连接验证服务'))
        }
        const failed = () => finish(false)
        const timeout = window.setTimeout(failed, 10000)
        signal.addEventListener('abort', failed, { once: true })
        validation.onStatusChange = finish
        validation.connect()
      })
      signal.throwIfAborted()
      signal.addEventListener('abort', close, { once: true })
      return await validation.call('aria2next.checkReplacement',
        [gid, { uris, verification: full ? 'full' : 'sample', requestId }])
    } finally {
      signal.removeEventListener('abort', close)
      validation.onStatusChange = null
      close()
    }
  }

  replacementProgress(gid: string, requestId: string): Promise<ReplacementCheck> {
    return this.call('aria2next.checkReplacement', [gid, { requestId, progress: true }])
  }

  cancelReplacement(gid: string, requestId: string): Promise<string> {
    return this.call('aria2next.cancelReplacement', [gid, requestId])
  }

  replaceUri(gid: string, ticket: string, resume: boolean, confirmSampled: boolean,
             confirmDowngrade: boolean): Promise<ReplacementResult> {
    return this.call('aria2next.replaceUri', [gid, { ticket, resume, confirmSampled, confirmDowngrade }])
  }

  changeUri(gid: string, delUris: string[], addUris: string[], pos = 0): Promise<[number, number]> {
    return this.call('aria2.changeUri', [gid, 1, delUris, addUris, pos])
  }

  relocate(gid: string, options: { dir?: string; out?: string }): Promise<string> {
    return this.call('aria2next.relocate', [gid, options])
  }

  getSeedPressure(): Promise<SeedPressureStatus> {
    return this.call('aria2next.getSeedPressure')
  }

  getUpnpStatus(): Promise<UpnpStatus> {
    return this.call('aria2.getUpnpStatus')
  }

  addTracker(gid: string, url: string, tier = 0): Promise<string> {
    return this.call('aria2next.addTracker', [gid, url, tier])
  }

  removeTracker(gid: string, url: string): Promise<string> {
    return this.call('aria2next.removeTracker', [gid, url])
  }

  createTorrent(params: {
    path: string
    output: string
    pieceLength?: number
    trackers?: string[]
    comment?: string
    private?: boolean
  }): Promise<{
    output: string
    infoHash: string
    pieceLength: string
    pieces: string
    totalLength: string
  }> {
    return this.call('aria2next.createTorrent', [params])
  }
}

export const rpc = new RpcClient()
