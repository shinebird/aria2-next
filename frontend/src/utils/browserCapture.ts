export interface Capture {
  nonce: string
  expires: number
  close(): void
}

export function randomId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)),
    byte => byte.toString(16).padStart(2, '0')).join('')
}

export function masked(value: string): string {
  return value.replace(/\/\/[^/]*@/, '//***@').replace(/[?#].*/, '?…')
}

export function validLink(raw: unknown): raw is string {
  if (typeof raw !== 'string' || raw.length > 32768 || !/^https?:\/\//i.test(raw) ||
      /[\s#\\]/.test(raw)) return false
  try {
    const url = new URL(raw)
    return !!url.hostname && !url.username && !url.password
  } catch { return false }
}

export function beginCapture(gid: string, bound: () => void, deliver: (url: string) => void,
                             timeout: () => void): Capture {
  const nonce = randomId()
  const expires = Date.now() + 120000
  let connected = false
  function receive(event: MessageEvent) {
    if (event.origin !== location.origin || event.source !== window || Date.now() >= expires) return
    const data = event.data
    if (data?.channel !== 'aria2-next-refresh' || data.nonce !== nonce || data.gid !== gid) return
    if (data.type === 'bind') {
      connected = true
      bound()
    } else if (connected && data.type === 'offer' && validLink(data.url)) {
      close()
      deliver(data.url)
    }
  }
  const timer = window.setTimeout(() => { close(); timeout() }, 120000)
  function close() {
    window.removeEventListener('message', receive)
    window.clearTimeout(timer)
  }
  window.addEventListener('message', receive)
  return { nonce, expires, close }
}
