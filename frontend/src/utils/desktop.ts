export interface DesktopHostMessage {
  type: 'pickedDir' | 'torrentDrop'
  path?: string
  name?: string
  data?: string
}

interface WebViewBridge {
  postMessage: (message: string) => void
  addEventListener: (type: 'message', listener: (event: { data: unknown }) => void) => void
  removeEventListener: (type: 'message', listener: (event: { data: unknown }) => void) => void
}

function getBridge(): WebViewBridge | null {
  const win = window as unknown as { chrome?: { webview?: WebViewBridge } }
  return win.chrome?.webview ?? null
}

export const hasDesktopShell = (): boolean => getBridge() !== null

export function revealInExplorer(path: string): void {
  getBridge()?.postMessage(JSON.stringify({ type: 'reveal', path }))
}

export function openLocalPath(path: string): void {
  getBridge()?.postMessage(JSON.stringify({ type: 'open', path }))
}

export function requestPickDir(): void {
  getBridge()?.postMessage(JSON.stringify({ type: 'pickDir' }))
}

export function notifyDesktop(title: string, body: string): void {
  getBridge()?.postMessage(JSON.stringify({ type: 'notify', title, body }))
}

export function onDesktopMessage(handler: (msg: DesktopHostMessage) => void): () => void {
  const bridge = getBridge()
  if (!bridge) return () => {}
  const listener = (event: { data: unknown }) => {
    try {
      const parsed =
        typeof event.data === 'string'
          ? (JSON.parse(event.data) as DesktopHostMessage)
          : (event.data as DesktopHostMessage)
      if (parsed && typeof parsed === 'object' && 'type' in parsed) {
        handler(parsed)
      }
    } catch {
      // ignore invalid host frames
    }
  }
  bridge.addEventListener('message', listener)
  return () => bridge.removeEventListener('message', listener)
}
