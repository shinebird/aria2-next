export function formatBytes(value: string | number): string {
  const bytes = Number(value) || 0
  if (bytes <= 0) return '0 B'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  const exp = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1)
  const scaled = bytes / Math.pow(1024, exp)
  return `${scaled >= 100 ? scaled.toFixed(0) : scaled >= 10 ? scaled.toFixed(1) : scaled.toFixed(2)} ${units[exp]}`
}

export function formatSpeed(bytesPerSec: string | number): string {
  return `${formatBytes(bytesPerSec)}/s`
}

export function formatEta(total: string | number, completed: string | number, speed: string | number): string {
  const t = Number(total) || 0
  const c = Number(completed) || 0
  const s = Number(speed) || 0
  if (t <= 0 || s <= 0 || c >= t) return '--'
  const sec = Math.ceil((t - c) / s)
  const h = Math.floor(sec / 3600)
  const m = Math.floor((sec % 3600) / 60)
  const rem = sec % 60
  if (h > 0) return `${h}h ${m}m`
  if (m > 0) return `${m}m ${rem}s`
  return `${rem}s`
}

export function progressPercent(total: string | number, completed: string | number): number {
  const t = Number(total) || 0
  const c = Number(completed) || 0
  if (t <= 0) return 0
  return Math.max(0, Math.min(100, (c / t) * 100))
}

export function taskDisplayName(task: {
  gid: string
  bittorrent?: { info?: { name?: string } }
  files?: { path: string; uris?: { uri: string }[] }[]
}): string {
  const btName = task.bittorrent?.info?.name
  if (btName) return btName
  const filePath = task.files?.[0]?.path
  if (filePath) {
    const parts = filePath.split(/[/\\]/)
    const leaf = parts[parts.length - 1]
    if (leaf) return leaf
  }
  const uri = task.files?.[0]?.uris?.[0]?.uri
  if (uri) {
    try {
      const parsed = new URL(uri)
      const tail = parsed.pathname.split('/').filter(Boolean).pop()
      if (tail) return decodeURIComponent(tail)
    } catch {
      return uri
    }
    return uri
  }
  return task.gid
}
