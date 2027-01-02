// Keep the original string for delivery. Serializing a URL can alter a signed query.
export function acceptable(raw) {
  if (typeof raw !== 'string' || raw.length > 32768 || !/^https?:\/\//i.test(raw) ||
      /[\s#\\]/.test(raw)) return false
  try {
    const url = new URL(raw)
    return !!url.hostname && !url.username && !url.password
  } catch { return false }
}
export function eligiblePage(raw) {
  try {
    const page = new URL(raw)
    return !page.username && !page.password &&
      (page.protocol === 'https:' || (page.protocol === 'http:' &&
        ['127.0.0.1', 'localhost', '[::1]'].includes(page.hostname))) &&
      (page.pathname === '/' || page.pathname.startsWith('/ui/'))
  } catch { return false }
}
export function candidate(item, binding) {
  if (item.incognito || item.byExtensionId || item.state === 'interrupted' ||
      !Number.isFinite(Date.parse(item.startTime)) || Date.parse(item.startTime) < binding.started ||
      Date.parse(item.startTime) >= binding.expires) return
  const url = item.finalUrl || item.url
  if (!acceptable(url)) return
  return { id: item.id, url, started: Date.parse(item.startTime), name: item.filename?.split(/[/\\]/).pop() || '',
    size: item.totalBytes > 0 ? item.totalBytes : 0 }
}
