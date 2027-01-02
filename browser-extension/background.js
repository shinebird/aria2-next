import { acceptable, candidate, eligiblePage } from './links.js'

const menu = 'aria2-next-update'
const alarm = 'clear-binding'
const store = chrome.storage.session
// All session mutations run in order, including expiration and simultaneous downloads.
let last = Promise.resolve()
function enqueue(work) {
  const result = last.then(work)
  last = result.catch(() => {})
  return result
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: menu, title: '用于更新 aria2-next 下载链接', contexts: ['link'],
    targetUrlPatterns: ['http://*/*', 'https://*/*']
  })
})

async function clear() {
  await store.remove('binding')
  await chrome.alarms.clear(alarm)
  await chrome.action.setBadgeText({ text: '' })
}
async function current() {
  const { binding } = await store.get('binding')
  if (!binding) return
  if (Date.now() < binding.expires) return binding
  await clear()
}
chrome.alarms.onAlarm.addListener(a => {
  if (a.name === alarm) void enqueue(current)
})

async function send(binding, type, url) {
  if (Date.now() >= binding.expires) return false
  try {
    const reply = await chrome.tabs.sendMessage(binding.tabId,
      { type, url, gid: binding.gid, nonce: binding.nonce },
      { documentId: binding.documentId })
    return reply?.accepted === true
  } catch { return false }
}

async function bind() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
  if (!tab?.id || tab.incognito || !eligiblePage(tab.url)) throw new Error('target')
  const [frame] = await chrome.scripting.executeScript({
    target: { tabId: tab.id, frameIds: [0] }, files: ['bridge.js']
  })
  const r = frame?.result
  if (!frame?.documentId || !r || !/^[0-9a-f]{32}$/.test(r.nonce) ||
      !/^[0-9a-f]{16}$/.test(r.gid) || !Number.isFinite(r.expires)) throw new Error('target')
  const binding = { gid: r.gid, nonce: r.nonce, tabId: tab.id, documentId: frame.documentId,
    origin: new URL(tab.url).origin,
    name: r.name.slice(0, 250), size: r.size, downloads: false, ids: [],
    started: Date.now(), expires: Math.min(Date.now() + 120000, r.expires) }
  if (!(await send(binding, 'bind'))) throw new Error('target')
  await store.set({ binding })
  await chrome.alarms.create(alarm, { when: binding.expires })
  await chrome.action.setBadgeText({ text: 'ON' })
}
async function deliver(binding, url) {
  if (!acceptable(url) || !(await send(binding, 'offer', url))) {
    await clear()
    throw new Error('expired')
  }
  await clear()
}

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId !== menu || tab?.incognito || !acceptable(info.linkUrl)) return
  void enqueue(async () => {
    const binding = await current()
    if (binding) await deliver(binding, info.linkUrl)
  })
})

function created(item) {
  void enqueue(async () => {
    const binding = await current()
    if (!binding?.downloads || !candidate(item, binding) || binding.ids.includes(item.id)) return
    // Store IDs only. Resolve the latest filename, size and final URL on user selection.
    binding.ids = [item.id, ...binding.ids].slice(0, 12)
    await store.set({ binding })
    await chrome.action.setBadgeText({ text: String(binding.ids.length) })
  })
}
function listen() {
  const source = chrome.downloads?.onCreated
  if (source && !source.hasListener(created)) source.addListener(created)
}
listen()
chrome.permissions.onAdded.addListener(listen)
chrome.permissions.onRemoved.addListener(p => {
  if (p.permissions?.includes('downloads')) void enqueue(clear)
})
function discardTab(tabId) {
  void enqueue(async () => { if ((await current())?.tabId === tabId) await clear() })
}
chrome.tabs.onRemoved.addListener(discardTab)
chrome.tabs.onUpdated.addListener((tabId, change) => {
  if (change.status === 'loading') discardTab(tabId)
})

async function lookup(binding, id) {
  if (!binding?.downloads || !binding.ids.includes(id)) throw new Error('unknown')
  const [item] = await chrome.downloads.search({ id })
  const result = item && candidate(item, binding)
  if (!result) throw new Error('unavailable')
  return { ...result, canPause: item.state === 'in_progress' && !item.paused }
}

async function handle({ action, id, nonce }) {
  if (action === 'bind') await bind()
  const binding = await current()
  if (!binding) return {}
  if (!['bind', 'get'].includes(action) && binding.nonce !== nonce) throw new Error('expired')
  if (action === 'stop') { await clear(); return {} }
  if (action === 'enable') {
    if (!(await chrome.permissions.contains({ permissions: ['downloads'] }))) throw new Error('denied')
    listen()
    binding.downloads = true
    binding.started = Date.now()
    await store.set({ binding })
  }
  if (action === 'offer' || action === 'pause') {
    const item = await lookup(binding, id)
    if (action === 'offer') {
      await deliver(binding, item.url)
      return { sent: true }
    }
    if (item.canPause) await chrome.downloads.pause(item.id)
  }
  const items = []
  for (const index of binding.ids) {
    try {
      const item = await lookup(binding, index)
      // Signed URLs never go to the popup.
      items.push({ id: item.id, name: item.name, size: item.size, started: item.started, canPause: item.canPause,
        host: new URL(item.url).host })
    } catch { /* The user may already have removed this browser download. */ }
  }
  const score = item => Number(item.name === binding.name) +
    (item.size > 0 && item.size === Number(binding.size) ? 2 : 0)
  items.sort((a, b) => score(b) - score(a))
  return { binding, items }
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (sender.id !== chrome.runtime.id || sender.url !== chrome.runtime.getURL('popup.html')) return
  enqueue(() => handle(msg)).then(reply, () => reply({ failed: true }))
  return true
})
