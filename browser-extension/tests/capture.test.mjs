import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import vm from 'node:vm'
import { acceptable, candidate, eligiblePage } from '../links.js'

const own = 'chrome-extension://test/'
const url = 'https://example.org/software.iso?sig=%2F%2B%3D'
const session = { gid: '0123456789abcdef', nonce: '0123456789abcdef'.repeat(2),
  expires: Date.now() + 120000, name: 'software.iso', size: '100' }
const item = { state: 'in_progress', id: 15, filename: 'C:\\temp\\software.iso',
  url: 'https://example.org/redirect', finalUrl: url, totalBytes: 100 }
const event = () => ({
  addListener(fn) { this.fn = fn },
  hasListener(fn) { return fn === this.fn }
})

test('download filtering, privacy and loopback', () => {
  for (const bad of ['', 'file:///x', 'blob:http://a/', 'https://a b/', 'https://s/x#fragment', 'https://u:p@a/']) {
    assert.equal(acceptable(bad), false)
  }
  assert(eligiblePage('http://127.0.0.1:6800/ui/'))
  assert(!eligiblePage('http://127.0.0.1.evil.test:6800/ui/'))
  assert(!eligiblePage('https://example.org/not-ui'))
  const binding = { started: 1, expires: 5000 }
  const data = { ...item, startTime: new Date(1200).toISOString() }
  assert.equal(candidate(data,binding).name, 'software.iso')
  assert.equal(candidate(data,binding).url, url)
  for (const invalid of [{ incognito: true }, { byExtensionId: 'abc' }, { state: 'interrupted' },
    { startTime: new Date(0).toISOString() }, { startTime: new Date(5000).toISOString() }]) {
    assert.equal(candidate({ ...data, ...invalid }, binding), undefined)
  }
})

test('worker routes one candidate to the exact bound document and never cancels a download', async () => {
  let saved = {}
  let paused = 0
  const sent = []
  globalThis.chrome = {
    runtime: { id: 'test', getURL: path => own + path, onMessage: event(), onInstalled: event() },
    contextMenus: { create() {}, onClicked: event() },
    storage: { session: { get: async () => structuredClone(saved), set: async v => { saved = structuredClone(v) },
      remove: async () => { saved = {} } } },
    tabs: { query: async () => [{ id: 3, url: 'http://localhost:6800/ui/' }],
      sendMessage: async (...args) => { sent.push(args); return { accepted: true } }, onRemoved: event(), onUpdated: event() },
    scripting: { executeScript: async () => [{ documentId: 'doc', result: session }] },
    action: { async setBadgeText() {} },
    alarms: { clear: async () => {}, create() {}, onAlarm: event() },
    permissions: { contains: async () => true, onAdded: event(), onRemoved: event() },
    downloads: { onCreated: event(), search: async () => [item],
      pause: async id => { assert.equal(id, item.id); paused++ } }
  }
  await import('../background.js')
  const popup = (action, id, nonce = session.nonce) => new Promise(resolve =>
    chrome.runtime.onMessage.fn({ action, id, nonce }, { id: 'test', url: own + 'popup.html' }, resolve))
  assert.equal((await popup('bind')).binding.gid, session.gid)
  chrome.permissions.contains = async () => false
  assert.equal((await popup('enable')).failed, true)
  assert.equal((await popup('get')).binding.downloads, false)
  chrome.permissions.contains = async () => true
  item.startTime = new Date().toISOString()
  chrome.downloads.onCreated.fn(item)
  assert.deepEqual((await popup('get')).items, [])
  await popup('enable')
  item.startTime = new Date().toISOString()
  chrome.downloads.onCreated.fn(item)
  const list = await popup('get')
  assert.equal(list.items.length, 1)
  assert(!JSON.stringify([list,saved]).includes('sig='))
  assert.equal((await popup('offer', 15, 'stale')).failed, true)
  assert.equal((await popup('offer', 16)).failed, true)
  assert.equal(paused, 0)
  await popup('pause', 15)
  assert.equal(paused, 1)
  assert((await popup('offer', 15)).sent)
  assert.deepEqual(sent.at(-1), [3, { type: 'offer', url, gid: session.gid, nonce: session.nonce },
    { documentId: 'doc' }])
  assert(!saved.binding)
  await popup('bind')
  const click = { menuItemId: 'aria2-next-update', linkUrl: url }
  chrome.contextMenus.onClicked.fn(click, { incognito: true })
  assert((await popup('get')).binding)
  chrome.contextMenus.onClicked.fn(click, {})
  assert(!(await popup('get')).binding)
  assert.equal(sent.at(-1)[1].url, url)
  await popup('bind')
  saved.binding.expires = 0
  assert(!(await popup('get')).binding)
  await popup('bind')
  chrome.tabs.onRemoved.fn(4)
  assert((await popup('get')).binding)
  chrome.tabs.onRemoved.fn(3)
  assert(!(await popup('get')).binding)
  await popup('bind')
  chrome.tabs.onUpdated.fn(3, { status: 'loading' })
  assert(!(await popup('get')).binding)
  await popup('bind')
  chrome.tabs.sendMessage = async () => { throw new Error('Document navigated') }
  chrome.contextMenus.onClicked.fn(click, {})
  assert(!(await popup('get')).binding)
})

test('bridge refuses stale, closed, wrong task and foreign messages', async () => {
  const source = await readFile(new URL('../bridge.js', import.meta.url), 'utf8')
  const onMessage = event()
  const calls = []
  const win = { postMessage: (...args) => calls.push(args) }
  win.top = win
  let el = { dataset: { aria2Capture: session.nonce, gid: session.gid, expires: session.expires } }
  const ctx = vm.createContext({ document: { querySelector: () => el }, location: { origin: 'https://localhost' },
    window: win, chrome: { runtime: { id: 'test', onMessage } } })
  const info = vm.runInContext(source, ctx)
  assert.equal(info.gid, session.gid)
  function send(data, id = 'test') {
    let result
    onMessage.fn({ ...session, type: 'offer', url, ...data }, { id }, r => { result = r })
    return result.accepted
  }
  assert(!send({ gid: 'other' }))
  assert(!send({ nonce: 'other' }))
  assert(!send({}, 'other-extension'))
  assert(!send({ type: 'replaceUri' }))
  assert(send({}))
  el = null
  assert(!send({}))
  assert.equal(calls.length, 1)
  assert.equal(calls[0][1], 'https://localhost')
})
