// Injected into the explicitly selected WebUI tab only, in the isolated world.
(() => {
  const find = () => document.querySelector('dialog[open] [data-aria2-capture]')
  const current = find()
  if (!current || window.top !== window) return null
  if (!globalThis.aria2NextReceiver) {
    globalThis.aria2NextReceiver = (msg, sender, reply) => {
      const el = find()
      if (sender.id !== chrome.runtime.id || !el || el.dataset.gid !== msg.gid ||
          el.dataset.aria2Capture !== msg.nonce || Number(el.dataset.expires) <= Date.now() ||
          !['offer', 'bind'].includes(msg.type)) {
        reply({ accepted: false })
        return
      }
      window.postMessage({ channel: 'aria2-next-refresh', type: msg.type, gid: msg.gid,
        nonce: msg.nonce, url: msg.url }, location.origin)
      reply({ accepted: true })
    }
    chrome.runtime.onMessage.addListener(globalThis.aria2NextReceiver)
  }
  const data = current.dataset
  return { gid: data.gid, nonce: data.aria2Capture, name: data.filename || '',
    size: data.size, expires: Number(data.expires) }
})()
