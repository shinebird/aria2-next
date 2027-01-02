const $ = id => document.getElementById(id)
let nonce
function size(n) { return n > 0 ? (n / 1048576).toFixed(1) + ' MiB' : '大小未知' }

async function run(action, id) {
  $('message').textContent = ''
  try {
    const { binding, items, failed, sent } = await chrome.runtime.sendMessage({ action, nonce, id })
    if (failed) throw new Error()
    nonce = binding?.nonce
    $('target').hidden = $('stop').hidden = !binding
    $('enable').hidden = !binding || binding.downloads
    $('candidates').replaceChildren()
    $('bind').textContent = binding ? '重新绑定当前页面' : '绑定当前暂停任务'
    $('help').textContent = '在 aria2-next 暂停任务中点“从浏览器捕获”，再在该标签页绑定任务。'
    if (sent) $('message').textContent = '链接已送达。请回到 WebUI 检查验证结果。'
    if (!binding) return
    $('filename').textContent = binding.name
    $('metadata').textContent = binding.origin + ' · ' + size(Number(binding.size)) + ' · ' + binding.gid
    $('help').textContent = binding.downloads ?
      '重新点击网站下载按钮，再打开本扩展选择下载。浏览器下载不会自动停止。' :
      '在网页右键选择“用于更新 aria2-next 下载链接”。动态下载请先授权本次捕获。'
    for (const item of items) {
      const card = document.createElement('article')
      const title = document.createElement('strong')
      const meta = document.createElement('small')
      title.textContent = item.name || item.host
      const mismatch = item.size && Number(binding.size) && item.size !== Number(binding.size)
      const time = new Date(item.started).toLocaleTimeString('zh-CN', { hour12: false })
      meta.textContent = time + ' · ' + item.host + ' · ' + size(item.size) +
        (mismatch ? ' · 大小不同' : '')
      card.append(title, meta)
      for (const op of item.canPause ? ['offer', 'pause'] : ['offer']) {
        const button = document.createElement('button')
        button.textContent = op === 'offer' ? '将链接送到 WebUI 验证' : '暂停这次浏览器下载'
        if (op === 'pause') button.className = 'secondary'
        button.onclick = () => { button.disabled = true; void run(op, item.id) }
        card.append(button)
      }
      $('candidates').append(card)
    }
  } catch {
    $('message').textContent = '操作未完成。请检查权限，并在原 WebUI 标签页重新绑定。'
  }
}
$('enable').onclick = async () => {
  if (await chrome.permissions.request({ permissions: ['downloads'] })) await run('enable')
  else $('message').textContent = '未授权，仍可右键选择普通链接。'
}
$('bind').onclick = () => run('bind')
$('stop').onclick = () => run('stop')
void run('get')
