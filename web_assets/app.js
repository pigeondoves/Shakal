let currentFile = '';
const pid = () => document.getElementById('projectId').value.trim() || 'demo';

async function refreshAll() {
  const [tree, threads, chat] = await Promise.all([
    fetch('/api/tree?project=' + encodeURIComponent(pid())).then(r => r.json()),
    fetch('/api/threads?project=' + encodeURIComponent(pid())).then(r => r.json()),
    fetch('/api/chat?project=' + encodeURIComponent(pid())).then(r => r.json())
  ]);
  document.getElementById('fileTree').innerHTML = tree.map(f =>
    `<div class="file-item ${f===currentFile?'active':''}" onclick="openFile('${f}')">${f}</div>`
  ).join('') || '<div style="color:#8b949e;font-size:12px">Пусто</div>';

  document.getElementById('threadsList').innerHTML = threads.map(t =>
    `<div class="thread-card">
      <div style="display:flex;justify-content:space-between">
        <span class="badge">${t.role}</span>
        <button onclick="killRole('${t.role}')">Kill</button>
      </div>
      <div style="color:#8b949e;margin-top:4px;overflow:hidden;text-overflow:ellipsis">${t.url}</div>
    </div>`
  ).join('') || '<div style="color:#8b949e;font-size:12px">Нет активных тредов</div>';

  const box = document.getElementById('chatBox');
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 60;
  box.innerHTML = chat.map(m =>
    `<div class="msg ${m.sender}"><div class="msg-head">[${m.sender}] &rarr; [${m.role}]</div><div>${m.text.replace(/</g,'&lt;')}</div></div>`
  ).join('');
  if (atBottom) box.scrollTop = box.scrollHeight;
}

async function openFile(path) {
  currentFile = path;
  document.getElementById('curFileName').textContent = path;
  const res = await fetch('/api/file?project=' + encodeURIComponent(pid()) + '&path=' + encodeURIComponent(path)).then(r => r.json());
  document.getElementById('editor').value = res.content || '';
  refreshAll();
}

async function saveFile() {
  if (!currentFile) return;
  await fetch('/api/file', { method: 'POST', body: JSON.stringify({ project: pid(), path: currentFile, content: document.getElementById('editor').value }) });
  refreshAll();
}

function newFile() {
  const name = prompt('Имя файла (например app.py):');
  if (!name) return;
  currentFile = name;
  document.getElementById('curFileName').textContent = name;
  document.getElementById('editor').value = '';
  saveFile();
}

async function spawnPrompt() {
  const role = prompt('Роль (orchestrator, coder, bash, reviewer):', 'coder');
  if (!role) return;
  document.getElementById('statusBadge').textContent = 'spawning...';
  await fetch('/api/spawn', { method: 'POST', body: JSON.stringify({ project: pid(), role }) });
  document.getElementById('statusBadge').textContent = 'idle';
  refreshAll();
}

async function killRole(role) {
  await fetch('/api/kill', { method: 'POST', body: JSON.stringify({ project: pid(), role }) });
  refreshAll();
}

async function startGoal() {
  const goal = document.getElementById('goalInput').value.trim();
  if (!goal) return;
  document.getElementById('goalInput').value = '';
  document.getElementById('statusBadge').textContent = 'running...';
  await fetch('/api/run', { method: 'POST', body: JSON.stringify({ project: pid(), goal }) });
  refreshAll();
}

setInterval(refreshAll, 2500);
refreshAll();
