// --- navigation ---
const navButtons = document.querySelectorAll('.nav-btn');
const views = document.querySelectorAll('.view');

navButtons.forEach((btn) => {
  btn.addEventListener('click', () => {
    navButtons.forEach((b) => b.classList.remove('active'));
    views.forEach((v) => v.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById('view-' + btn.dataset.view).classList.add('active');
    if (btn.dataset.view === 'quarantine') loadQuarantine();
    if (btn.dataset.view === 'settings') loadSettings();
  });
});

// --- scan view ---
let pickedPath = null;
let lastResults = [];

document.getElementById('btn-pick-folder').addEventListener('click', async () => {
  const folder = await window.guardian.pickFolder();
  if (!folder) return;
  pickedPath = folder;
  document.getElementById('picked-path').textContent = folder;
  document.getElementById('btn-start-scan').disabled = false;
});

document.getElementById('btn-start-scan').addEventListener('click', async () => {
  if (!pickedPath) return;
  document.getElementById('btn-start-scan').disabled = true;
  document.getElementById('btn-pick-folder').disabled = true;
  document.getElementById('btn-cancel-scan').classList.remove('hidden');
  document.getElementById('progress-card').classList.remove('hidden');
  document.getElementById('results-card').classList.add('hidden');
  document.getElementById('progress-label').textContent = 'Scanning…';

  const result = await window.guardian.startScan(pickedPath);
  renderResults(result);

  document.getElementById('btn-start-scan').disabled = false;
  document.getElementById('btn-pick-folder').disabled = false;
  document.getElementById('btn-cancel-scan').classList.add('hidden');
});

document.getElementById('btn-cancel-scan').addEventListener('click', async () => {
  await window.guardian.cancelScan();
});

window.guardian.onScanProgress((p) => {
  const pct = p.total > 0 ? Math.round((p.scanned / p.total) * 100) : 0;
  document.getElementById('progress-fill').style.width = pct + '%';
  document.getElementById('progress-count').textContent = `${p.scanned} / ${p.total}`;
  document.getElementById('progress-file').textContent = p.currentFile || '';
  document.getElementById('stat-vt').textContent = p.vtChecked;
  document.getElementById('stat-flagged').textContent = p.flagged;
});

window.guardian.onScheduledComplete((count) => {
  if (count > 0) {
    alert(`Scheduled scan found ${count} flagged file(s). Check the Scan tab results / Quarantine.`);
  }
});

function renderResults(result) {
  lastResults = result.results.filter((r) => r.status === 'malicious' || r.status === 'suspicious');
  document.getElementById('progress-label').textContent = result.cancelled ? 'Cancelled' : 'Done';
  document.getElementById('results-card').classList.remove('hidden');

  const summary = document.getElementById('results-summary');
  summary.textContent = `${result.scanned} file(s) scanned, ${result.vtChecked} checked against VirusTotal, ${result.flagged} flagged.`;

  const list = document.getElementById('results-list');
  list.innerHTML = '';

  if (lastResults.length === 0) {
    list.innerHTML = '<div class="empty-state">No threats found.</div>';
    return;
  }

  lastResults.forEach((r) => {
    const row = document.createElement('div');
    row.className = 'result-row ' + r.status;
    row.innerHTML = `
      <div class="result-path">
        <div>${escapeHtml(r.path)}</div>
        <div class="muted">${r.detections} detection(s)${r.name ? ' · ' + escapeHtml(r.name) : ''}</div>
      </div>
      <span class="result-badge badge-${r.status}">${r.status.toUpperCase()}</span>
      <div class="result-actions">
        <button class="btn btn-danger" data-action="quarantine" data-path="${escapeAttr(r.path)}" data-reason="${escapeAttr(r.status + ': ' + r.detections + ' detections')}">Quarantine</button>
      </div>
    `;
    list.appendChild(row);
  });

  list.querySelectorAll('[data-action="quarantine"]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      btn.textContent = 'Quarantining…';
      const res = await window.guardian.quarantineFile(btn.dataset.path, btn.dataset.reason);
      if (res.ok) {
        btn.closest('.result-row').remove();
      } else {
        alert('Failed to quarantine: ' + res.error);
        btn.disabled = false;
        btn.textContent = 'Quarantine';
      }
    });
  });
}

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}
function escapeAttr(str) {
  return String(str).replace(/"/g, '&quot;');
}

// --- quarantine view ---
async function loadQuarantine() {
  const items = await window.guardian.listQuarantine();
  const list = document.getElementById('quarantine-list');
  list.innerHTML = '';

  if (items.length === 0) {
    list.innerHTML = '<div class="empty-state">Quarantine is empty.</div>';
    return;
  }

  items.forEach((item) => {
    const row = document.createElement('div');
    row.className = 'quarantine-row';
    row.innerHTML = `
      <div>
        <div>${escapeHtml(item.originalPath)}</div>
        <div class="quarantine-meta">${escapeHtml(item.reason)} · ${new Date(item.quarantinedAt).toLocaleString()} · ${(item.size / 1024).toFixed(1)} KB</div>
      </div>
      <div class="result-actions">
        <button class="btn" data-action="restore" data-id="${item.id}">Restore</button>
        <button class="btn btn-danger" data-action="delete" data-id="${item.id}">Delete Forever</button>
      </div>
    `;
    list.appendChild(row);
  });

  list.querySelectorAll('[data-action="restore"]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const res = await window.guardian.restoreQuarantine(btn.dataset.id);
      if (!res.ok) alert('Restore failed: ' + res.error);
      loadQuarantine();
    });
  });
  list.querySelectorAll('[data-action="delete"]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (!confirm('Permanently delete this file? This cannot be undone.')) return;
      const res = await window.guardian.deleteQuarantine(btn.dataset.id);
      if (!res.ok) alert('Delete failed: ' + res.error);
      loadQuarantine();
    });
  });
}

// --- settings view ---
let scheduleTargets = [];

async function loadSettings() {
  const s = await window.guardian.getSettings();
  document.getElementById('input-vt-key').value = s.vtApiKey || '';
  document.getElementById('input-schedule-enabled').checked = !!s.scheduleEnabled;
  document.getElementById('input-schedule-hours').value = s.scheduleIntervalHours || 24;
  scheduleTargets = s.scheduleTargets || [];
  renderTargets();
}

function renderTargets() {
  const list = document.getElementById('schedule-targets-list');
  list.innerHTML = '';
  if (scheduleTargets.length === 0) {
    list.innerHTML = '<div class="empty-state">No folders added.</div>';
    return;
  }
  scheduleTargets.forEach((t, i) => {
    const row = document.createElement('div');
    row.className = 'target-row';
    row.innerHTML = `<span>${escapeHtml(t)}</span><button data-i="${i}" class="btn btn-danger">Remove</button>`;
    list.appendChild(row);
  });
  list.querySelectorAll('button').forEach((btn) => {
    btn.addEventListener('click', () => {
      scheduleTargets.splice(Number(btn.dataset.i), 1);
      renderTargets();
    });
  });
}

document.getElementById('btn-add-target').addEventListener('click', async () => {
  const folder = await window.guardian.pickFolder();
  if (!folder) return;
  if (!scheduleTargets.includes(folder)) scheduleTargets.push(folder);
  renderTargets();
});

document.getElementById('btn-save-key').addEventListener('click', async () => {
  const key = document.getElementById('input-vt-key').value;
  await window.guardian.setSettings({ vtApiKey: key });
  const msg = document.getElementById('key-saved-msg');
  msg.classList.remove('hidden');
  setTimeout(() => msg.classList.add('hidden'), 2000);
});

document.getElementById('btn-save-schedule').addEventListener('click', async () => {
  const enabled = document.getElementById('input-schedule-enabled').checked;
  const hours = Number(document.getElementById('input-schedule-hours').value) || 24;
  await window.guardian.setSettings({
    scheduleEnabled: enabled,
    scheduleIntervalHours: hours,
    scheduleTargets
  });
  const msg = document.getElementById('schedule-saved-msg');
  msg.classList.remove('hidden');
  setTimeout(() => msg.classList.add('hidden'), 3000);
});

// initial load
loadSettings();
