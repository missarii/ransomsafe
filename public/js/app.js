/**
 * RansomSafe - Shared Frontend Logic
 */

const API_BASE = '';

async function fetchJSON(path, opts = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

function fmtDate(iso) {
  if (!iso) return '—';
  return new Date(iso).toLocaleString();
}

function fileSize(bytes) {
  if (!bytes) return '0 B';
  const k = 1024;
  const sizes = ['B','KB','MB','GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

async function loadDashboard() {
  try {
    const [stats, files, alerts] = await Promise.all([
      fetchJSON('/api/stats'),
      fetchJSON('/api/files'),
      fetchJSON('/api/alerts')
    ]);

    document.getElementById('statTotalFiles').textContent = stats.totalFiles;
    document.getElementById('statSafeFiles').textContent = stats.safeFiles;
    document.getElementById('statModifiedFiles').textContent = stats.modifiedFiles;
    document.getElementById('statActiveAlerts').textContent = stats.activeAlerts;

    const healthEl = document.getElementById('systemHealth');
    healthEl.innerHTML = `<span class="dot ${stats.systemHealth === 'healthy' ? '' : 'warning'}"></span>${stats.systemHealth === 'healthy' ? 'System Healthy' : 'System Warning'}`;

    const agentEl = document.getElementById('agentStatus');
    if (agentEl) {
      agentEl.textContent = stats.agentRunning ? '● Agent Online' : '● Agent Offline';
      agentEl.style.color = stats.agentRunning ? 'var(--success)' : 'var(--danger)';
    }

    // Files table
    const tbody = document.getElementById('filesTableBody');
    tbody.innerHTML = '';
    files.forEach(f => {
      const row = document.createElement('tr');
      row.innerHTML = `
        <td><strong>${f.name}</strong></td>
        <td>${f.type}</td>
        <td>${fileSize(f.size)}</td>
        <td style="font-size:0.75rem;font-family:monospace">${f.hash || '—'}</td>
        <td><span class="badge badge-${f.status}">${f.status}</span></td>
        <td>${fmtDate(f.lastModified)}</td>
      `;
      tbody.appendChild(row);
    });

    // Alerts table (recent 5)
    const atbody = document.getElementById('alertsTableBody');
    atbody.innerHTML = '';
    alerts.slice(0, 5).forEach(a => {
      const row = document.createElement('tr');
      row.innerHTML = `
        <td>${fmtDate(a.timestamp)}</td>
        <td>${a.title}</td>
        <td><span class="badge badge-${a.severity}">${a.severity}</span></td>
        <td><span class="badge badge-${a.status}">${a.status}</span></td>
      `;
      atbody.appendChild(row);
    });

    // Demo banner
    const banner = document.getElementById('demoBanner');
    if (stats.modifiedFiles > 0 || stats.activeAlerts > 0) {
      banner.style.display = 'flex';
    }
  } catch (err) {
    console.error('Dashboard load error:', err);
  }
}

async function refreshData() {
  await loadDashboard();
}

// Auto-refresh dashboard every 10 seconds if on dashboard page
if (document.getElementById('statTotalFiles')) {
  loadDashboard();
  setInterval(loadDashboard, 10000);
}