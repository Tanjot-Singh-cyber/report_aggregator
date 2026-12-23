let token = localStorage.getItem('ra_token');
let userEmail = localStorage.getItem('ra_email');
let allFindings = [];

function showMsg(id, text, isError = false) {
  const el = document.getElementById(id);
  el.textContent = text;
  el.className = 'msg ' + (isError ? 'err' : 'ok');
}

function escapeHtml(val) {
  if (val === null || val === undefined) return '';
  return String(val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function formatDate(iso) {
  if (!iso) return '-';
  return new Date(iso).toLocaleString();
}

function onAuthenticated() {
  document.getElementById('login-section').style.display = 'none';
  document.getElementById('signup-section').style.display = 'none';
  document.getElementById('dashboard-section').style.display = 'block';
  document.getElementById('user-bar').style.display = 'flex';
  document.getElementById('user-email').textContent = userEmail || '';
  loadAll();
}

function logout() {
  token = null;
  userEmail = null;
  localStorage.removeItem('ra_token');
  localStorage.removeItem('ra_email');
  document.getElementById('dashboard-section').style.display = 'none';
  document.getElementById('user-bar').style.display = 'none';
  document.getElementById('login-section').style.display = 'block';
}

function showSignup() {
  document.getElementById('login-section').style.display = 'none';
  document.getElementById('signup-section').style.display = 'block';
}

function showLogin() {
  document.getElementById('signup-section').style.display = 'none';
  document.getElementById('login-section').style.display = 'block';
}

async function login() {
  const email = document.getElementById('login-email').value;
  const password = document.getElementById('login-pass').value;
  const resp = await fetch('/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  const data = await resp.json();
  if (resp.ok) {
    token = data.access_token;
    userEmail = email;
    localStorage.setItem('ra_token', token);
    localStorage.setItem('ra_email', email);
    onAuthenticated();
  } else {
    showMsg('login-result', data.detail || JSON.stringify(data), true);
  }
}

async function signup() {
  const email = document.getElementById('signup-email').value;
  const password = document.getElementById('signup-pass').value;
  const resp = await fetch('/auth/signup', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  const data = await resp.json();
  if (resp.ok) {
    token = data.access_token;
    userEmail = email;
    localStorage.setItem('ra_token', token);
    localStorage.setItem('ra_email', email);
    onAuthenticated();
  } else if (resp.status === 202) {
    showMsg('signup-result', 'Signup successful! Please confirm your email, then log in.');
  } else {
    showMsg('signup-result', data.detail || JSON.stringify(data), true);
  }
}

async function apiFetch(url, options = {}) {
  const headers = { ...(options.headers || {}), Authorization: `Bearer ${token}` };
  const resp = await fetch(url, { ...options, headers });
  if (resp.status === 401) {
    logout();
    showMsg('login-result', 'Session expired. Please log in again.', true);
    throw new Error('Unauthorized');
  }
  return resp;
}

async function loadAll() {
  await Promise.all([loadAssets(), loadScans(), loadFindings()]);
}

async function uploadXml() {
  const fileInput = document.getElementById('xml-file');
  const tool = document.getElementById('xml-tool').value;
  if (!fileInput.files || fileInput.files.length === 0) {
    showMsg('upload-result', 'Please select an XML file first.', true);
    return;
  }

  const formData = new FormData();
  formData.append('file', fileInput.files[0]);
  formData.append('tool', tool);

  showMsg('upload-result', 'Uploading and parsing...');
  const resp = await apiFetch('/scans/upload', { method: 'POST', body: formData });
  const data = await resp.json();
  if (resp.ok) {
    const d = data.delta_summary || {};
    showMsg(
      'upload-result',
      `Parsed ${data.tool.toUpperCase()} report: ${data.findings_inserted} finding(s) saved, ` +
      `${data.duplicates_skipped} duplicate(s) skipped | Delta: ${d.new || 0} new, ` +
      `${d.continued || 0} continued, ${d.resolved || 0} resolved.`
    );
    await loadAll();
  } else {
    showMsg('upload-result', data.detail || JSON.stringify(data), true);
  }
}

async function loadAssets() {
  const resp = await apiFetch('/assets/');
  const data = await resp.json();
  document.getElementById('stat-assets').textContent = data.length;

  const tbody = document.getElementById('assets-tbody');
  tbody.innerHTML = data.length
    ? data.map((a) => `<tr><td>${a.id}</td><td>${escapeHtml(a.host)}</td><td>${formatDate(a.created_at)}</td></tr>`).join('')
    : '<tr><td colspan="3" style="color:#64748b;">No assets yet.</td></tr>';

  const select = document.getElementById('scan-asset-id');
  select.innerHTML = data.length
    ? data.map((a) => `<option value="${a.id}">${a.id}: ${escapeHtml(a.host)}</option>`).join('')
    : '<option value="">-- Create an Asset first --</option>';
}

async function createAsset() {
  const host = document.getElementById('asset-host').value.trim();
  if (!host) return showMsg('asset-msg', 'Enter a host.', true);
  const resp = await apiFetch('/assets/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ host }),
  });
  const data = await resp.json();
  if (resp.ok) {
    showMsg('asset-msg', `Added asset ${data.host} (ID ${data.id}).`);
    document.getElementById('asset-host').value = '';
    await loadAssets();
  } else {
    showMsg('asset-msg', data.detail || JSON.stringify(data), true);
  }
}

async function loadScans() {
  const resp = await apiFetch('/scans/');
  const data = await resp.json();
  document.getElementById('stat-scans').textContent = data.length;

  const tbody = document.getElementById('scans-tbody');
  tbody.innerHTML = data.length
    ? data.map((s) => `<tr><td>${s.id}</td><td>${s.asset_id}</td><td>${escapeHtml(s.tool)}</td><td>${formatDate(s.created_at)}</td></tr>`).join('')
    : '<tr><td colspan="4" style="color:#64748b;">No scans yet.</td></tr>';
}

async function createScan() {
  const asset_id = parseInt(document.getElementById('scan-asset-id').value, 10);
  const tool = document.getElementById('scan-tool').value.trim();
  if (!asset_id) return showMsg('scan-msg', 'Create or select an Asset first.', true);
  const resp = await apiFetch('/scans/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ asset_id, tool }),
  });
  const data = await resp.json();
  if (resp.ok) {
    showMsg('scan-msg', `Created scan ID ${data.id}.`);
    await loadScans();
  } else {
    showMsg('scan-msg', data.detail || JSON.stringify(data), true);
  }
}

async function loadFindings() {
  const resp = await apiFetch('/findings/');
  allFindings = await resp.json();
  document.getElementById('stat-findings').textContent = allFindings.length;
  document.getElementById('stat-new').textContent = allFindings.filter((f) => f.status === 'new').length;
  document.getElementById('stat-continued').textContent = allFindings.filter((f) => f.status === 'continued').length;
  document.getElementById('stat-resolved').textContent = allFindings.filter((f) => f.status === 'resolved').length;
  renderFindings();
}

function severityBadge(sev) {
  const s = (sev || 'info').toLowerCase();
  const cls = ['critical', 'high', 'medium', 'low'].includes(s) ? `sev-${s}` : 'sev-info';
  return `<span class="badge ${cls}">${escapeHtml(sev || 'Info')}</span>`;
}

function statusBadge(st) {
  const s = (st || 'new').toLowerCase();
  const cls = ['new', 'continued', 'resolved'].includes(s) ? `st-${s}` : 'st-new';
  return `<span class="badge ${cls}">${escapeHtml(s)}</span>`;
}

function renderFindings() {
  const q = document.getElementById('filter-search').value.toLowerCase();
  const sevFilter = document.getElementById('filter-severity').value;
  const stFilter = document.getElementById('filter-status').value;

  const filtered = allFindings.filter((f) => {
    if (sevFilter && f.severity !== sevFilter) return false;
    if (stFilter && f.status !== stFilter) return false;
    if (q) {
      const hay = `${f.title || ''} ${f.host || ''} ${f.endpoint || ''}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const tbody = document.getElementById('findings-tbody');
  tbody.innerHTML = filtered.length
    ? filtered.map((f) => `
        <tr>
          <td>${f.id}</td>
          <td><strong>${escapeHtml(f.title)}</strong></td>
          <td>${escapeHtml(f.host || '-')}</td>
          <td>${f.port ?? '-'}</td>
          <td>${escapeHtml(f.endpoint || '-')}</td>
          <td>${severityBadge(f.severity)}</td>
          <td>${f.cvss_score ?? '-'}</td>
          <td>${statusBadge(f.status)}</td>
          <td>${f.scan_id}</td>
        </tr>`).join('')
    : '<tr><td colspan="9" style="color:#64748b;">No findings match the current filter.</td></tr>';
}

if (token) {
  onAuthenticated();
}
