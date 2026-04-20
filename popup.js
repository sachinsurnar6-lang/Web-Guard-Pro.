'use strict';

// ============================================================
// DOM — WebGuard
// ============================================================
const statusCard   = document.getElementById('statusCard');
const statusTitle  = document.getElementById('statusTitle');
const statusReason = document.getElementById('statusReason');
const urlText      = document.getElementById('urlText');
const scanBtn      = document.getElementById('scanBtn');
const spinner      = document.getElementById('spinner');
const threatIcon   = document.getElementById('threatIcon');
const threatRing   = document.getElementById('threatRing');
const scoreCircle  = document.getElementById('scoreCircle');
const scoreNumber  = document.getElementById('scoreNumber');
const headerBadge  = document.getElementById('headerBadge');

// ============================================================
// DOM — Analytics
// ============================================================
const statTotal        = document.getElementById('statTotal');
const statSafe         = document.getElementById('statSafe');
const statDanger       = document.getElementById('statDanger');
const donutSafe        = document.getElementById('donutSafe');
const donutDanger      = document.getElementById('donutDanger');
const safePercent      = document.getElementById('safePercent');
const legendSafe       = document.getElementById('legendSafe');
const legendDanger     = document.getElementById('legendDanger');
const barChart         = document.getElementById('barChart');
const clearHistoryBtn  = document.getElementById('clearHistoryBtn');
const lineChartCanvas  = document.getElementById('lineChart');

// ============================================================
// DOM — QR
// ============================================================
const tabBtns        = document.querySelectorAll('.nav-btn');
const tabPanels      = document.querySelectorAll('.tab-panel');
const scanPageBtn    = document.getElementById('scanPageBtn');
const scanStatus     = document.getElementById('scanStatus');
const dropZone       = document.getElementById('dropZone');
const fileInput      = document.getElementById('fileInput');
const selectedFName  = document.getElementById('selectedFileName');
const uploadScanBtn  = document.getElementById('uploadScanBtn');
const startCameraBtn = document.getElementById('startCameraBtn');
const stopCameraBtn  = document.getElementById('stopCameraBtn');
const videoFeed      = document.getElementById('videoFeed');
const cameraStatus   = document.getElementById('cameraStatus');
const resultsBox     = document.getElementById('resultsBox');
const resultsList    = document.getElementById('resultsList');
const noResult       = document.getElementById('noResult');
const copyAllBtn     = document.getElementById('copyAllBtn');
const clearBtn       = document.getElementById('clearBtn');

// ============================================================
// State
// ============================================================
let mediaStream = null;
let cameraTimer = null;
let chosenFile  = null;

// ============================================================
// STORAGE HELPERS
// ============================================================
const STORAGE_KEY = 'wg_history';

async function getHistory() {
  return new Promise(resolve => {
    chrome.storage.local.get([STORAGE_KEY], res => {
      resolve(res[STORAGE_KEY] || []);
    });
  });
}

async function saveHistory(history) {
  return new Promise(resolve => {
    chrome.storage.local.set({ [STORAGE_KEY]: history }, resolve);
  });
}

async function addScanRecord(url, suspicious, reason) {
  const history = await getHistory();
  history.push({
    url, suspicious, reason,
    timestamp: Date.now()
  });
  // Keep last 100 records only
  if (history.length > 100) history.shift();
  await saveHistory(history);
}

// ============================================================
// TABS
// ============================================================
tabBtns.forEach(btn => {
  btn.addEventListener('click', () => {
    tabBtns.forEach(b  => b.classList.remove('active'));
    tabPanels.forEach(p => p.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById('tab-' + btn.dataset.tab).classList.add('active');
    resetQRResults();

    // Refresh analytics when tab is opened
    if (btn.dataset.tab === 'analytics') {
      loadAnalytics();
    }
  });
});

// ============================================================
// WEBGUARD — Score Calculation
// ============================================================
function calcScore(url, suspicious) {
  if (suspicious) return Math.floor(Math.random() * 30) + 5;
  try {
    const u = new URL(url);
    let score = 100;
    if (u.protocol !== 'https:') score -= 30;
    if (u.hostname.split('.').length > 3) score -= 10;
    return Math.max(score, 40);
  } catch (_) { return 50; }
}

function setScoreRing(score) {
  const circumference = 2 * Math.PI * 24; // r=24
  const filled = (score / 100) * circumference;
  scoreCircle.setAttribute(
    'stroke-dasharray', `${filled.toFixed(1)} ${circumference.toFixed(1)}`
  );
  scoreNumber.textContent = score;
}

// ============================================================
// WEBGUARD — Check Badges
// ============================================================
function updateChecks(url, suspicious, reason) {
  const checks = {
    'chk-https':     { pass: url.startsWith('https://'),  passLabel: 'Secure', failLabel: 'Insecure' },
    'chk-domain':    { pass: !suspicious || !reason.toLowerCase().includes('domain'),
                       passLabel: 'OK', failLabel: 'Suspect' },
    'chk-keywords':  { pass: !reason.toLowerCase().includes('keyword'),
                       passLabel: 'Clean', failLabel: 'Found' },
    'chk-subdomain': { pass: !reason.toLowerCase().includes('subdomain'),
                       passLabel: 'OK', failLabel: 'Many' },
    'chk-ip':        { pass: !reason.toLowerCase().includes('ip'),
                       passLabel: 'Safe', failLabel: 'IP Used' },
    'chk-whitelist': { pass: reason.toLowerCase().includes('trusted'),
                       passLabel: 'Listed', failLabel: 'Unknown' }
  };

  Object.entries(checks).forEach(([id, cfg]) => {
    const el     = document.getElementById(id);
    const badge  = el.querySelector('.check-status');
    const isPassed = cfg.pass;
    el.classList.remove('pass', 'fail');
    badge.classList.remove('pass', 'fail', 'pending');
    el.classList.add(isPassed ? 'pass' : 'fail');
    badge.classList.add(isPassed ? 'pass' : 'fail');
    badge.textContent = isPassed ? cfg.passLabel : cfg.failLabel;
  });
}

// ============================================================
// WEBGUARD — UI State
// ============================================================
function showChecking() {
  statusCard.className   = 'threat-card checking';
  statusTitle.textContent  = 'Analyzing Site...';
  statusReason.textContent = 'Running security checks';
  threatIcon.innerHTML   = '<div class="spinner"></div>';
  scoreCircle.setAttribute('stroke-dasharray', '0 151');
  scoreNumber.textContent = '--';
  setHeaderBadge('scanning');
}

function showSafe(reason, url) {
  statusCard.className   = 'threat-card safe';
  statusTitle.textContent  = '✅ Website is SAFE';
  statusReason.textContent = reason || 'No threats detected';
  threatIcon.innerHTML   = '🛡️';
  threatIcon.style.fontSize = '24px';
  const score = calcScore(url, false);
  setScoreRing(score);
  updateChecks(url, false, reason);
  setHeaderBadge('safe');
}

function showDanger(reason, url) {
  statusCard.className   = 'threat-card danger';
  statusTitle.textContent  = '⚠️ THREAT DETECTED!';
  statusReason.textContent = reason || 'This site is suspicious';
  threatIcon.innerHTML   = '⚠️';
  threatIcon.style.fontSize = '24px';
  const score = calcScore(url || '', true);
  setScoreRing(score);
  updateChecks(url || '', true, reason);
  setHeaderBadge('danger');
}

function setHeaderBadge(state) {
  const dot  = headerBadge.querySelector('.badge-dot');
  const text = headerBadge.querySelector('.badge-text');
  dot.className = 'badge-dot';
  if (state === 'safe') {
    dot.classList.add('safe');
    text.textContent = 'SAFE';
  } else if (state === 'danger') {
    dot.classList.add('danger');
    text.textContent = 'THREAT';
  } else {
    text.textContent = 'Scanning...';
  }
}

// ============================================================
// WEBGUARD — Scan Tab
// ============================================================
function scanCurrentTab() {
  showChecking();

  chrome.runtime.sendMessage({ action: 'checkTab' }, async (response) => {
    if (chrome.runtime.lastError) {
      showDanger('Error communicating with background service', '');
      urlText.textContent = 'Error occurred';
      return;
    }

    if (response) {
      urlText.textContent = response.url || 'Unknown URL';

      if (response.suspicious) {
        showDanger(response.reason, response.url);
      } else {
        showSafe(response.reason, response.url);
      }

      await addScanRecord(
        response.url,
        response.suspicious,
        response.reason
      );
    } else {
      showDanger('Could not analyze this page', '');
      urlText.textContent = 'Unknown URL';
    }
  });
}

scanBtn.addEventListener('click', scanCurrentTab);

// ============================================================
// ANALYTICS — Load & Render
// ============================================================
async function loadAnalytics() {
  const history = await getHistory();

  const total  = history.length;
  const safe   = history.filter(h => !h.suspicious).length;
  const danger = history.filter(h =>  h.suspicious).length;

  // Stats
  animateNumber(statTotal,  0, total);
  animateNumber(statSafe,   0, safe);
  animateNumber(statDanger, 0, danger);

  // Donut
  updateDonut(safe, danger, total);

  // Bar chart — threat reasons
  updateBarChart(history.filter(h => h.suspicious));

  // Line chart — activity over last 7 days
  updateLineChart(history);
}

function animateNumber(el, from, to) {
  const duration = 600;
  const start    = performance.now();
  function step(now) {
    const progress = Math.min((now - start) / duration, 1);
    el.textContent = Math.round(from + (to - from) * easeOut(progress));
    if (progress < 1) requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
}

function easeOut(t) { return 1 - Math.pow(1 - t, 3); }

// ── Donut Chart ───────────────────────────────────────────
function updateDonut(safe, danger, total) {
  const circumference = 2 * Math.PI * 52; // ≈ 326.7
  const C = circumference;

  if (total === 0) {
    donutSafe.setAttribute('stroke-dasharray',   `0 ${C}`);
    donutDanger.setAttribute('stroke-dasharray', `0 ${C}`);
    safePercent.textContent = '--%';
    legendSafe.textContent   = 'Safe (0)';
    legendDanger.textContent = 'Threats (0)';
    return;
  }

  const safePct   = safe   / total;
  const dangerPct = danger / total;
  const safeArc   = safePct   * C;
  const dangerArc = dangerPct * C;
  const gap       = 4;

  // Safe arc starts from top (offset = 0)
  donutSafe.setAttribute('stroke-dasharray',  `${(safeArc - gap).toFixed(2)} ${C}`);
  donutSafe.setAttribute('stroke-dashoffset', `-82`);

  // Danger arc starts after safe arc
  const dangerOffset = -(82 + safeArc);
  donutDanger.setAttribute('stroke-dasharray',
    `${(dangerArc - gap).toFixed(2)} ${C}`);
  donutDanger.setAttribute('stroke-dashoffset', `${dangerOffset.toFixed(2)}`);

  const pct = Math.round(safePct * 100);
  safePercent.textContent  = pct + '%';
  legendSafe.textContent   = `Safe (${safe})`;
  legendDanger.textContent = `Threats (${danger})`;
}

// ── Bar Chart — Threat Reasons ─────────────────────────────
function updateBarChart(threats) {
  barChart.innerHTML = '';

  if (threats.length === 0) {
    barChart.innerHTML = '<div class="bar-empty">🎉 No threats recorded</div>';
    return;
  }

  // Count by reason category
  const counts = {};
  threats.forEach(t => {
    const key = categorizeThreat(t.reason);
    counts[key] = (counts[key] || 0) + 1;
  });

  const max = Math.max(...Object.values(counts));

  Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .forEach(([label, count]) => {
      const pct = (count / max) * 100;
      const row = document.createElement('div');
      row.className = 'bar-row';
      row.innerHTML = `
        <div class="bar-row-label" title="${escHtml(label)}">${escHtml(label)}</div>
        <div class="bar-track">
          <div class="bar-fill" style="width: 0%" data-pct="${pct.toFixed(1)}"></div>
        </div>
        <div class="bar-count">${count}</div>
      `;
      barChart.appendChild(row);
      // Animate bar
      requestAnimationFrame(() => {
        setTimeout(() => {
          row.querySelector('.bar-fill').style.width = pct + '%';
        }, 50);
      });
    });
}

function categorizeThreat(reason) {
  if (!reason) return 'Unknown';
  const r = reason.toLowerCase();
  if (r.includes('keyword'))   return 'Phishing Keyword';
  if (r.includes('ip'))        return 'IP Address';
  if (r.includes('http'))      return 'No HTTPS';
  if (r.includes('subdomain')) return 'Subdomains';
  return 'Other';
}

// ── Line Chart — Activity ──────────────────────────────────
function updateLineChart(history) {
  const ctx    = lineChartCanvas.getContext('2d');
  const W      = lineChartCanvas.width;
  const H      = lineChartCanvas.height;
  const days   = 7;
  const now    = Date.now();
  const MS_DAY = 86400000;

  // Count per day
  const safeData   = Array(days).fill(0);
  const dangerData = Array(days).fill(0);

  history.forEach(h => {
    const dayAgo = Math.floor((now - h.timestamp) / MS_DAY);
    if (dayAgo >= 0 && dayAgo < days) {
      const idx = days - 1 - dayAgo;
      if (h.suspicious) dangerData[idx]++;
      else safeData[idx]++;
    }
  });

  const maxVal = Math.max(...safeData, ...dangerData, 1);

  ctx.clearRect(0, 0, W, H);

  // Background grid lines
  ctx.strokeStyle = 'rgba(255,255,255,0.04)';
  ctx.lineWidth   = 1;
  for (let i = 0; i <= 4; i++) {
    const y = (H - 24) * (i / 4) + 8;
    ctx.beginPath();
    ctx.moveTo(30, y);
    ctx.lineTo(W - 10, y);
    ctx.stroke();
  }

  // Day labels
  const labels = ['6d', '5d', '4d', '3d', '2d', '1d', 'Today'];
  ctx.fillStyle = 'rgba(136,146,176,0.7)';
  ctx.font      = '9px Inter, sans-serif';
  ctx.textAlign = 'center';

  const stepX = (W - 40) / (days - 1);

  labels.forEach((lbl, i) => {
    const x = 30 + i * stepX;
    ctx.fillText(lbl, x, H - 2);
  });

  // Draw line function
  function drawLine(data, color, fillColor) {
    const pts = data.map((v, i) => ({
      x: 30 + i * stepX,
      y: 8 + (H - 32) * (1 - v / maxVal)
    }));

    // Fill gradient
    const grad = ctx.createLinearGradient(0, 0, 0, H - 24);
    grad.addColorStop(0,   fillColor);
    grad.addColorStop(1,   'transparent');

    ctx.beginPath();
    ctx.moveTo(pts[0].x, H - 24);
    pts.forEach(p => ctx.lineTo(p.x, p.y));
    ctx.lineTo(pts[pts.length - 1].x, H - 24);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();

    // Line
    ctx.beginPath();
    ctx.strokeStyle = color;
    ctx.lineWidth   = 2;
    ctx.lineJoin    = 'round';
    pts.forEach((p, i) => {
      if (i === 0) ctx.moveTo(p.x, p.y);
      else         ctx.lineTo(p.x, p.y);
    });
    ctx.stroke();

    // Dots
    pts.forEach(p => {
      ctx.beginPath();
      ctx.arc(p.x, p.y, 3, 0, Math.PI * 2);
      ctx.fillStyle   = color;
      ctx.fill();
      ctx.strokeStyle = 'rgba(0,0,0,0.5)';
      ctx.lineWidth   = 1;
      ctx.stroke();
    });
  }

  drawLine(safeData,   '#00e676', 'rgba(0,230,118,0.12)');
  drawLine(dangerData, '#ff1744', 'rgba(255,23,68,0.10)');
}

// Clear history
clearHistoryBtn.addEventListener('click', async () => {
  if (confirm('Clear all scan history?')) {
    await saveHistory([]);
    loadAnalytics();
  }
});

// ============================================================
// QR — jsQR Detection
// ============================================================
function scanWithJsQR(imageData, width, height) {
  if (typeof jsQR === 'undefined') return null;
  const code = jsQR(imageData.data, width, height, {
    inversionAttempts: 'dontInvert'
  });
  return code ? { type: 'QR Code', value: code.data } : null;
}

function getImageDataFromFile(file) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    const url = URL.createObjectURL(file);
    img.onload = () => {
      const canvas  = document.createElement('canvas');
      canvas.width  = img.naturalWidth;
      canvas.height = img.naturalHeight;
      const ctx = canvas.getContext('2d');
      ctx.drawImage(img, 0, 0);
      resolve({
        imageData: ctx.getImageData(0, 0, canvas.width, canvas.height),
        width:  canvas.width,
        height: canvas.height
      });
      URL.revokeObjectURL(url);
    };
    img.onerror = reject;
    img.src = url;
  });
}

function getImageDataFromVideo(video) {
  const canvas  = document.createElement('canvas');
  canvas.width  = video.videoWidth  || 640;
  canvas.height = video.videoHeight || 480;
  const ctx = canvas.getContext('2d');
  ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
  return {
    imageData: ctx.getImageData(0, 0, canvas.width, canvas.height),
    width:  canvas.width,
    height: canvas.height
  };
}

// ── Scan Page ──────────────────────────────────────────────
scanPageBtn.addEventListener('click', async () => {
  resetQRResults();
  setStatus(scanStatus, '🔍 Scanning page images...');

  try {
    const [tab] = await chrome.tabs.query({
      active: true, currentWindow: true
    });
    const response = await chrome.tabs.sendMessage(
      tab.id, { action: 'SCAN_PAGE' }
    ).catch(() => null);

    setStatus(scanStatus, '');

    if (response && response.results && response.results.length > 0) {
      renderResults(response.results);
    } else {
      noResult.style.display = 'flex';
    }
  } catch (err) {
    setStatus(scanStatus, '⚠️ ' + err.message);
  }
});

// ── Upload ─────────────────────────────────────────────────
dropZone.addEventListener('click', () => fileInput.click());

dropZone.addEventListener('dragover', e => {
  e.preventDefault();
  dropZone.style.borderColor = 'rgba(0,212,255,0.6)';
  dropZone.style.background  = 'rgba(0,212,255,0.06)';
});

dropZone.addEventListener('dragleave', () => {
  dropZone.style.borderColor = '';
  dropZone.style.background  = '';
});

dropZone.addEventListener('drop', e => {
  e.preventDefault();
  dropZone.style.borderColor = '';
  dropZone.style.background  = '';
  const f = e.dataTransfer.files[0];
  if (f && f.type.startsWith('image/')) setFile(f);
});

fileInput.addEventListener('change', () => {
  if (fileInput.files[0]) setFile(fileInput.files[0]);
});

function setFile(f) {
  chosenFile = f;
  selectedFName.textContent = '✅ ' + f.name;
}

uploadScanBtn.addEventListener('click', async () => {
  if (!chosenFile) { alert('Please select an image first.'); return; }
  resetQRResults();
  try {
    const { imageData, width, height } = await getImageDataFromFile(chosenFile);
    const result = scanWithJsQR(imageData, width, height);
    if (result) renderResults([result]);
    else noResult.style.display = 'flex';
  } catch (err) {
    alert('Error reading image: ' + err.message);
  }
});

// ── Camera ─────────────────────────────────────────────────
startCameraBtn.addEventListener('click', async () => {
  resetQRResults();
  try {
    mediaStream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: 'environment' }
    });
    videoFeed.srcObject          = mediaStream;
    videoFeed.style.display      = 'block';
    startCameraBtn.style.display = 'none';
    stopCameraBtn.style.display  = 'block';
    setStatus(cameraStatus, '🔍 Scanning for codes...');
    scheduleCameraScan();
  } catch (err) {
    alert('Camera error: ' + err.message);
  }
});

stopCameraBtn.addEventListener('click', stopCamera);

function stopCamera() {
  clearTimeout(cameraTimer);
  if (mediaStream) {
    mediaStream.getTracks().forEach(t => t.stop());
    mediaStream = null;
  }
  videoFeed.srcObject          = null;
  videoFeed.style.display      = 'none';
  startCameraBtn.style.display = 'block';
  stopCameraBtn.style.display  = 'none';
  setStatus(cameraStatus, '');
}

function scheduleCameraScan() {
  cameraTimer = setTimeout(async () => {
    if (!mediaStream) return;
    try {
      const { imageData, width, height } = getImageDataFromVideo(videoFeed);
      const result = scanWithJsQR(imageData, width, height);
      if (result) {
        setStatus(cameraStatus, '✅ Code detected!');
        renderResults([result]);
        stopCamera();
        return;
      }
    } catch (_) { /* skip frame */ }
    scheduleCameraScan();
  }, 500);
}

// ── Render Results ─────────────────────────────────────────
function renderResults(results) {
  resultsList.innerHTML = '';

  results.forEach(item => {
    const isURL = /^https?:\/\//i.test(item.value);
    const div   = document.createElement('div');
    div.className = 'result-item';
    div.innerHTML = `
      <span class="result-type">${escHtml(item.type || 'QR Code')}</span>
      <div class="result-value">
        ${isURL
          ? `<a href="${escHtml(item.value)}"
               target="_blank">${escHtml(item.value)}</a>`
          : escHtml(item.value)
        }
      </div>
      <button class="result-copy"
        data-val="${escHtml(item.value)}">📋 Copy</button>
    `;
    resultsList.appendChild(div);
  });

  resultsList.querySelectorAll('.result-copy').forEach(btn => {
    btn.addEventListener('click', () => {
      navigator.clipboard.writeText(btn.dataset.val).then(() => {
        btn.textContent = '✅ Copied!';
        setTimeout(() => (btn.textContent = '📋 Copy'), 2000);
      });
    });
  });

  resultsBox.style.display = 'flex';
  noResult.style.display   = 'none';
}

copyAllBtn.addEventListener('click', () => {
  const all = [...resultsList.querySelectorAll('.result-value')]
    .map(el => el.textContent.trim()).join('\n');
  navigator.clipboard.writeText(all).then(() => {
    copyAllBtn.textContent = '📋 Copied!';
    setTimeout(() => (copyAllBtn.textContent = '📋 Copy All'), 2000);
  });
});

clearBtn.addEventListener('click', resetQRResults);

// ============================================================
// Utilities
// ============================================================
function resetQRResults() {
  resultsBox.style.display = 'none';
  noResult.style.display   = 'none';
  resultsList.innerHTML    = '';
}

function setStatus(el, msg) { if (el) el.textContent = msg; }

function escHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g,  '&lt;')
    .replace(/>/g,  '&gt;')
    .replace(/"/g,  '&quot;');
}

// ============================================================
// INIT — Auto scan on open
// ============================================================
document.addEventListener('DOMContentLoaded', () => {
  scanCurrentTab();
});