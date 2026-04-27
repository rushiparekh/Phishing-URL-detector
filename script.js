// ── URL History (persisted in localStorage) ──
let urlHistory = JSON.parse(localStorage.getItem('urlHistory') || '[]');

// ── Dark Mode ──
function toggleDark() {
  const html = document.documentElement;
  html.dataset.theme = html.dataset.theme === 'dark' ? 'light' : 'dark';
  localStorage.setItem('theme', html.dataset.theme);
}

// Apply saved theme on load
if (localStorage.getItem('theme') === 'dark') {
  document.documentElement.dataset.theme = 'dark';
}

// ── History Panel ──
function toggleHistory() {
  const panel = document.getElementById('historyPanel');
  panel.classList.toggle('open');
  if (panel.classList.contains('open')) renderHistory();
}

function renderHistory() {
  const list = document.getElementById('historyList');
  if (urlHistory.length === 0) {
    list.innerHTML = '<div class="history-empty">No scans yet.<br>Check a URL to start tracking.</div>';
    return;
  }
  list.innerHTML = urlHistory
    .slice()
    .reverse()
    .map(item => `
      <div class="history-item" onclick="loadHistoryItem('${encodeURIComponent(item.url)}')">
        <div class="history-dot ${item.cls}"></div>
        <div class="history-url" title="${item.url}">${item.url}</div>
        <div class="history-score">Score: ${item.score}</div>
      </div>
    `)
    .join('');
}

function loadHistoryItem(encodedUrl) {
  document.getElementById('urlInput').value = decodeURIComponent(encodedUrl);
  checkURL();
}

function clearHistory() {
  urlHistory = [];
  localStorage.setItem('urlHistory', '[]');
  renderHistory();
}

function addToHistory(url, score, cls) {
  // Deduplicate: remove previous entry for the same URL
  urlHistory = urlHistory.filter(h => h.url !== url);
  urlHistory.push({ url, score, cls });
  if (urlHistory.length > 30) urlHistory.shift();
  localStorage.setItem('urlHistory', JSON.stringify(urlHistory));
  // Refresh panel if open
  if (document.getElementById('historyPanel').classList.contains('open')) {
    renderHistory();
  }
}

// ── Main Scan ──
function checkURL() {
  const url = document.getElementById('urlInput').value.trim();
  const resultBox = document.getElementById('result');
  const scanBar = document.getElementById('scanBar');

  if (!url) {
    showError('Please enter a URL to scan.');
    return;
  }

  // Trigger scanning bar animation
  scanBar.className = 'scanning-bar';
  void scanBar.offsetWidth; // force reflow to restart animation
  scanBar.className = 'scanning-bar active';

  setTimeout(() => {
    const { score, warnings, riskLevel, cls, icon, explanation } = analyzeURL(url);
    renderResult(resultBox, url, score, warnings, riskLevel, cls, icon, explanation);
    addToHistory(url, score, cls);
  }, 700);
}

function showError(msg) {
  const resultBox = document.getElementById('result');
  resultBox.style.display = 'block';
  resultBox.className = 'result-box high';
  resultBox.innerHTML = `<div style="font-family:'Space Mono',monospace;font-size:.85rem;">⚠️ ${msg}</div>`;
  // Restart animation
  resultBox.style.animation = 'none';
  void resultBox.offsetWidth;
  resultBox.style.animation = '';
}

// ── URL Analysis Engine ──
function analyzeURL(url) {
  let score = 0;
  const warnings = [];

  // Rule 1: HTTPS check
  if (!url.startsWith('https://')) {
    score += 20;
    warnings.push({ icon: '🔓', text: 'URL does not use HTTPS (unencrypted).' });
  }

  // Rule 2: Long URL
  if (url.length > 75) {
    score += 15;
    warnings.push({ icon: '📏', text: `URL is unusually long (${url.length} chars).` });
  }

  // Rule 3: @ symbol
  if (url.includes('@')) {
    score += 20;
    warnings.push({ icon: '👁️', text: 'Contains "@" — can disguise the real destination.' });
  }

  // Rule 4: Suspicious keywords
  const suspiciousWords = [
    'login', 'verify', 'update', 'secure', 'account',
    'bank', 'password', 'free', 'gift', 'confirm', 'wallet', 'urgent'
  ];
  for (const word of suspiciousWords) {
    if (url.toLowerCase().includes(word)) {
      score += 10;
      warnings.push({ icon: '🚩', text: `Contains suspicious keyword: "${word}"` });
    }
  }

  // Rule 5: IP address instead of domain
  const ipPattern = /(\d{1,3}\.){3}\d{1,3}/;
  if (ipPattern.test(url)) {
    score += 25;
    warnings.push({ icon: '🌐', text: 'Uses an IP address instead of a domain name.' });
  }

  // Rule 6: Too many dots / subdomains
  const dotCount = (url.match(/\./g) || []).length;
  if (dotCount > 4) {
    score += 10;
    warnings.push({ icon: '🔗', text: `Too many subdomains/dots (${dotCount} found).` });
  }

  // Rule 7: Brand impersonation via hyphens
  const brands = ['paypal', 'google', 'amazon', 'apple', 'microsoft', 'netflix'];
  if (url.includes('-') && brands.some(b => url.toLowerCase().includes(b))) {
    score += 30;
    warnings.push({ icon: '🎭', text: 'Possible brand impersonation via hyphenated domain.' });
  }

  // Rule 8: High-risk free TLDs
  if (/\.(tk|ml|ga|cf|gq)($|\/)/.test(url)) {
    score += 20;
    warnings.push({ icon: '⚠️', text: 'Uses a high-risk free top-level domain (.tk, .ml, etc.).' });
  }

  // Cap score at 100
  score = Math.min(score, 100);

  // Determine risk level
  let riskLevel, cls, icon, explanation;

  if (score <= 25) {
    riskLevel = 'Low Risk';
    cls = 'low';
    icon = '✅';
    explanation = 'This URL shows few or no phishing indicators. It appears relatively safe, but always verify you are on the correct website before entering sensitive data. Look for the padlock icon and confirm the domain is correct.';
  } else if (score <= 60) {
    riskLevel = 'Medium Risk';
    cls = 'med';
    icon = '⚠️';
    explanation = 'This URL has several characteristics common in phishing attempts. Proceed with caution — do not enter passwords, banking credentials, or personal information. Double-check the domain name against the official site.';
  } else {
    riskLevel = 'High Risk';
    cls = 'high';
    icon = '🚨';
    explanation = 'This URL exhibits multiple strong phishing signals. It is highly likely to be a scam or malicious page. Do NOT click, do not enter any information, and consider reporting it to your IT team or using Google Safe Browsing to verify.';
  }

  return { score, warnings, riskLevel, cls, icon, explanation };
}

// ── Render Result ──
function renderResult(box, url, score, warnings, riskLevel, cls, icon, explanation) {
  const pct = Math.min(score, 100);

  box.style.display = 'block';
  box.className = `result-box ${cls}`;
  // Restart animation
  box.style.animation = 'none';
  void box.offsetWidth;
  box.style.animation = '';

  box.innerHTML = `
    <div class="result-header">
      <div class="risk-badge">
        <div class="risk-icon">${icon}</div>
        <div class="risk-label">${riskLevel}</div>
      </div>
    </div>

    <div class="score-meter">
      <div class="score-row">
        <span class="score-label">Risk Score</span>
        <span class="score-value">${score}/100</span>
      </div>
      <div class="meter-track">
        <div class="meter-fill" id="meterFill" style="width:0%"></div>
      </div>
    </div>

    <div class="explanation">${explanation}</div>

    ${warnings.length > 0 ? `
      <div class="warnings-title">⚡ Warning Signs (${warnings.length})</div>
      <ul class="warnings-list">
        ${warnings.map(w => `
          <li>
            <div class="warn-dot"></div>
            <span>${w.icon} ${w.text}</span>
          </li>
        `).join('')}
      </ul>
    ` : `
      <div class="no-warnings">✓ No major warning signs detected.</div>
    `}

    <div class="result-actions">
      <button class="btn-action" id="copyBtn" onclick="copyReport('${encodeURIComponent(url)}', ${score}, '${riskLevel}')">
        📋 Copy Report
      </button>
      <button class="btn-action" onclick="shareURL('${encodeURIComponent(url)}')">
        🔗 Share
      </button>
    </div>
  `;

  // Animate the score meter fill
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      const fill = document.getElementById('meterFill');
      if (fill) fill.style.width = pct + '%';
    });
  });
}

// ── Copy Report ──
function copyReport(encodedUrl, score, riskLevel) {
  const url = decodeURIComponent(encodedUrl);
  const box = document.getElementById('result');
  const items = box.querySelectorAll('.warnings-list li span');
  const warnings = Array.from(items).map(el => el.textContent);

  const report = [
    '=== URL Risk Report ===',
    `URL: ${url}`,
    `Risk Level: ${riskLevel}`,
    `Score: ${score}/100`,
    '',
    'Warnings:',
    ...(warnings.length ? warnings.map(w => `• ${w}`) : ['• None']),
    '',
    `Generated by URL Risk Detector · ${new Date().toLocaleString()}`
  ].join('\n');

  navigator.clipboard.writeText(report).then(() => {
    const btn = document.getElementById('copyBtn');
    if (btn) {
      const orig = btn.innerHTML;
      btn.innerHTML = '✅ Copied!';
      btn.classList.add('copied');
      setTimeout(() => {
        btn.innerHTML = orig;
        btn.classList.remove('copied');
      }, 2000);
    }
  });
}

// ── Share URL ──
function shareURL(encodedUrl) {
  const url = decodeURIComponent(encodedUrl);
  if (navigator.share) {
    navigator.share({
      title: 'URL Risk Check',
      text: `I checked this URL: ${url}`,
      url: window.location.href
    });
  } else {
    navigator.clipboard.writeText(url).then(() => alert('URL copied to clipboard!'));
  }
}

/*
 * ── Flask Backend Integration (coming soon) ──
 *
 * To connect a real Python Flask API, replace the analyzeURL() call
 * inside checkURL() with a fetch request like this:
 *
 * async function checkURL() {
 *   const url = document.getElementById('urlInput').value.trim();
 *   const response = await fetch('http://localhost:5000/api/check', {
 *     method: 'POST',
 *     headers: { 'Content-Type': 'application/json' },
 *     body: JSON.stringify({ url })
 *   });
 *   const data = await response.json();
 *   renderResult(resultBox, url, data.score, data.warnings, data.riskLevel, data.cls, data.icon, data.explanation);
 * }
 *
 * Your Flask route would return the same shape object that analyzeURL() returns.
 */
