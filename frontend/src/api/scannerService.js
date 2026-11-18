const API_BASE_URL = (import.meta.env.VITE_API_URL || '/api').replace(/\/$/, '');
const TOKEN_KEY = 'cyberlens_access_token';

export const SCAN_STAGES = [
  { id: 'validate', name: 'Target Validation', desc: 'Validating target and authorization scope' },
  { id: 'passive', name: 'Passive Reconnaissance', desc: 'Collecting WHOIS, DNS, TLS and HTTP intelligence' },
  { id: 'discovery', name: 'Attack Surface Discovery', desc: 'Mapping internal routes, forms and API endpoints' },
  { id: 'active', name: 'Active Security Testing', desc: 'Running bounded checks against the authorized target' },
  { id: 'analysis', name: 'Risk Analysis', desc: 'Correlating findings and calculating risk' },
  { id: 'report', name: 'Report Generation', desc: 'Preparing dashboard data and report' },
];

export function getAccessToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function setAccessToken(token) {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

async function request(path, options = {}) {
  const token = getAccessToken();
  const headers = new Headers(options.headers || {});
  if (token) headers.set('Authorization', `Bearer ${token}`);
  if (options.body && !(options.body instanceof FormData) && !(options.body instanceof URLSearchParams)) {
    headers.set('Content-Type', 'application/json');
  }
  const response = await fetch(`${API_BASE_URL}${path}`, { ...options, headers });
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const payload = await response.json();
      const detail = payload?.detail ?? payload?.error ?? payload;
      message = typeof detail === 'string' ? detail : detail?.message || detail?.error?.message || JSON.stringify(detail);
    } catch {
      // Keep the HTTP status message when the server does not return JSON.
    }
    const error = new Error(message);
    error.status = response.status;
    throw error;
  }
  return response;
}

export async function loginUser(username, password) {
  const body = new URLSearchParams({ username, password });
  const response = await request('/auth/token', { method: 'POST', body });
  const data = await response.json();
  setAccessToken(data.access_token);
  return data;
}

export function logoutUser() {
  setAccessToken(null);
}

export async function fetchDashboardSummary() {
  const response = await request('/dashboard/summary');
  return response.json();
}

export async function fetchScanHistory() {
  const response = await request('/scans?limit=100&offset=0');
  const data = await response.json();
  return data.items || [];
}

export async function fetchScanDetail(scanId) {
  const response = await request(`/scans/${encodeURIComponent(scanId)}`);
  return response.json();
}

async function createScan(target, mode) {
  const response = await request('/scans', {
    method: 'POST',
    body: JSON.stringify({
      target,
      mode,
      categories: ['A01', 'A03', 'A05', 'A06', 'A07', 'A10'],
      discovery: true,
    }),
  });
  return response.json();
}

async function waitForScan(scan, onProgress, stageIndex, stageLabel) {
  const started = Date.now();
  let lastProgress = -1;
  while (Date.now() - started < 310000) {
    await new Promise(resolve => setTimeout(resolve, 1400));
    const response = await request(`/scans/${encodeURIComponent(scan.id)}/status`);
    const status = await response.json();
    const mappedProgress = Math.min(95, Math.max(8, Math.round((status.progress || 0) * 0.9 + stageIndex * 8)));
    if (mappedProgress !== lastProgress) {
      lastProgress = mappedProgress;
      onProgress({
        stageIndex,
        stageName: stageLabel,
        progress: mappedProgress,
        log: `${stageLabel}: ${status.current_phase || status.status} (${status.progress || 0}%)`,
      });
    }
    if (status.status === 'failed') {
      throw new Error(status.error_message || `The ${stageLabel.toLowerCase()} job failed.`);
    }
    if (status.status === 'completed') {
      return fetchScanDetail(scan.id);
    }
  }
  throw new Error('The scan exceeded the 5-minute time limit. Check scan history for its final status.');
}

export async function executeFullAssessment({ target, mode = 'passive', onProgress = () => {} }) {
  onProgress({ stageIndex: 0, stageName: SCAN_STAGES[0].name, progress: 4, log: `Submitting ${target} to the CyberLens backend...` });

  const passiveJob = await createScan(target, 'passive');
  onProgress({ stageIndex: 1, stageName: SCAN_STAGES[1].name, progress: 8, log: 'Passive reconnaissance job queued.' });
  const passiveDetail = await waitForScan(passiveJob, onProgress, 1, SCAN_STAGES[1].name);

  if (mode === 'passive') {
    onProgress({ stageIndex: 3, stageName: SCAN_STAGES[5].name, progress: 100, log: 'Passive scan results are ready.' });
    return { passiveDetail, activeDetail: null };
  }

  onProgress({ stageIndex: 2, stageName: SCAN_STAGES[2].name, progress: 48, log: 'Starting authorized active discovery and security testing...' });
  let activeDetail = null;
  try {
    const activeJob = await createScan(target, 'active');
    activeDetail = await waitForScan(activeJob, onProgress, 3, SCAN_STAGES[3].name);
  } catch (error) {
    // Preserve the completed passive result if active scope is not configured.
    error.passiveDetail = passiveDetail;
    throw error;
  }

  onProgress({ stageIndex: 5, stageName: SCAN_STAGES[5].name, progress: 100, log: 'Full assessment results are ready.' });
  return { passiveDetail, activeDetail };
}

export async function downloadReport(scanId, format = 'html') {
  const response = await request(`/reports/${encodeURIComponent(scanId)}?format=${format}`);
  const blob = await response.blob();
  const disposition = response.headers.get('Content-Disposition') || '';
  const filename = disposition.match(/filename="?([^"]+)"?/i)?.[1] || `cyberlens-report.${format}`;
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function fetchDiscoveryEndpoints(scanId) {
  const response = await request(`/scans/${encodeURIComponent(scanId)}/endpoints?limit=100`);
  return response.json();
}

export async function fetchDiscoveryForms(scanId) {
  const response = await request(`/scans/${encodeURIComponent(scanId)}/forms`);
  return response.json();
}
