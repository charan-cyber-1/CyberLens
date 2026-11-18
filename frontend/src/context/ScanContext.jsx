import React, { createContext, useContext, useEffect, useState } from 'react';
import {
  executeFullAssessment,
  fetchScanDetail,
  fetchScanHistory,
  fetchDashboardSummary,
  getAccessToken,
  loginUser,
  logoutUser,
  SCAN_STAGES,
} from '../api/scannerService';
import { normalizeHistoryItem, normalizeScanDetails } from '../api/scanAdapter';
import { validateUrl } from '../utils/validators';

const ScanContext = createContext(null);

export function ScanProvider({ children }) {
  const [currentScan, setCurrentScan] = useState(null);
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState({ stageIndex: 0, stageName: '', progress: 0, logs: [], failed: false });
  const [showWorkflowModal, setShowWorkflowModal] = useState(false);
  const [showReportModal, setShowReportModal] = useState(false);
  const [history, setHistory] = useState([]);
  const [dashboardSummary, setDashboardSummary] = useState(null);
  const [activeTab, setActiveTab] = useState('overview');
  const [scanError, setScanError] = useState(null);
  const [scanMode, setScanMode] = useState('passive');
  const [isAuthenticated, setIsAuthenticated] = useState(Boolean(getAccessToken()));
  const [authReady, setAuthReady] = useState(false);
  const [authError, setAuthError] = useState(null);

  const refreshHistory = async () => {
    const rows = await fetchScanHistory();
    setHistory(rows.map(normalizeHistoryItem));
    return rows;
  };

  const refreshDashboard = async () => {
    const summary = await fetchDashboardSummary();
    setDashboardSummary(summary);
    return summary;
  };

  useEffect(() => {
    let active = true;
    const initialize = async () => {
      if (!getAccessToken()) {
        if (active) setAuthReady(true);
        return;
      }
      try {
        const rows = await refreshHistory();
        await refreshDashboard().catch(() => null);
        if (active) setIsAuthenticated(true);
        const latestCompleted = rows.find(row => row.status === 'completed');
        if (active && latestCompleted) {
          try {
            const latest = await fetchScanDetail(latestCompleted.id);
            let passiveDetail = latest.mode === 'passive' ? latest : null;
            let activeDetail = latest.mode === 'active' ? latest : null;
            if (activeDetail) {
              const match = rows.find(row => row.mode === 'passive' && row.target === latest.target);
              if (match) passiveDetail = await fetchScanDetail(match.id);
            }
            if (active) setCurrentScan(normalizeScanDetails(passiveDetail, activeDetail));
          } catch {
            // History remains available even if an older detail payload cannot be loaded.
          }
        }
      } catch (error) {
        logoutUser();
        if (active) {
          setIsAuthenticated(false);
          if (error.status !== 401) setAuthError(error.message);
        }
      } finally {
        if (active) setAuthReady(true);
      }
    };
    initialize();
    return () => { active = false; };
  }, []);

  const signIn = async (username, password) => {
    setAuthError(null);
    try {
      await loginUser(username, password);
      const rows = await refreshHistory();
      await refreshDashboard();
      const latestCompleted = rows.find(row => row.status === 'completed');
      if (latestCompleted) {
        try {
          const latest = await fetchScanDetail(latestCompleted.id);
          let passiveDetail = latest.mode === 'passive' ? latest : null;
          let activeDetail = latest.mode === 'active' ? latest : null;
          if (activeDetail) {
            const match = rows.find(row => row.mode === 'passive' && row.target === latest.target);
            if (match) passiveDetail = await fetchScanDetail(match.id);
          }
          setCurrentScan(normalizeScanDetails(passiveDetail, activeDetail));
        } catch {
          // A failed historical detail load should not prevent sign-in.
        }
      }
      setIsAuthenticated(true);
      return true;
    } catch (error) {
      logoutUser();
      setAuthError(error.message || 'Unable to sign in.');
      return false;
    }
  };

  const signOut = () => {
    logoutUser();
    setIsAuthenticated(false);
    setCurrentScan(null);
    setHistory([]);
    setDashboardSummary(null);
    setAuthError(null);
  };

  const initiateScan = async (urlInput) => {
    setScanError(null);
    const validation = validateUrl(urlInput);
    if (!validation.isValid) {
      setScanError(validation.error);
      return false;
    }

    setIsScanning(true);
    setShowWorkflowModal(true);
    setScanProgress({
      stageIndex: 0,
      stageName: SCAN_STAGES[0].name,
      progress: 3,
      logs: [`[${new Date().toLocaleTimeString()}] Preparing ${scanMode === 'full' ? 'full' : 'passive'} assessment for ${validation.hostname}.`],
      failed: false,
    });

    const onProgress = update => {
      setScanProgress(previous => ({
        ...previous,
        stageIndex: update.stageIndex ?? previous.stageIndex,
        stageName: update.stageName ?? previous.stageName,
        progress: update.progress ?? previous.progress,
        logs: [...previous.logs, update.log].slice(-80),
      }));
    };

    try {
      const { passiveDetail, activeDetail } = await executeFullAssessment({
        target: validation.url,
        mode: scanMode,
        onProgress,
      });
      const normalized = normalizeScanDetails(passiveDetail, activeDetail);
      setCurrentScan(normalized);
      setActiveTab('overview');
      await refreshHistory();
      await refreshDashboard();
      return true;
    } catch (error) {
      if (error.passiveDetail) {
        setCurrentScan(normalizeScanDetails(error.passiveDetail));
        setActiveTab('overview');
        await refreshHistory().catch(() => {});
        await refreshDashboard().catch(() => {});
        setScanError(`Passive scan completed. Active testing could not run: ${error.message}`);
      } else {
        setScanError(error.message || 'The scan could not be completed.');
      }
      setScanProgress(previous => ({
        ...previous,
        failed: true,
        logs: [...previous.logs, `ERROR: ${error.message || 'Scan failed.'}`].slice(-80),
      }));
      return false;
    } finally {
      setIsScanning(false);
    }
  };

  const loadScan = async (historyItem) => {
    if (!historyItem?.id) return;
    if (historyItem.status !== 'completed') {
      setScanError('This scan did not complete. Review its status in the backend before loading results.');
      return;
    }
    setScanError(null);
    try {
      const detail = await fetchScanDetail(historyItem.id);
      let passiveDetail = detail.mode === 'passive' ? detail : null;
      let activeDetail = detail.mode === 'active' ? detail : null;

      // When an active run has a recent passive counterpart, load both data sets
      // so WHOIS, DNS and TLS panels remain populated alongside active findings.
      if (activeDetail) {
        const counterpart = history.find(item =>
          item.mode === 'passive' &&
          item.domain === historyItem.domain &&
          Math.abs(new Date(item.scanDate).getTime() - new Date(historyItem.scanDate).getTime()) <= 24 * 60 * 60 * 1000
        );
        if (counterpart) passiveDetail = await fetchScanDetail(counterpart.id);
      }
      setCurrentScan(normalizeScanDetails(passiveDetail, activeDetail));
      setActiveTab('overview');
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } catch (error) {
      setScanError(error.message || 'Could not load scan details.');
    }
  };

  return (
    <ScanContext.Provider value={{
      currentScan, setCurrentScan, isScanning, scanProgress,
      showWorkflowModal, setShowWorkflowModal, showReportModal, setShowReportModal,
      history, dashboardSummary, activeTab, setActiveTab, scanError, setScanError, scanMode, setScanMode,
      isAuthenticated, authReady, authError, signIn, signOut,
      initiateScan, loadScan, refreshHistory, refreshDashboard,
    }}>
      {children}
    </ScanContext.Provider>
  );
}

export function useScan() {
  const context = useContext(ScanContext);
  if (!context) throw new Error('useScan must be used within a ScanProvider');
  return context;
}
