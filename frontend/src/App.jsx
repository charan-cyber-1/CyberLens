import React from 'react';
import { 
  Shield, 
  BrainCircuit, 
  ShieldAlert, 
  Server, 
  Lock, 
  Database, 
  Network,
  FileText, 
  History, 
  RotateCw,
  ExternalLink,
  ArrowUpRight
} from 'lucide-react';

import { useScan } from './context/ScanContext';
import Navbar from './components/layout/Navbar';
import Footer from './components/layout/Footer';
import UrlScannerInput from './components/scanner/UrlScannerInput';
import ScanWorkflowModal from './components/scanner/ScanWorkflowModal';
import SecurityScoreGauge from './components/dashboard/SecurityScoreGauge';
import MetricsGrid from './components/dashboard/MetricsGrid';
import AiRiskPanel from './components/dashboard/AiRiskPanel';
import OwaspMatrix from './components/dashboard/OwaspMatrix';
import HeadersCompliance from './components/dashboard/HeadersCompliance';
import SslDnsInspector from './components/dashboard/SslDnsInspector';
import WhoisTechStack from './components/dashboard/WhoisTechStack';
import SeverityDistribution from './components/dashboard/SeverityDistribution';
import ScanHistoryTable from './components/history/ScanHistoryTable';
import ReportModal from './components/report/ReportModal';
import FindingsPanel from './components/dashboard/FindingsPanel';
import DiscoveryPanel from './components/dashboard/DiscoveryPanel';
import WorkspaceStats from './components/dashboard/WorkspaceStats';
import LoginScreen from './components/auth/LoginScreen';

export default function App() {
  const { 
    currentScan, 
    activeTab, 
    setActiveTab, 
    initiateScan, 
    isScanning,
    setShowReportModal,
    isAuthenticated,
    authReady,
    dashboardSummary,
  } = useScan();

  if (!authReady) return <div className="min-h-screen flex items-center justify-center text-sm text-[#777]">Loading CyberLens…</div>;
  if (!isAuthenticated) return <LoginScreen />;

  const navTabs = [
    { id: 'overview', label: 'Overview & Risk', icon: BrainCircuit },
    { id: 'owasp', label: 'OWASP Top 10', icon: ShieldAlert },
    { id: 'headers', label: 'Security Headers', icon: Server },
    { id: 'ssldns', label: 'SSL/TLS & DNS', icon: Lock },
    { id: 'whois', label: 'WHOIS & Tech Stack', icon: Database },
    { id: 'findings', label: 'Findings', icon: ShieldAlert },
    { id: 'discovery', label: 'Discovery', icon: Network },
    { id: 'history', label: 'Scan History', icon: History },
  ];

  return (
    <div className="relative min-h-screen bg-white text-[#111111] flex flex-col font-sans selection:bg-[#111111] selection:text-white overflow-hidden">
      
      {/* Background Pastel Aurora / Mesh Glow Blobs (SRS requirement 1) */}
      {/* 1. Mint / teal glow on bottom-left */}
      <div 
        className="fixed -bottom-40 -left-40 w-[600px] h-[600px] rounded-full bg-[#a7f3d0]/35 blur-[150px] pointer-events-none -z-10" 
      />
      {/* 2. Warm coral / pink-to-peach glow on middle-right */}
      <div 
        className="fixed top-1/4 -right-40 w-[650px] h-[650px] rounded-full bg-[#fed7aa]/35 blur-[160px] pointer-events-none -z-10" 
      />
      <div 
        className="fixed top-2/3 -right-20 w-[450px] h-[450px] rounded-full bg-[#fecdd3]/30 blur-[130px] pointer-events-none -z-10" 
      />

      {/* Ultra-thin Large Geometric Outline Circles partially cropping viewport edges (1px solid #999999) */}
      <div 
        className="fixed -left-72 top-24 w-[620px] h-[620px] rounded-full border border-[#999999]/35 pointer-events-none -z-10" 
      />
      <div 
        className="fixed -right-80 top-44 w-[740px] h-[740px] rounded-full border border-[#999999]/35 pointer-events-none -z-10" 
      />
      <div 
        className="fixed -left-60 bottom-10 w-[500px] h-[500px] rounded-full border border-[#999999]/25 pointer-events-none -z-10" 
      />

      {/* Minimal Top Navigation */}
      <Navbar />

      {/* Main Content */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-12 sm:py-16 space-y-16">
        
        {/* Hero & Target Input Section (SRS requirement 3) */}
        <section className="relative text-center max-w-3xl mx-auto space-y-6">
          
          {/* Massive bold wide-tracked uppercase headline */}
          <div>
            <h1 className="text-4xl sm:text-6xl md:text-7xl font-black tracking-[0.18em] uppercase text-[#111111] leading-none">
              CYBERLENS
            </h1>
            {/* Lighter-weight clean subtitle */}
            <p className="text-lg sm:text-xl md:text-2xl font-light tracking-wide text-[#555555] mt-3">
              in Website Risk Intelligence
            </p>
          </div>

          {/* Centered muted gray description paragraph with generous whitespace */}
          <p className="text-sm sm:text-base text-[#777777] max-w-xl mx-auto leading-relaxed font-normal pt-1 pb-4">
            Assess authorized websites with passive reconnaissance, attack-surface discovery, OWASP security checks, TLS inspection and evidence-based risk analysis.
          </p>

          {/* Connected Overlapping Double-Pill URL Scanner Input */}
          <div className="pt-2">
            <UrlScannerInput />
          </div>

        </section>

        <WorkspaceStats summary={dashboardSummary} />

        {/* Scan Results Dashboard & Cards (SRS requirement 4) */}
        {currentScan ? (
          <section className="space-y-8 pt-4">
            
            {/* Redesigned Domain Summary Bar */}
            <div className="p-6 rounded-2xl bg-white/90 backdrop-blur-md border border-[#e5e5e5] hover:border-[#111111] transition-all flex flex-col lg:flex-row lg:items-center justify-between gap-6">
              
              <div className="flex items-center space-x-4">
                <div className="w-12 h-12 rounded-full border border-[#111111] flex items-center justify-center text-[#111111] flex-shrink-0">
                  <Shield className="w-5 h-5" />
                </div>
                <div>
                  <div className="flex items-center space-x-2.5">
                    <h2 className="text-xl sm:text-2xl font-black text-[#111111] tracking-tight">
                      {currentScan.domain}
                    </h2>
                    <a
                      href={currentScan.targetUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-[#999999] hover:text-[#111111] transition-colors"
                      title="Open website"
                    >
                      <ArrowUpRight className="w-4 h-4" />
                    </a>
                  </div>
                  <div className="flex flex-wrap items-center gap-2.5 text-xs text-[#777777] font-mono mt-1 font-medium">
                    <span>IP: <strong className="text-[#111111] font-bold">{currentScan.ip}</strong></span>
                    <span>•</span>
                    <span>Scanned: {new Date(currentScan.scanDate).toLocaleTimeString()}</span>
                    <span>•</span>
                    <span className="text-[#111111] font-semibold">{currentScan.partial ? 'Partial results' : currentScan.scanMode}</span>
                  </div>
                </div>
              </div>

              {/* Action Buttons */}
              <div className="flex items-center space-x-2.5">
                <button
                  onClick={() => initiateScan(currentScan.domain)}
                  disabled={isScanning}
                  className="flex items-center space-x-1.5 px-4 py-2 rounded-full text-xs font-semibold text-[#111111] border border-[#e5e5e5] hover:border-[#111111] bg-white transition-all cursor-pointer disabled:opacity-50"
                >
                  <RotateCw className={`w-3.5 h-3.5 ${isScanning ? 'animate-spin' : ''}`} />
                  <span>Re-scan</span>
                </button>

                <button
                  onClick={() => setShowReportModal(true)}
                  className="flex items-center space-x-1.5 px-5 py-2 rounded-full text-xs font-semibold bg-[#111111] text-white hover:bg-white hover:text-[#111111] border-[1.5px] border-[#111111] transition-all cursor-pointer shadow-sm"
                >
                  <FileText className="w-3.5 h-3.5" />
                  <span>View Report</span>
                </button>
              </div>

            </div>

            {/* 4 Neo-Minimalist Metric Cards */}
            <MetricsGrid scan={currentScan} />

            {/* Bottom Navigation Tabs: Minimalist pill outline for active, plain text for inactive */}
            <div className="border-b border-[#e5e5e5] pb-2">
              <nav className="flex items-center space-x-1 sm:space-x-2 overflow-x-auto scrollbar-none py-1">
                {navTabs.map((tab) => {
                  const Icon = tab.icon;
                  const isActive = activeTab === tab.id;

                  return (
                    <button
                      key={tab.id}
                      onClick={() => setActiveTab(tab.id)}
                      className={`flex items-center space-x-2 px-4 py-2 rounded-full text-xs transition-all whitespace-nowrap cursor-pointer ${
                        isActive
                          ? 'border-[1.5px] border-[#111111] bg-white text-[#111111] font-bold shadow-sm'
                          : 'text-[#777777] hover:text-[#111111] border-[1.5px] border-transparent font-medium'
                      }`}
                    >
                      <Icon className="w-3.5 h-3.5 text-current" />
                      <span>{tab.label}</span>
                    </button>
                  );
                })}
              </nav>
            </div>

            {/* Active Tab View */}
            <div className="transition-all duration-300">
              
              {/* 1. Overview & AI Risk */}
              {activeTab === 'overview' && (
                <div className="space-y-6">
                  <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                    <div className="lg:col-span-1">
                      <SecurityScoreGauge 
                        score={currentScan.securityScore} 
                        riskLevel={currentScan.riskLevel} 
                      />
                    </div>
                    <div className="lg:col-span-2">
                      <SeverityDistribution scan={currentScan} />
                    </div>
                  </div>

                  <AiRiskPanel 
                    aiData={currentScan.aiPrediction} 
                    domain={currentScan.domain} 
                  />
                </div>
              )}

              {/* 2. OWASP Top 10 Matrix */}
              {activeTab === 'owasp' && (
                <OwaspMatrix owaspData={currentScan.owasp} />
              )}

              {/* 3. HTTP Security Headers */}
              {activeTab === 'headers' && (
                <HeadersCompliance headers={currentScan.headers} />
              )}

              {/* 4. SSL / TLS & DNS */}
              {activeTab === 'ssldns' && (
                <SslDnsInspector 
                  ssl={currentScan.ssl} 
                  dns={currentScan.dns} 
                  domain={currentScan.domain} 
                />
              )}

              {/* 5. WHOIS & Technology Profile */}
              {activeTab === 'whois' && (
                <WhoisTechStack 
                  whois={currentScan.whois} 
                  hosting={currentScan.hosting} 
                  ip={currentScan.ip} 
                  domain={currentScan.domain} 
                />
              )}

              {activeTab === 'findings' && <FindingsPanel findings={currentScan.findings || []} />}

              {activeTab === 'discovery' && <DiscoveryPanel discovery={currentScan.discovery} endpoints={currentScan.endpoints} forms={currentScan.forms} />}

              {/* Scan History */}
              {activeTab === 'history' && (
                <ScanHistoryTable />
              )}

            </div>

          </section>
        ) : (
          <div className="p-16 text-center rounded-2xl bg-white border border-[#e5e5e5] max-w-md mx-auto">
            <Shield className="w-10 h-10 text-[#111111] mx-auto mb-3" />
            <h3 className="text-sm font-bold text-[#111111]">No Target Evaluated</h3>
            <p className="text-xs text-[#777777] mt-1 font-medium">
              Enter a domain you own or are authorized to assess to begin a live CyberLens scan.
            </p>
          </div>
        )}

      </main>

      {/* Global Modals */}
      <ScanWorkflowModal />
      <ReportModal />

      {/* Footer */}
      <Footer />

    </div>
  );
}
