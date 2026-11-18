import React from 'react';
import { 
  X, 
  Printer, 
  Download, 
  FileText,
  ArrowUpRight
} from 'lucide-react';
import { useScan } from '../../context/ScanContext';
import { downloadReport } from '../../api/scannerService';

export default function ReportModal() {
  const { currentScan, showReportModal, setShowReportModal } = useScan();

  if (!showReportModal || !currentScan) return null;

  const handlePrint = () => {
    window.print();
  };

  const handleDownloadJson = async () => {
    try {
      await downloadReport(currentScan.reportScanId || currentScan.id, 'json');
    } catch (error) {
      window.alert(error.message || 'Unable to download the JSON report.');
    }
  };

  const handleDownloadHtml = async () => {
    try {
      await downloadReport(currentScan.reportScanId || currentScan.id, 'html');
    } catch (error) {
      window.alert(error.message || 'Unable to download the HTML report.');
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-6 bg-black/40 backdrop-blur-sm overflow-y-auto">
      <div className="relative w-full max-w-4xl bg-white border border-[#111111] rounded-3xl shadow-2xl overflow-hidden my-8 max-h-[95vh] flex flex-col">
        
        {/* Modal Top Bar */}
        <div className="no-print flex items-center justify-between px-8 py-5 border-b border-[#e5e5e5] bg-white">
          <div className="flex items-center space-x-2 text-[#111111] font-mono text-sm font-bold">
            <FileText className="w-5 h-5 text-[#111111]" />
            <span>CyberLens Security Report</span>
          </div>

          <div className="flex items-center space-x-3">
            <button
              onClick={handlePrint}
              className="flex items-center space-x-1.5 px-5 py-2 rounded-full text-xs font-bold bg-[#111111] text-white hover:bg-white hover:text-[#111111] border-[1.5px] border-[#111111] transition-all cursor-pointer shadow-sm"
            >
              <Printer className="w-4 h-4" />
              <span>Print / PDF</span>
            </button>

            <button
              onClick={handleDownloadHtml}
              className="hidden sm:flex items-center space-x-1.5 px-4 py-2 rounded-full text-xs font-mono bg-white hover:bg-[#fafafa] text-[#111111] border border-[#e5e5e5] hover:border-[#111111] transition-all cursor-pointer font-bold"
            >
              <Download className="w-4 h-4" />
              <span>HTML</span>
            </button>

            <button
              onClick={handleDownloadJson}
              className="flex items-center space-x-1.5 px-4 py-2 rounded-full text-xs font-mono bg-white hover:bg-[#fafafa] text-[#111111] border border-[#e5e5e5] hover:border-[#111111] transition-all cursor-pointer font-bold"
            >
              <Download className="w-4 h-4" />
              <span className="hidden sm:inline">JSON</span>
            </button>

            <button
              onClick={() => setShowReportModal(false)}
              className="p-1.5 rounded-full border border-[#e5e5e5] hover:border-[#111111] text-[#111111] transition-all cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Printable Report Document (SRS 5.11 format) */}
        <div className="p-8 sm:p-12 overflow-y-auto space-y-8 bg-white text-[#111111]">
          
          {/* 1. Executive Summary & Header */}
          <div className="border-b border-[#e5e5e5] pb-8">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <span className="text-xs font-mono uppercase tracking-widest text-[#777777] font-bold">
                  Security Intelligence Assessment
                </span>
                <h1 className="text-3xl sm:text-4xl font-extrabold text-[#111111] mt-1 tracking-tight">
                  {currentScan.domain}
                </h1>
                <p className="text-xs text-[#777777] mt-1 font-medium">
                  Passive Reconnaissance, Active Assessment & Evidence-Weighted Risk Analysis
                </p>
              </div>

              <div className="text-right font-mono text-xs text-[#777777]">
                <div>Date: {new Date(currentScan.scanDate).toLocaleDateString()}</div>
                <div>Engine: CyberLens Intelligence v2.4</div>
              </div>
            </div>

            {/* Score Pill in Report */}
            <div className="mt-6 p-6 rounded-2xl border border-[#e5e5e5] bg-[#fafafa] flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-center space-x-6">
                <div className="text-5xl font-black font-sans text-[#111111]">
                  {currentScan.securityScore}
                  <span className="text-sm font-mono text-[#777777] font-normal"> / 100</span>
                </div>
                <div>
                  <span className="px-3 py-1 rounded-full text-xs font-mono font-bold uppercase border border-[#111111] bg-white text-[#111111]">
                    {currentScan.riskLevel} Risk Posture
                  </span>
                  <p className="text-xs text-[#777777] mt-1.5 font-mono">
                    Finding confidence: {currentScan.aiConfidence}% (evidence-weighted)
                  </p>
                </div>
              </div>

              <div className="text-xs font-mono text-[#111111] space-y-1">
                <div>IP Address: <strong className="font-bold">{currentScan.ip}</strong></div>
                <div>SSL Grade: <strong className="font-bold">{currentScan.ssl?.grade || 'N/A'}</strong></div>
              </div>
            </div>
          </div>

          {/* 2. Target Information & Hosting */}
          <div className="space-y-3">
            <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-[#111111] border-b border-[#e5e5e5] pb-2">
              1. Target Information & Hosting
            </h3>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono">
              <div className="p-4 rounded-xl border border-[#e5e5e5] bg-[#fafafa]">
                <span className="text-[#777777] block text-[10px] uppercase font-bold">Hosting</span>
                <span className="text-[#111111] font-bold mt-1 block">{currentScan.hosting?.provider}</span>
              </div>
              <div className="p-4 rounded-xl border border-[#e5e5e5] bg-[#fafafa]">
                <span className="text-[#777777] block text-[10px] uppercase font-bold">Location</span>
                <span className="text-[#111111] font-bold mt-1 block">{currentScan.hosting?.country}</span>
              </div>
              <div className="p-4 rounded-xl border border-[#e5e5e5] bg-[#fafafa]">
                <span className="text-[#777777] block text-[10px] uppercase font-bold">Server Banner</span>
                <span className="text-[#111111] font-bold truncate block mt-1">{currentScan.hosting?.serverBanner}</span>
              </div>
              <div className="p-4 rounded-xl border border-[#e5e5e5] bg-[#fafafa]">
                <span className="text-[#777777] block text-[10px] uppercase font-bold">Domain Age</span>
                <span className="text-[#111111] font-bold mt-1 block">{currentScan.whois?.domainAge}</span>
              </div>
            </div>
          </div>

          {/* 3. OWASP Top 10 Security Findings */}
          <div className="space-y-3">
            <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-[#111111] border-b border-[#e5e5e5] pb-2">
              2. OWASP Top 10 Passive Findings (SRS 5.7)
            </h3>
            <div className="space-y-2">
              {currentScan.owasp?.fullyDetectable?.map((item, idx) => (
                <div key={idx} className="p-4 rounded-xl border border-[#e5e5e5] bg-[#fafafa] flex items-start justify-between text-xs">
                  <div>
                    <div className="flex items-center space-x-2">
                      <span className="font-mono text-[#111111] font-bold">{item.id}</span>
                      <span className="font-bold text-[#111111]">{item.title}</span>
                    </div>
                    <p className="text-[#777777] mt-1 text-[11px] font-medium">{item.details}</p>
                  </div>
                  <span className="px-2.5 py-0.5 rounded-full text-[10px] font-mono font-bold uppercase border border-[#111111] bg-white text-[#111111]">
                    {item.status}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {/* 4. HTTP Security Headers Breakdown */}
          <div className="space-y-3">
            <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-[#111111] border-b border-[#e5e5e5] pb-2">
              3. HTTP Security Headers Compliance (SRS 5.6)
            </h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs font-mono">
              {currentScan.headers?.map((h, idx) => (
                <div key={idx} className="p-3 rounded-xl border border-[#e5e5e5] bg-[#fafafa] flex items-center justify-between">
                  <span className="text-[#111111] font-medium">{h.name}</span>
                  <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                    h.status === 'Pass' 
                      ? 'border-emerald-300 bg-emerald-50 text-emerald-800' 
                      : 'border-amber-300 bg-amber-50 text-amber-800'
                  }`}>
                    {h.status}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {/* 5. Risk Analysis Recommendations & Conclusion */}
          <div className="space-y-3">
            <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-[#111111] border-b border-[#e5e5e5] pb-2">
              4. Prioritized Remediation & Conclusion
            </h3>
            <div className="space-y-2">
              {currentScan.aiPrediction?.recommendations?.map((rec, idx) => (
                <div key={idx} className="p-4 rounded-xl border border-[#e5e5e5] bg-[#fafafa] text-xs">
                  <div className="flex items-center space-x-2">
                    <span className="font-bold text-[#111111] font-mono">[{rec.priority} Priority]</span>
                    <span className="font-bold text-[#111111]">{rec.title}</span>
                  </div>
                  <p className="text-[#777777] mt-1 font-medium">{rec.description}</p>
                </div>
              ))}
            </div>

            <div className="p-5 rounded-2xl border border-[#e5e5e5] bg-white mt-4 text-xs text-[#555555] leading-relaxed">
              <strong className="text-[#111111] block mb-1 font-bold">Conclusion (SRS Section 12):</strong>
              CyberLens conducted a non-intrusive passive assessment of {currentScan.domain}. Overall security posture indicates a {currentScan.riskLevel} risk rating with {currentScan.securityScore}/100 score. Implementing the defensive recommendations will reinforce infrastructure integrity against OWASP Top 10 vectors.
            </div>
          </div>

        </div>

      </div>
    </div>
  );
}
