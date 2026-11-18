import React, { useRef, useEffect } from 'react';
import { 
  CheckCircle2, 
  Loader2, 
  Circle, 
  Terminal, 
  ShieldCheck, 
  X, 
  FileCode2, 
  Database, 
  Network, 
  Lock, 
  Server, 
  Sparkles,
  ArrowRight
} from 'lucide-react';
import { useScan } from '../../context/ScanContext';
import { SCAN_STAGES } from '../../api/scannerService';

const ICON_BY_STAGE = {
  validate: FileCode2,
  passive: Database,
  discovery: Network,
  active: ShieldCheck,
  analysis: Sparkles,
  report: CheckCircle2,
};

export default function ScanWorkflowModal() {
  const { 
    showWorkflowModal, 
    setShowWorkflowModal, 
    isScanning, 
    scanProgress,
    currentScan,
    scanError,
    scanMode,
  } = useScan();

  const terminalBottomRef = useRef(null);

  useEffect(() => {
    if (terminalBottomRef.current) {
      terminalBottomRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [scanProgress.logs]);

  if (!showWorkflowModal) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/40 backdrop-blur-sm">
      <div className="relative w-full max-w-3xl rounded-3xl bg-white border border-[#111111] shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
        
        {/* Header */}
        <div className="flex items-center justify-between px-8 py-5 border-b border-[#e5e5e5]">
          <div className="flex items-center space-x-3">
            <div className="w-8 h-8 rounded-full border border-[#111111] flex items-center justify-center text-[#111111]">
              {isScanning ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <CheckCircle2 className="w-4 h-4" />
              )}
            </div>
            <div>
              <h3 className="text-sm font-bold text-[#111111] flex items-center space-x-2">
                <span>{isScanning ? "Security Assessment in Progress" : scanProgress.failed ? "Scan Needs Attention" : currentScan?.partial ? "Completed with Partial Results" : "Scan Completed"}</span>
                <span className="text-xs font-mono px-2 py-0.5 rounded-full border border-[#111111] text-[#111111] font-semibold">
                  {scanProgress.progress}%
                </span>
              </h3>
              <p className="text-xs text-[#777777] font-mono mt-0.5">
                Target: {currentScan?.domain || "Processing target..."}
              </p>
            </div>
          </div>

          {!isScanning && (
            <button
              onClick={() => setShowWorkflowModal(false)}
              className="p-1.5 rounded-full border border-[#e5e5e5] hover:border-[#111111] text-[#111111] transition-all cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>

        {/* Minimal Progress Line */}
        <div className="w-full bg-[#f0f0f0] h-1.5 overflow-hidden">
          <div 
            className="h-full bg-[#111111] transition-all duration-300"
            style={{ width: `${scanProgress.progress}%` }}
          />
        </div>

        <div className="p-8 space-y-6 overflow-y-auto">
          
          {/* Stepper Grid (SRS 5.10 Pipeline) */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            {(scanMode === 'passive'
              ? [SCAN_STAGES[0], SCAN_STAGES[1], SCAN_STAGES[4], SCAN_STAGES[5]]
              : SCAN_STAGES
            ).map((stage, idx) => {
              const Icon = ICON_BY_STAGE[stage.id] || Circle;
              const stagePosition = scanMode === 'passive'
                ? ({ validate: 0, passive: 1, analysis: 2, report: 3 }[stage.id])
                : idx;
              const isDone = stagePosition < scanProgress.stageIndex || (!isScanning && !scanProgress.failed);
              const isCurrent = stagePosition === scanProgress.stageIndex && isScanning;

              return (
                <div
                  key={stage.id}
                  className={`p-3.5 rounded-2xl border transition-all flex flex-col justify-between ${
                    isCurrent
                      ? 'border-[#111111] bg-white text-[#111111] shadow-sm'
                      : isDone
                      ? 'border-[#e5e5e5] bg-[#fafafa] text-[#111111]'
                      : 'border-[#f0f0f0] bg-white text-[#999999] opacity-60'
                  }`}
                >
                  <div className="flex items-center justify-between mb-2">
                    <Icon className="w-4 h-4 text-[#111111]" />
                    {isDone ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-[#111111]" />
                    ) : isCurrent ? (
                      <Loader2 className="w-3.5 h-3.5 text-[#111111] animate-spin" />
                    ) : (
                      <span className="text-[10px] font-mono text-[#999999]">#{idx + 1}</span>
                    )}
                  </div>
                  <div>
                    <p className="text-xs font-bold leading-tight text-[#111111]">
                      {stage.name}
                    </p>
                    <p className="text-[10px] text-[#777777] truncate mt-0.5 font-mono">
                      {stage.id.toUpperCase()}
                    </p>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Diagnostic Console Log Terminal */}
          <div className="rounded-2xl border border-[#e5e5e5] bg-[#fafafa] overflow-hidden">
            <div className="flex items-center justify-between px-4 py-2.5 border-b border-[#e5e5e5] text-xs text-[#777777] font-mono bg-white">
              <div className="flex items-center space-x-2">
                <Terminal className="w-3.5 h-3.5 text-[#111111]" />
                <span className="text-[#111111] font-bold">Assessment Diagnostics</span>
              </div>
              <span className="text-[10px] uppercase font-bold text-[#111111]">live</span>
            </div>

            <div className="p-4 font-mono text-xs text-[#444444] space-y-1.5 max-h-48 overflow-y-auto">
              {scanProgress.logs.map((log, index) => (
                <div key={index} className="flex items-start space-x-2 leading-relaxed">
                  <span className="text-[#111111] select-none font-bold">&gt;</span>
                  <span className={log.includes('Stage') ? 'text-[#111111] font-bold' : 'text-[#555555]'}>
                    {log}
                  </span>
                </div>
              ))}
              <div ref={terminalBottomRef} />
            </div>
          </div>

        </div>

        {scanError && (
          <div className="mx-8 mb-3 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-900">{scanError}</div>
        )}

        {/* Footer Actions */}
        <div className="px-8 py-5 border-t border-[#e5e5e5] bg-white flex items-center justify-between">
          <div className="text-xs text-[#777777]">
            {isScanning ? (
              <span className="flex items-center space-x-2">
                <span className="w-2 h-2 rounded-full bg-[#111111] animate-ping" />
                <span className="text-[#111111] font-medium">Reconnaissance in flight...</span>
              </span>
            ) : (
              <span className={`font-medium flex items-center space-x-1.5 ${scanProgress.failed ? 'text-amber-700' : 'text-[#111111]'}`}>
                <CheckCircle2 className="w-4 h-4" />
                <span>{scanProgress.failed ? 'Review scan status' : currentScan?.partial ? 'Partial results available' : 'Assessment completed'}</span>
              </span>
            )}
          </div>

          {!isScanning && (
            <button
              onClick={() => setShowWorkflowModal(false)}
              className="flex items-center space-x-2 px-6 py-2.5 rounded-full font-bold text-xs bg-[#111111] text-white hover:bg-white hover:text-[#111111] border-[1.5px] border-[#111111] transition-all cursor-pointer shadow-sm"
            >
              <span>View Dashboard</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

      </div>
    </div>
  );
}
