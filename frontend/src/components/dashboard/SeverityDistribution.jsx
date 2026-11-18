import React from 'react';
import { Layers } from 'lucide-react';

export default function SeverityDistribution({ scan }) {
  if (!scan) return null;

  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0, Pass: 0, Info: 0 };
  (scan.findings || []).forEach(finding => {
    const severity = String(finding.severity || 'info').toLowerCase();
    if (severity === 'critical') counts.Critical += 1;
    else if (severity === 'high') counts.High += 1;
    else if (severity === 'medium') counts.Medium += 1;
    else if (severity === 'low') counts.Low += 1;
    else counts.Info += 1;
  });

  const total = counts.Critical + counts.High + counts.Medium + counts.Low + counts.Pass || 1;

  const items = [
    { label: 'Critical Weaknesses', count: counts.Critical, dot: 'bg-[#111111]' },
    { label: 'High Severity', count: counts.High, dot: 'bg-[#444444]' },
    { label: 'Medium Risk', count: counts.Medium, dot: 'bg-[#888888]' },
    { label: 'Low severity', count: counts.Low, dot: 'bg-[#cccccc]' },
    { label: 'Informational', count: counts.Info, dot: 'bg-[#e5e5e5]' },
  ];

  return (
    <div className="p-8 rounded-2xl bg-white border border-[#e5e5e5] hover:border-[#111111] transition-all space-y-5">
      <div className="flex items-center justify-between">
        <h4 className="text-sm font-bold text-[#111111] flex items-center space-x-2">
          <Layers className="w-4 h-4 text-[#111111]" />
          <span>Vulnerability Severity Distribution</span>
        </h4>
        <span className="text-xs font-mono text-[#777777] font-medium">
          {counts.Critical + counts.High + counts.Medium} Active Flags
        </span>
      </div>

      {/* Multi-segmented monochrome bar */}
      <div className="h-2.5 w-full bg-[#f0f0f0] rounded-full overflow-hidden flex">
        {counts.Critical > 0 && (
          <div 
            style={{ width: `${(counts.Critical / total) * 100}%` }}
            className="h-full bg-[#111111]"
            title={`Critical: ${counts.Critical}`}
          />
        )}
        {counts.High > 0 && (
          <div 
            style={{ width: `${(counts.High / total) * 100}%` }}
            className="h-full bg-[#444444]"
            title={`High: ${counts.High}`}
          />
        )}
        {counts.Medium > 0 && (
          <div 
            style={{ width: `${(counts.Medium / total) * 100}%` }}
            className="h-full bg-[#888888]"
            title={`Medium: ${counts.Medium}`}
          />
        )}
        {(counts.Low) > 0 && (
          <div 
            style={{ width: `${((counts.Low) / total) * 100}%` }}
            className="h-full bg-[#cccccc]"
            title={`Low: ${counts.Low}`}
          />
        )}
      </div>

      {/* Minimal Legend Grid */}
      <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 pt-2 text-xs">
        {items.map((it, idx) => (
          <div key={idx} className="flex items-center space-x-2.5 p-3 rounded-xl border border-[#f0f0f0] bg-[#fafafa]">
            <span className={`w-2 h-2 rounded-full ${it.dot}`} />
            <div className="truncate">
              <span className="text-[#777777] block text-[11px] font-medium">{it.label}</span>
              <span className="font-bold text-[#111111] font-mono text-sm">{it.count}</span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
