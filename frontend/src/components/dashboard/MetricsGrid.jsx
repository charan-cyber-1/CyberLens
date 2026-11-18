import React from 'react';
import { Shield, BrainCircuit, AlertCircle, Lock } from 'lucide-react';

export default function MetricsGrid({ scan }) {
  if (!scan) return null;

  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  (scan.findings || []).forEach(finding => {
    const key = String(finding.severity || 'info').toLowerCase();
    if (key in counts) counts[key] += 1;
  });
  const criticalCount = counts.critical;
  const highCount = counts.high;
  const mediumCount = counts.medium;
  const lowCount = counts.low;
  const totalVulnerabilities = criticalCount + highCount + mediumCount + lowCount;

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
      
      {/* 1. Security Posture */}
      <div className="bg-white rounded-2xl border border-[#e5e5e5] hover:border-[#111111] p-6 transition-all duration-200">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-[#777777] uppercase tracking-wider">
            Security Posture
          </span>
          <Shield className="w-4 h-4 text-[#111111]" />
        </div>
        <div className="mt-4 flex items-baseline space-x-2">
          <span className="text-3xl font-bold font-sans text-[#111111]">
            {scan.riskLevel}
          </span>
          <span className="text-xs text-[#777777] font-medium">Risk Tier</span>
        </div>
        <div className="mt-4 pt-3 border-t border-[#f0f0f0] flex items-center justify-between text-xs text-[#777777]">
          <span>Assessment</span>
          <span className="text-[#111111] font-mono text-[11px] font-semibold truncate max-w-[130px]">{scan.domain}</span>
        </div>
      </div>

      {/* 2. Finding Confidence */}
      <div className="bg-white rounded-2xl border border-[#e5e5e5] hover:border-[#111111] p-6 transition-all duration-200">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-[#777777] uppercase tracking-wider">
            Finding Confidence
          </span>
          <BrainCircuit className="w-4 h-4 text-[#111111]" />
        </div>
        <div className="mt-4 flex items-baseline space-x-2">
          <span className="text-3xl font-bold font-sans text-[#111111]">
            {scan.aiConfidence}%
          </span>
          <span className="text-xs text-[#777777] font-medium">Evidence weighted</span>
        </div>
        <div className="mt-4 pt-3 border-t border-[#f0f0f0] flex items-center justify-between text-xs text-[#777777]">
          <span>Scoring</span>
          <span className="text-[#111111] font-mono text-[11px] font-semibold">Analysis engine</span>
        </div>
      </div>

      {/* 3. Identified Weaknesses */}
      <div className="bg-white rounded-2xl border border-[#e5e5e5] hover:border-[#111111] p-6 transition-all duration-200">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-[#777777] uppercase tracking-wider">
            Identified Weaknesses
          </span>
          <AlertCircle className="w-4 h-4 text-[#111111]" />
        </div>
        <div className="mt-4 flex items-baseline space-x-2">
          <span className="text-3xl font-bold font-sans text-[#111111]">
            {totalVulnerabilities} {totalVulnerabilities === 1 ? 'Issue' : 'Issues'}
          </span>
        </div>
        <div className="mt-4 pt-3 border-t border-[#f0f0f0] flex items-center justify-between text-xs text-[#777777]">
          <span>Critical: {criticalCount}</span>
          <span className="font-mono text-[11px] text-[#111111]">High: {highCount} • Med: {mediumCount}</span>
        </div>
      </div>

      {/* 4. SSL/TLS Grade */}
      <div className="bg-white rounded-2xl border border-[#e5e5e5] hover:border-[#111111] p-6 transition-all duration-200">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-[#777777] uppercase tracking-wider">
            SSL/TLS Grade
          </span>
          <Lock className="w-4 h-4 text-[#111111]" />
        </div>
        <div className="mt-4 flex items-baseline space-x-2">
          <span className="text-3xl font-bold font-sans text-[#111111]">
            {scan.ssl?.grade || 'N/A'}
          </span>
          <span className="text-xs text-[#777777] font-medium">
            {scan.ssl?.isExpired ? 'Expired' : `${scan.ssl?.daysRemaining}d remaining`}
          </span>
        </div>
        <div className="mt-4 pt-3 border-t border-[#f0f0f0] flex items-center justify-between text-xs text-[#777777]">
          <span>Cipher Audit</span>
          <span className="text-[#111111] font-mono text-[11px] font-semibold truncate max-w-[120px]">{scan.ssl?.issuer?.split(' ')[0] || 'CA'}</span>
        </div>
      </div>

    </div>
  );
}
