import React from 'react';

export default function SecurityScoreGauge({ score = 0, riskLevel = 'Low' }) {
  const radius = 68;
  const circumference = 2 * Math.PI * radius;
  const arcLength = circumference * 0.75;
  const strokeDashoffset = arcLength - (arcLength * Math.min(100, Math.max(0, score))) / 100;

  return (
    <div className="relative flex flex-col items-center justify-center p-8 rounded-2xl bg-white border border-[#e5e5e5] hover:border-[#111111] transition-all">
      
      <div className="relative flex items-center justify-center">
        <svg className="w-48 h-48 transform rotate-[135deg]" viewBox="0 0 180 180">
          
          {/* Subtle track */}
          <circle
            cx="90"
            cy="90"
            r={radius}
            fill="transparent"
            stroke="#f0f0f0"
            strokeWidth="8"
            strokeDasharray={`${arcLength} ${circumference}`}
            strokeLinecap="round"
          />

          {/* Minimalist black value arc */}
          <circle
            cx="90"
            cy="90"
            r={radius}
            fill="transparent"
            stroke="#111111"
            strokeWidth="8"
            strokeDasharray={`${arcLength} ${circumference}`}
            strokeDashoffset={strokeDashoffset}
            strokeLinecap="round"
            className="transition-all duration-1000 ease-out"
          />
        </svg>

        {/* Center content */}
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center mt-2">
          <span className="text-5xl font-bold font-sans tracking-tight text-[#111111]">
            {score}
          </span>
          <span className="text-[11px] font-mono uppercase tracking-widest text-[#777777] mt-1 font-medium">
            Score / 100
          </span>
        </div>
      </div>

      {/* Risk Badge and description */}
      <div className="mt-3 text-center">
        <div className="inline-flex items-center space-x-1.5 px-4 py-1 rounded-full text-xs font-semibold border border-[#111111] text-[#111111] bg-white">
          <span>{riskLevel} Risk Posture</span>
        </div>
        <p className="text-xs text-[#777777] mt-2 font-medium">
          {score >= 80 ? 'Low observed risk in completed checks' : score >= 60 ? 'Moderate observed risk requiring attention' : 'Significant observed security exposure'}
        </p>
        <p className="mt-2 max-w-xs text-[10px] leading-relaxed text-[#999]">This score reflects observed findings only. Unassessed areas are not considered secure.</p>
      </div>

    </div>
  );
}
