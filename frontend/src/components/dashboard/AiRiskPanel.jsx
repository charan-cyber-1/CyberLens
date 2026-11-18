import React, { useState } from 'react';
import { 
  BrainCircuit, 
  Sparkles, 
  Copy, 
  Check, 
  Sliders
} from 'lucide-react';

export default function AiRiskPanel({ aiData, domain }) {
  const [copiedIndex, setCopiedIndex] = useState(null);

  if (!aiData) return null;

  const handleCopyCode = (snippet, index) => {
    navigator.clipboard.writeText(snippet);
    setCopiedIndex(index);
    setTimeout(() => setCopiedIndex(null), 2000);
  };

  return (
    <div className="space-y-6">
      
      {/* Model Overview & Feature Influence Banner */}
      <div className="p-8 rounded-2xl bg-white border border-[#e5e5e5] hover:border-[#111111] transition-all">
        <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4 pb-6 border-b border-[#f0f0f0]">
          <div className="flex items-center space-x-3.5">
            <div className="p-2.5 rounded-xl border border-[#e5e5e5] bg-[#fafafa] text-[#111111]">
              <BrainCircuit className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-base font-bold text-[#111111] flex items-center space-x-2">
                <span>Risk Analysis & Recommendations</span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded-full border border-[#111111] text-[#111111] font-semibold">
                  SRS 5.8
                </span>
              </h3>
              <p className="text-xs text-[#777777] mt-0.5 font-medium">
                Evidence-weighted risk analysis based on observed findings and scanner confidence.
              </p>
            </div>
          </div>

          <div className="flex items-center space-x-6 text-xs">
            <div>
              <span className="text-[#777777] block text-[10px] uppercase tracking-wider font-medium">Analysis method</span>
              <span className="text-[#111111] font-bold">CyberLens Analysis Engine</span>
            </div>
            <div className="h-6 w-px bg-[#e5e5e5]" />
            <div>
              <span className="text-[#777777] block text-[10px] uppercase tracking-wider font-medium">Confidence</span>
              <span className="text-[#111111] font-bold font-mono text-sm">{aiData.confidence}%</span>
            </div>
          </div>
        </div>

        {/* Optional assessment feature summary */}
        {aiData.featureWeights?.length > 0 && (
        <div className="mt-6">
          <h4 className="text-xs font-mono uppercase tracking-wider text-[#777777] font-semibold mb-3 flex items-center space-x-2">
            <Sliders className="w-3.5 h-3.5 text-[#111111]" />
            <span>Assessment summary</span>
          </h4>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
            {aiData.featureWeights?.map((item, idx) => (
              <div 
                key={idx}
                className="p-3.5 rounded-xl border border-[#e5e5e5] bg-[#fafafa] flex items-center justify-between text-xs"
              >
                <span className="text-[#111111] truncate mr-2 font-medium">{item.feature}</span>
                <span className="font-mono text-[11px] font-bold px-2 py-0.5 rounded-full border border-[#111111] text-[#111111] bg-white">
                  {item.impact}
                </span>
              </div>
            ))}
          </div>
        </div>
        )}
      </div>

      {/* Actionable AI Recommendations */}
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h4 className="text-sm font-bold text-[#111111] flex items-center space-x-2">
            <Sparkles className="w-4 h-4 text-[#111111]" />
            <span>Prioritized Remediation Roadmap ({aiData.recommendations?.length || 0})</span>
          </h4>
          <span className="text-xs text-[#777777] font-medium">Actionable mitigation guidance</span>
        </div>

        <div className="grid grid-cols-1 gap-4">
          {aiData.recommendations?.map((rec, index) => {
            return (
              <div
                key={index}
                className="p-6 rounded-2xl bg-white border border-[#e5e5e5] hover:border-[#111111] transition-all"
              >
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-3">
                  <div className="flex items-center space-x-2">
                    <span className="px-3 py-0.5 text-[10px] font-mono font-bold uppercase rounded-full border border-[#111111] text-[#111111] bg-white">
                      {rec.priority} Priority
                    </span>
                    <span className="text-xs font-mono text-[#777777] px-2 py-0.5 rounded bg-[#f5f5f5]">
                      {rec.category}
                    </span>
                  </div>
                </div>

                <h5 className="text-sm font-bold text-[#111111]">
                  {rec.title}
                </h5>
                <p className="text-xs text-[#777777] mt-1.5 leading-relaxed font-medium">
                  {rec.description}
                </p>

                {/* Code / Remediation snippet */}
                {rec.codeSnippet && (
                  <div className="mt-4 rounded-xl border border-[#e5e5e5] bg-[#fafafa] overflow-hidden">
                    <div className="flex items-center justify-between px-4 py-2 border-b border-[#e5e5e5] text-[11px] font-mono text-[#777777] bg-white">
                      <span className="font-medium">Remediation Snippet</span>
                      <button
                        onClick={() => handleCopyCode(rec.codeSnippet, index)}
                        className="flex items-center space-x-1 text-xs text-[#111111] font-semibold hover:opacity-75 transition-opacity cursor-pointer"
                      >
                        {copiedIndex === index ? (
                          <>
                            <Check className="w-3.5 h-3.5 text-emerald-600" />
                            <span className="text-emerald-600">Copied</span>
                          </>
                        ) : (
                          <>
                            <Copy className="w-3.5 h-3.5" />
                            <span>Copy</span>
                          </>
                        )}
                      </button>
                    </div>
                    <pre className="p-4 text-xs font-mono text-[#111111] overflow-x-auto whitespace-pre leading-relaxed">
                      {rec.codeSnippet}
                    </pre>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

    </div>
  );
}
