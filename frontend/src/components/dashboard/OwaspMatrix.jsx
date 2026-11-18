import React, { useState } from 'react';
import { 
  Shield, 
  ChevronDown, 
  ChevronUp,
  Filter
} from 'lucide-react';

export default function OwaspMatrix({ owaspData }) {
  const [selectedTier, setSelectedTier] = useState('all');
  const [expandedId, setExpandedId] = useState(null);

  if (!owaspData) return null;

  const toggleExpand = (id) => {
    setExpandedId(expandedId === id ? null : id);
  };

  const getTierItems = () => {
    switch (selectedTier) {
      case 'fully':
        return [{ title: 'Fully Detectable Findings', description: 'Verified via passive response & certificate inspection', items: owaspData.fullyDetectable || [] }];
      case 'partially':
        return [{ title: 'Partially Detectable Findings', description: 'Surface indicators requiring confirmation', items: owaspData.partiallyDetectable || [] }];
      case 'informational':
        return [{ title: 'Informational Only Checks', description: 'Architecture & route context per passive scope', items: owaspData.informationalOnly || [] }];
      default:
        return [
          { title: 'Fully Detectable Findings', description: 'Verified via passive response & certificate inspection', items: owaspData.fullyDetectable || [] },
          { title: 'Partially Detectable Findings', description: 'Surface indicators requiring confirmation', items: owaspData.partiallyDetectable || [] },
          { title: 'Informational Only Checks', description: 'Architecture & route context per passive scope', items: owaspData.informationalOnly || [] },
        ];
    }
  };

  return (
    <div className="space-y-6">
      
      {/* Tier Selector Filter */}
      <div className="flex flex-wrap items-center justify-between gap-4 p-6 rounded-2xl bg-white border border-[#e5e5e5]">
        <div>
          <h3 className="text-base font-bold text-[#111111] flex items-center space-x-2">
            <Shield className="w-4 h-4 text-[#111111]" />
            <span>OWASP Top 10 Security Assessment</span>
          </h3>
          <p className="text-xs text-[#777777] mt-0.5 font-medium">
            Assessment results from the checks that actually ran. Not assessed does not mean secure.
          </p>
        </div>

        <div className="flex items-center space-x-2">
          <Filter className="w-3.5 h-3.5 text-[#777777]" />
          <div className="flex rounded-full border border-[#e5e5e5] p-1 bg-[#fafafa] text-xs">
            {[
              { id: 'all', label: 'All' },
              { id: 'fully', label: 'Fully Detectable' },
              { id: 'partially', label: 'Partially' },
              { id: 'informational', label: 'Informational' },
            ].map(tab => (
              <button
                key={tab.id}
                onClick={() => setSelectedTier(tab.id)}
                className={`px-3 py-1 rounded-full transition-all text-xs cursor-pointer ${
                  selectedTier === tab.id 
                    ? 'border-[1.5px] border-[#111111] bg-white text-[#111111] font-bold shadow-sm' 
                    : 'text-[#777777] hover:text-[#111111] border-[1.5px] border-transparent font-medium'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Render Categorized Findings */}
      {getTierItems().map((group, gIndex) => (
        <div key={gIndex} className="space-y-3">
          <div className="flex items-baseline justify-between px-1">
            <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-[#111111]">
              {group.title} ({group.items.length})
            </h4>
            <span className="text-[11px] text-[#777777] font-medium hidden sm:inline">
              {group.description}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-3">
            {group.items.map((item) => {
              const isFlagged = item.status === 'Flagged' || item.status === 'Indicator';
              const isNotAssessed = item.status === 'Not Assessed';
              const isExpanded = expandedId === item.id;

              return (
                <div
                  key={item.id}
                  className="rounded-2xl border border-[#e5e5e5] hover:border-[#111111] bg-white transition-all overflow-hidden"
                >
                  <div
                    onClick={() => toggleExpand(item.id)}
                    className="p-5 flex items-center justify-between cursor-pointer select-none"
                  >
                    <div className="flex items-center space-x-3.5">
                      <span className={`w-2 h-2 rounded-full ${isFlagged ? 'bg-red-500' : isNotAssessed ? 'bg-slate-400' : 'bg-emerald-500'}`} />
                      <div>
                        <div className="flex items-center space-x-2">
                          <span className="text-xs font-mono text-[#111111] font-bold">{item.id}</span>
                          <span className="text-xs text-[#777777] font-mono">[{item.category}]</span>
                        </div>
                        <h5 className="text-sm font-bold text-[#111111] mt-0.5">
                          {item.title}
                        </h5>
                      </div>
                    </div>

                    <div className="flex items-center space-x-3">
                      {item.severity && (
                        <span className="px-2.5 py-0.5 text-[10px] font-mono font-bold uppercase rounded-full border border-[#e5e5e5] bg-[#fafafa] text-[#111111]">
                          {item.severity}
                        </span>
                      )}

                      <span className={`px-2.5 py-0.5 text-[10px] font-mono font-bold uppercase rounded-full border ${
                        isFlagged 
                          ? 'border-red-300 bg-red-50 text-red-700' 
                          : isNotAssessed
                          ? 'border-slate-300 bg-slate-50 text-slate-600'
                          : 'border-emerald-300 bg-emerald-50 text-emerald-800'
                      }`}>
                        {item.status}
                      </span>

                      {isExpanded ? (
                        <ChevronUp className="w-4 h-4 text-[#777777]" />
                      ) : (
                        <ChevronDown className="w-4 h-4 text-[#777777]" />
                      )}
                    </div>
                  </div>

                  {/* Expanded Details */}
                  {isExpanded && (
                    <div className="px-5 pb-5 pt-2 border-t border-[#f0f0f0] text-xs text-[#555555] space-y-3 bg-[#fafafa]">
                      <div>
                        <span className="text-[#111111] font-mono text-[11px] block font-bold">Details:</span>
                        <p className="mt-1 leading-relaxed text-[#555555] font-medium">{item.details}</p>
                      </div>

                      {item.remediation && (
                        <div className="p-3.5 rounded-xl bg-white border border-[#e5e5e5]">
                          <span className="text-[#111111] font-mono text-[11px] font-bold block">
                            Recommended Remediation:
                          </span>
                          <p className="mt-1 text-[#444444] font-medium">{item.remediation}</p>
                        </div>
                      )}

                      {item.note && (
                        <p className="text-[11px] text-[#777777] italic">
                          Scope Notice: {item.note}
                        </p>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      ))}

    </div>
  );
}
