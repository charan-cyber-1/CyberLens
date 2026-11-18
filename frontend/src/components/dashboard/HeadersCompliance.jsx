import React, { useState } from 'react';
import { 
  Server, 
  Copy, 
  Check
} from 'lucide-react';

export default function HeadersCompliance({ headers = [] }) {
  const [copiedHeader, setCopiedHeader] = useState(null);

  const handleCopy = (text, name) => {
    navigator.clipboard.writeText(text);
    setCopiedHeader(name);
    setTimeout(() => setCopiedHeader(null), 2000);
  };

  const passCount = headers.filter(h => h.status === 'Pass').length;
  const warnCount = headers.filter(h => h.status === 'Warning').length;
  const failCount = headers.filter(h => h.status === 'Fail').length;

  return (
    <div className="space-y-6">
      
      {/* Overview Stats */}
      <div className="p-6 rounded-2xl bg-white border border-[#e5e5e5] flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        <div>
          <h3 className="text-base font-bold text-[#111111] flex items-center space-x-2">
            <Server className="w-5 h-5 text-[#111111]" />
            <span>HTTP Security Headers Compliance</span>
          </h3>
          <p className="text-xs text-[#777777] mt-1 font-medium">
            Evaluating defensive HTTP response headers against OWASP & RFC best practices (SRS 5.6)
          </p>
        </div>

        <div className="flex items-center space-x-2 text-xs font-mono">
          <span className="px-3 py-1 rounded-full border border-emerald-300 bg-emerald-50 text-emerald-800 font-bold">
            {passCount} Compliant
          </span>
          <span className="px-3 py-1 rounded-full border border-amber-300 bg-amber-50 text-amber-800 font-bold">
            {warnCount} Warning
          </span>
          <span className="px-3 py-1 rounded-full border border-rose-300 bg-rose-50 text-rose-800 font-bold">
            {failCount} Missing
          </span>
        </div>
      </div>

      {/* Headers Table / Card Grid */}
      <div className="grid grid-cols-1 gap-3">
        {headers.map((header, index) => {
          const isPass = header.status === 'Pass';
          const isWarn = header.status === 'Warning';

          return (
            <div
              key={index}
              className="p-6 rounded-2xl bg-white border border-[#e5e5e5] hover:border-[#111111] transition-all"
            >
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-2">
                <div className="flex items-center space-x-2.5">
                  <span className={`w-2 h-2 rounded-full ${
                    isPass ? 'bg-emerald-500' : isWarn ? 'bg-amber-500' : 'bg-rose-500'
                  }`} />
                  <h4 className="text-sm font-bold font-mono text-[#111111]">
                    {header.name}
                  </h4>
                </div>

                <div>
                  <span className={`px-2.5 py-0.5 rounded-full text-xs font-mono font-bold uppercase border ${
                    isPass
                      ? 'border-emerald-300 bg-emerald-50 text-emerald-800'
                      : isWarn
                      ? 'border-amber-300 bg-amber-50 text-amber-800'
                      : 'border-rose-300 bg-rose-50 text-rose-800'
                  }`}>
                    {header.status}
                  </span>
                </div>
              </div>

              <p className="text-xs text-[#777777] mb-4 leading-relaxed font-medium">
                {header.description}
              </p>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 text-xs font-mono">
                {/* Current Value */}
                <div className="p-3.5 rounded-xl border border-[#e5e5e5] bg-[#fafafa]">
                  <span className="text-[10px] text-[#777777] uppercase tracking-wider block mb-1 font-bold">
                    Observed Header Value
                  </span>
                  <div className="text-[#111111] break-all font-medium">
                    {header.value}
                  </div>
                </div>

                {/* Recommended Value */}
                <div className="p-3.5 rounded-xl border border-[#e5e5e5] bg-[#fafafa] flex flex-col justify-between">
                  <div>
                    <span className="text-[10px] text-[#111111] uppercase tracking-wider block mb-1 font-bold">
                      Recommended Directive
                    </span>
                    <div className="text-[#444444] break-all font-medium">
                      {header.recommended}
                    </div>
                  </div>

                  <div className="mt-2 pt-2 border-t border-[#e5e5e5] flex justify-end">
                    <button
                      onClick={() => handleCopy(header.recommended, header.name)}
                      className="flex items-center space-x-1 text-[11px] text-[#111111] hover:opacity-75 font-bold cursor-pointer"
                    >
                      {copiedHeader === header.name ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-600" />
                          <span className="text-emerald-600">Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" />
                          <span>Copy Directive</span>
                        </>
                      )}
                    </button>
                  </div>
                </div>
              </div>

            </div>
          );
        })}
      </div>

    </div>
  );
}
