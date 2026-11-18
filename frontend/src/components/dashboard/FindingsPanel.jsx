import React from 'react';
import { ShieldAlert } from 'lucide-react';

const severityClass = {
  Critical: 'bg-red-50 text-red-700 border-red-200',
  High: 'bg-orange-50 text-orange-700 border-orange-200',
  Medium: 'bg-amber-50 text-amber-700 border-amber-200',
  Low: 'bg-sky-50 text-sky-700 border-sky-200',
  Info: 'bg-slate-50 text-slate-600 border-slate-200',
};

export default function FindingsPanel({ findings = [] }) {
  return (
    <section className="space-y-4">
      <div className="flex items-center justify-between rounded-2xl border border-[#e5e5e5] bg-white p-6">
        <div>
          <h3 className="flex items-center gap-2 text-base font-bold"><ShieldAlert className="w-5 h-5" /> Security findings</h3>
          <p className="mt-1 text-xs text-[#777]">Backend-normalized findings with evidence and remediation.</p>
        </div>
        <span className="rounded-full border border-[#ddd] px-3 py-1 text-xs font-mono">{findings.length} total</span>
      </div>
      {findings.length === 0 ? (
        <div className="rounded-2xl border border-[#e5e5e5] bg-white p-12 text-center text-sm text-[#777]">No findings were returned by the completed checks.</div>
      ) : findings.map((item, index) => (
        <article key={item.id || index} className="rounded-2xl border border-[#e5e5e5] bg-white p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <p className="text-[11px] font-mono font-bold text-[#777]">{item.owaspCategory || 'Unmapped'} · {item.confidence || 'unknown'} confidence</p>
              <h4 className="mt-1 text-sm font-bold text-[#111]">{item.title}</h4>
            </div>
            <span className={`rounded-full border px-3 py-1 text-[10px] font-bold uppercase ${severityClass[item.severity] || severityClass.Info}`}>{item.severity}</span>
          </div>
          <p className="mt-3 text-xs leading-6 text-[#555]">{item.details}</p>
          {item.evidence?.length > 0 && (
            <div className="mt-3 rounded-xl bg-[#f8f8f8] p-3">
              <p className="text-[10px] font-bold uppercase tracking-wider text-[#777]">Evidence</p>
              {item.evidence.map((evidence, i) => <p key={i} className="mt-1 break-words text-xs text-[#444]">{evidence.summary || evidence.module || 'Evidence recorded'}</p>)}
            </div>
          )}
          {item.remediation && <div className="mt-3 border-l-2 border-[#111] pl-3"><p className="text-[10px] font-bold uppercase tracking-wider text-[#777]">Remediation</p><p className="mt-1 text-xs text-[#444]">{item.remediation}</p></div>}
        </article>
      ))}
    </section>
  );
}
