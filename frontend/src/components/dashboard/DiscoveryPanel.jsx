import React from 'react';
import { Network, Route, FileInput } from 'lucide-react';

export default function DiscoveryPanel({ discovery, endpoints = [], forms = [] }) {
  if (!discovery && !endpoints.length && !forms.length) {
    return <div className="rounded-2xl border border-[#e5e5e5] bg-white p-12 text-center text-sm text-[#777]">No discovery data is attached to this scan. Run a full assessment on an authorized target to discover routes and forms.</div>;
  }
  const routes = discovery?.endpoints || endpoints;
  const discoveredForms = discovery?.forms || forms;
  return (
    <section className="space-y-5">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        {[
          ['Pages crawled', discovery?.pages_crawled ?? '—'],
          ['Endpoints', routes.length],
          ['Forms', discoveredForms.length],
          ['Requests', discovery?.requests_made ?? '—'],
        ].map(([label, value]) => <div key={label} className="rounded-2xl border border-[#e5e5e5] bg-white p-5"><p className="text-[11px] uppercase tracking-wider text-[#777]">{label}</p><p className="mt-2 text-2xl font-black">{value}</p></div>)}
      </div>
      <div className="rounded-2xl border border-[#e5e5e5] bg-white overflow-hidden">
        <div className="flex items-center gap-2 border-b border-[#eee] p-5"><Network className="w-4 h-4" /><h3 className="text-sm font-bold">Discovered endpoints ({routes.length})</h3></div>
        {routes.length ? <div className="overflow-x-auto"><table className="w-full text-left text-xs"><thead className="bg-[#fafafa] text-[#777]"><tr><th className="p-3">Method</th><th className="p-3">Path</th><th className="p-3">Source</th><th className="p-3">HTTP</th><th className="p-3">Parameters</th></tr></thead><tbody className="divide-y divide-[#eee]">{routes.map((route, i) => <tr key={route.id || `${route.path}-${i}`}><td className="p-3 font-mono font-bold">{route.method || 'GET'}</td><td className="p-3 break-all">{route.path || route.url}</td><td className="p-3">{route.source || 'crawler'}</td><td className="p-3">{route.status_code ?? '—'}</td><td className="p-3">{(route.parameters || []).map(p => p.name).filter(Boolean).join(', ') || '—'}</td></tr>)}</tbody></table></div> : <p className="p-5 text-xs text-[#777]">No endpoints discovered.</p>}
      </div>
      <div className="rounded-2xl border border-[#e5e5e5] bg-white overflow-hidden">
        <div className="flex items-center gap-2 border-b border-[#eee] p-5"><FileInput className="w-4 h-4" /><h3 className="text-sm font-bold">Discovered forms ({discoveredForms.length})</h3></div>
        {discoveredForms.length ? <div className="divide-y divide-[#eee]">{discoveredForms.map((form, i) => <div key={form.id || i} className="p-4"><div className="flex flex-wrap items-center gap-2"><span className="rounded bg-[#111] px-2 py-1 text-[10px] font-bold text-white">{form.method || 'GET'}</span><span className="break-all text-xs font-semibold">{form.action}</span></div><p className="mt-2 text-[11px] text-[#777]">Source: {form.source_url || '—'}</p><div className="mt-2 flex flex-wrap gap-2">{(form.inputs || []).map((input, j) => <span key={`${input.name}-${j}`} className="rounded-full border border-[#ddd] px-2 py-1 text-[10px]">{input.name} · {input.param_type || input.type || 'text'}</span>)}</div></div>)}</div> : <p className="p-5 text-xs text-[#777]">No forms discovered.</p>}
      </div>
      {discovery?.limitations?.length > 0 && <div className="rounded-xl bg-amber-50 border border-amber-100 p-4 text-xs text-amber-900"><strong>Discovery limitations</strong><ul className="mt-2 list-disc pl-5">{discovery.limitations.map((item, i) => <li key={i}>{item}</li>)}</ul></div>}
    </section>
  );
}
