import React, { useMemo, useState } from 'react';
import { History, Search, RotateCw, Download, ArrowRight } from 'lucide-react';
import { useScan } from '../../context/ScanContext';
import { downloadReport } from '../../api/scannerService';

export default function ScanHistoryTable() {
  const { history, loadScan, initiateScan, currentScan, isScanning } = useScan();
  const [search, setSearch] = useState('');
  const [filterRisk, setFilterRisk] = useState('all');

  const filtered = useMemo(() => history.filter(item => {
    const domain = (item.domain || '').toLowerCase();
    const risk = (item.riskLevel || '').toLowerCase();
    return domain.includes(search.toLowerCase()) &&
      (filterRisk === 'all' || risk === filterRisk);
  }), [history, search, filterRisk]);

  return (
    <div className="space-y-5">
      <div className="rounded-2xl border border-[#e5e5e5] bg-white p-6">
        <h3 className="flex items-center gap-2 text-base font-bold"><History className="h-5 w-5" /> Scan history</h3>
        <p className="mt-1 text-xs text-[#777]">Scan records loaded directly from your CyberLens backend and Supabase database.</p>
      </div>
      <div className="flex flex-col gap-3 sm:flex-row">
        <div className="relative w-full sm:max-w-sm"><Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#999]" /><input value={search} onChange={e => setSearch(e.target.value)} placeholder="Search target domain…" className="w-full rounded-full border border-[#ddd] bg-white py-2 pl-10 pr-4 text-xs outline-none focus:border-[#111]" /></div>
        <div className="flex flex-wrap gap-1 rounded-full border border-[#e5e5e5] bg-white p-1">{['all', 'low', 'medium', 'high', 'critical'].map(tier => <button key={tier} onClick={() => setFilterRisk(tier)} className={`rounded-full px-3 py-1 text-xs capitalize ${filterRisk === tier ? 'bg-[#111] text-white' : 'text-[#666]'}`}>{tier}</button>)}</div>
      </div>
      {!filtered.length ? (
        <div className="rounded-2xl border border-[#e5e5e5] bg-white p-12 text-center"><History className="mx-auto mb-2 h-8 w-8 text-[#999]" /><h4 className="text-sm font-bold">No scans found</h4><p className="mt-1 text-xs text-[#777]">Completed scans will appear here.</p></div>
      ) : (
        <div className="overflow-hidden rounded-2xl border border-[#e5e5e5] bg-white">
          <div className="overflow-x-auto"><table className="w-full text-left text-xs">
            <thead className="border-b border-[#eee] bg-[#fafafa] text-[10px] uppercase tracking-wider text-[#777]"><tr><th className="p-4">Target</th><th className="p-4">Mode</th><th className="p-4">Security score</th><th className="p-4">Risk</th><th className="p-4">Date</th><th className="p-4 text-right">Actions</th></tr></thead>
            <tbody className="divide-y divide-[#eee]">{filtered.map(item => <tr key={item.id} className={currentScan?.id === item.id ? 'bg-[#fafafa]' : ''}>
              <td className="p-4"><p className="font-bold text-[#111]">{item.domain}</p><p className="mt-1 text-[10px] text-[#888]">{item.status}{item.partial ? ' · partial' : ''}</p></td>
              <td className="p-4 capitalize">{item.mode}</td>
              <td className="p-4 font-mono font-bold">{item.securityScore == null ? '—' : `${item.securityScore}/100`}</td>
              <td className="p-4">{item.riskLevel}</td>
              <td className="p-4 text-[#777]">{item.scanDate ? new Date(item.scanDate).toLocaleString() : '—'}</td>
              <td className="p-4"><div className="flex justify-end gap-2">
                <button onClick={() => loadScan(item)} title="Load scan" className="rounded-full border border-[#ddd] p-2 hover:border-[#111]"><ArrowRight className="h-3.5 w-3.5" /></button>
                <button onClick={() => initiateScan(item.domain)} disabled={isScanning} title="Rescan target" className="rounded-full border border-[#ddd] p-2 hover:border-[#111] disabled:opacity-40"><RotateCw className="h-3.5 w-3.5" /></button>
                <button onClick={() => downloadReport(item.id, 'json').catch(error => window.alert(error.message))} title="Download backend JSON report" className="rounded-full border border-[#ddd] p-2 hover:border-[#111]"><Download className="h-3.5 w-3.5" /></button>
              </div></td>
            </tr>)}</tbody>
          </table></div>
        </div>
      )}
    </div>
  );
}
