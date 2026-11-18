import React from 'react';
import { Activity, ShieldCheck, AlertTriangle, History } from 'lucide-react';

export default function WorkspaceStats({ summary }) {
  if (!summary) return null;
  const statuses = summary.scan_status || {};
  const severities = summary.severity_distribution || {};
  const activeIssues = (severities.critical || 0) + (severities.high || 0);
  const cards = [
    { label: 'Total scans', value: summary.total_scans ?? 0, icon: History },
    { label: 'Completed', value: statuses.completed ?? 0, icon: ShieldCheck },
    { label: 'Running', value: (statuses.running || 0) + (statuses.pending || 0), icon: Activity },
    { label: 'Critical + High findings', value: activeIssues, icon: AlertTriangle },
  ];
  return (
    <section className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      {cards.map(({ label, value, icon: Icon }) => (
        <div key={label} className="rounded-2xl border border-[#e5e5e5] bg-white/90 p-4">
          <div className="flex items-center justify-between gap-2"><span className="text-[10px] font-semibold uppercase tracking-wider text-[#777]">{label}</span><Icon className="h-4 w-4 text-[#777]" /></div>
          <p className="mt-2 text-2xl font-black text-[#111]">{value}</p>
        </div>
      ))}
    </section>
  );
}
