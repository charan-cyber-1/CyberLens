import React, { useState } from 'react';
import { ArrowUpRight, LogOut, ShieldCheck } from 'lucide-react';
import { useScan } from '../../context/ScanContext';

export default function Navbar() {
  const { currentScan, activeTab, setActiveTab, setShowReportModal, signOut } = useScan();
  const [activeNav, setActiveNav] = useState('Scanner');

  const handleNavClick = nav => {
    setActiveNav(nav);
    if (nav === 'Scanner') {
      setActiveTab('overview');
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } else if (nav === 'History') setActiveTab('history');
    else if (nav === 'Reports' && currentScan) setShowReportModal(true);
  };

  return (
    <header className="sticky top-0 z-40 w-full border-b border-[#e5e5e5] bg-white/90 backdrop-blur-md">
      <div className="mx-auto flex h-[72px] max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
        <button onClick={() => handleNavClick('Scanner')} className="flex items-center gap-2.5">
          <span className="flex h-9 w-9 items-center justify-center rounded-xl bg-[#111] text-white"><ShieldCheck className="h-5 w-5" /></span>
          <span className="text-xl font-bold tracking-tight text-[#111]">CyberLens<span className="ml-1.5 inline-block h-1.5 w-1.5 rounded-full bg-[#111] align-middle" /></span>
        </button>
        <nav className="hidden items-center gap-1 rounded-full border border-[#eee] bg-[#fafafa] p-1 md:flex">
          {['Scanner', 'History', 'Reports'].map(item => {
            const selected = activeNav === item || (item === 'History' && activeTab === 'history');
            return <button key={item} onClick={() => handleNavClick(item)} className={`rounded-full px-4 py-2 text-xs transition ${selected ? 'border border-[#111] bg-white font-bold text-[#111] shadow-sm' : 'text-[#777] hover:text-[#111]'}`}>{item}</button>;
          })}
        </nav>
        <div className="flex items-center gap-3">
          <span className="hidden items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-emerald-700 sm:flex"><span className="h-1.5 w-1.5 rounded-full bg-emerald-500" /> Live API</span>
          <button onClick={() => currentScan && setShowReportModal(true)} disabled={!currentScan}
            className="hidden items-center gap-2 rounded-full border border-[#111] px-4 py-2 text-xs font-semibold text-[#111] transition hover:bg-[#111] hover:text-white disabled:opacity-40 sm:flex">
            Export report <ArrowUpRight className="h-3.5 w-3.5" />
          </button>
          <button onClick={signOut} title="Sign out" className="rounded-full border border-[#e5e5e5] p-2 text-[#555] transition hover:border-[#111] hover:text-[#111]"><LogOut className="h-4 w-4" /></button>
        </div>
      </div>
    </header>
  );
}
