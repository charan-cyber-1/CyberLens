import React, { useState } from 'react';
import { ArrowRight, Loader2, AlertCircle, ShieldCheck, Radar } from 'lucide-react';
import { useScan } from '../../context/ScanContext';

export default function UrlScannerInput() {
  const [inputUrl, setInputUrl] = useState('');
  const { initiateScan, isScanning, scanError, setScanError, scanMode, setScanMode } = useScan();

  const handleScanSubmit = async event => {
    event.preventDefault();
    if (!inputUrl.trim()) {
      setScanError('Enter a domain or URL you own or are authorized to test.');
      return;
    }
    await initiateScan(inputUrl);
  };

  return (
    <div className="mx-auto w-full max-w-2xl">
      <div className="mb-3 flex flex-wrap items-center justify-center gap-2">
        <button type="button" onClick={() => setScanMode('passive')} disabled={isScanning}
          className={`inline-flex items-center gap-2 rounded-full border px-4 py-2 text-xs font-semibold transition ${scanMode === 'passive' ? 'border-[#111] bg-[#111] text-white' : 'border-[#ddd] bg-white text-[#555]'}`}>
          <ShieldCheck className="h-3.5 w-3.5" /> Passive reconnaissance
        </button>
        <button type="button" onClick={() => setScanMode('full')} disabled={isScanning}
          className={`inline-flex items-center gap-2 rounded-full border px-4 py-2 text-xs font-semibold transition ${scanMode === 'full' ? 'border-[#111] bg-[#111] text-white' : 'border-[#ddd] bg-white text-[#555]'}`}>
          <Radar className="h-3.5 w-3.5" /> Full assessment
        </button>
      </div>
      <form onSubmit={handleScanSubmit} className="relative flex flex-col items-center justify-center sm:flex-row">
        <div className="relative z-0 flex w-full items-center rounded-full border-[1.5px] border-[#111] bg-white px-5 py-3 shadow-sm focus-within:ring-2 focus-within:ring-[#111]/10 sm:flex-1">
          <input type="text" value={inputUrl} onChange={event => { setInputUrl(event.target.value); if (scanError) setScanError(null); }}
            placeholder="Enter an authorized domain or URL…" disabled={isScanning}
            className="w-full bg-transparent pr-3 text-sm font-medium text-[#111] outline-none placeholder:text-[#999]" />
          <ArrowRight className="h-4 w-4 shrink-0 text-[#999]" />
        </div>
        <button type="submit" disabled={isScanning || !inputUrl.trim()}
          className="z-10 mt-3 flex w-full items-center justify-center gap-2 whitespace-nowrap rounded-full border-[1.5px] border-[#111] bg-white px-8 py-3.5 text-sm font-semibold text-[#111] shadow-sm transition hover:bg-[#111] hover:text-white disabled:cursor-not-allowed disabled:opacity-50 sm:-ml-5 sm:mt-0 sm:w-auto">
          {isScanning ? <><Loader2 className="h-4 w-4 animate-spin" /> Scanning…</> : <>Start scan <ArrowRight className="h-4 w-4" /></>}
        </button>
      </form>
      <p className="mt-3 text-center text-[11px] text-[#888]">
        {scanMode === 'full'
          ? 'Runs passive reconnaissance followed by active discovery and bounded checks. Active mode requires the target to be allowlisted by the operator.'
          : 'Runs passive WHOIS, DNS, TLS, HTTP and OWASP reconnaissance.'}
      </p>
      {scanError && <div className="mt-4 flex items-start justify-center gap-2 text-xs font-medium text-red-600"><AlertCircle className="h-4 w-4 shrink-0" /><span>{scanError}</span></div>}
    </div>
  );
}
