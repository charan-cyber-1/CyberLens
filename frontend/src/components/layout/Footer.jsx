import React from 'react';
import { ShieldCheck, Info } from 'lucide-react';

export default function Footer() {
  return (
    <footer className="border-t border-[#e5e5e5] bg-white text-[#777777] py-8 px-4 sm:px-6 lg:px-8 mt-20 text-xs">
      <div className="max-w-7xl mx-auto flex flex-col md:flex-row items-center justify-between gap-4">
        
        <div className="flex items-center space-x-2 text-[#111111] font-medium">
          <ShieldCheck className="w-4 h-4 text-[#111111]" />
          <span>
            <strong className="font-bold">CyberLens</strong> — Neo-Minimalist Website Security Platform
          </span>
        </div>

        <div className="flex items-center space-x-2 text-[11px] text-[#777777] bg-[#fafafa] px-3.5 py-1.5 rounded-full border border-[#e5e5e5]">
          <Info className="w-3.5 h-3.5 text-[#111111] flex-shrink-0" />
          <span>Passive reconnaissance and bounded, non-destructive checks on authorized targets.</span>
        </div>

        <div className="flex items-center space-x-4 text-[11px] font-mono text-[#777777]">
          <span>OWASP Top 10 • Risk Analysis • FastAPI</span>
        </div>

      </div>
    </footer>
  );
}
