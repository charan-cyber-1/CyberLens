import React from 'react';
import { Database, Server, Cpu } from 'lucide-react';

export default function WhoisTechStack({ whois, hosting, ip, domain }) {
  if (!whois && !hosting) return null;

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      
      {/* WHOIS Analysis Card (SRS 5.3) */}
      <div className="p-8 rounded-2xl bg-white border border-[#e5e5e5] hover:border-[#111111] transition-all space-y-5">
        <div className="flex items-center space-x-3 pb-4 border-b border-[#f0f0f0]">
          <div className="p-2 rounded-xl border border-[#e5e5e5] bg-[#fafafa] text-[#111111]">
            <Database className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-base font-bold text-[#111111]">WHOIS Domain Intelligence</h3>
            <p className="text-xs text-[#777777] font-medium">Registrar, registration timeline, and lifecycle status (SRS 5.3)</p>
          </div>
        </div>

        <div className="space-y-3.5 text-xs">
          <div className="flex items-center justify-between py-1.5 border-b border-[#f0f0f0]">
            <span className="text-[#777777] font-medium">Registrar</span>
            <span className="text-[#111111] font-bold">{whois?.registrar || 'N/A'}</span>
          </div>

          <div className="flex items-center justify-between py-1.5 border-b border-[#f0f0f0]">
            <span className="text-[#777777] font-medium">Domain Age</span>
            <span className="text-[#111111] font-mono font-bold">{whois?.domainAge || 'N/A'}</span>
          </div>

          <div className="grid grid-cols-2 gap-4 py-1.5 border-b border-[#f0f0f0] font-mono text-[11px]">
            <div>
              <span className="text-[#777777] block font-medium">Created On:</span>
              <span className="text-[#111111] font-medium">{whois?.createdDate?.split('T')[0] || 'N/A'}</span>
            </div>
            <div>
              <span className="text-[#777777] block font-medium">Expires On:</span>
              <span className="text-[#111111] font-medium">{whois?.expiryDate?.split('T')[0] || 'N/A'}</span>
            </div>
          </div>

          <div>
            <span className="text-[#777777] font-mono block text-[11px] mb-2 font-medium">Domain Status Flags:</span>
            <div className="flex flex-wrap gap-1.5">
              {whois?.status?.map((st, i) => (
                <span key={i} className="px-2.5 py-0.5 rounded-full border border-[#e5e5e5] bg-[#fafafa] text-[#555555] font-mono text-[10px]">
                  {st}
                </span>
              ))}
            </div>
          </div>

          <div>
            <span className="text-[#777777] font-mono block text-[11px] mb-2 font-medium">Delegated Nameservers:</span>
            <div className="space-y-1 font-mono text-[11px] text-[#444444]">
              {whois?.nameservers?.map((ns, idx) => (
                <div key={idx} className="flex items-center space-x-2">
                  <span className="w-1.5 h-1.5 rounded-full bg-[#111111]" />
                  <span>{ns}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Website & Technology Profile (SRS 5.2) */}
      <div className="p-8 rounded-2xl bg-white border border-[#e5e5e5] hover:border-[#111111] transition-all space-y-5">
        <div className="flex items-center space-x-3 pb-4 border-b border-[#f0f0f0]">
          <div className="p-2 rounded-xl border border-[#e5e5e5] bg-[#fafafa] text-[#111111]">
            <Server className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-base font-bold text-[#111111]">Target Infrastructure & Tech Stack</h3>
            <p className="text-xs text-[#777777] font-medium">Resolved IP, geo-location, server banner, & frameworks (SRS 5.2)</p>
          </div>
        </div>

        <div className="space-y-3.5 text-xs">
          <div className="flex items-center justify-between py-1.5 border-b border-[#f0f0f0]">
            <span className="text-[#777777] font-medium">Resolved IP Address</span>
            <span className="text-[#111111] font-mono font-bold">{ip || 'Not available'}</span>
          </div>

          <div className="flex items-center justify-between py-1.5 border-b border-[#f0f0f0]">
            <span className="text-[#777777] font-medium">Hosting Provider</span>
            <span className="text-[#111111] font-bold">{hosting?.provider || 'Not available'}</span>
          </div>

          <div className="flex items-center justify-between py-1.5 border-b border-[#f0f0f0]">
            <span className="text-[#777777] font-medium">Autonomous System (ASN)</span>
            <span className="text-[#555555] font-mono text-[11px]">{hosting?.asn || 'Not available'}</span>
          </div>

          <div className="flex items-center justify-between py-1.5 border-b border-[#f0f0f0]">
            <span className="text-[#777777] font-medium">Server Banner Token</span>
            <span className="text-[#111111] font-mono text-[11px] font-bold">{hosting?.serverBanner || 'Not available'}</span>
          </div>

          <div>
            <span className="text-[#777777] font-mono block text-[11px] mb-2.5 flex items-center space-x-1 font-medium">
              <Cpu className="w-3.5 h-3.5 text-[#111111]" />
              <span>Passively Detected Technologies:</span>
            </span>
            <div className="flex flex-wrap gap-2">
              {hosting?.technologies?.map((tech, idx) => (
                <span
                  key={idx}
                  className="px-3.5 py-1 rounded-full text-xs font-mono font-medium border border-[#e5e5e5] bg-white text-[#111111] hover:border-[#111111] transition-colors"
                >
                  {tech}
                </span>
              ))}
            </div>
          </div>
        </div>
      </div>

    </div>
  );
}
