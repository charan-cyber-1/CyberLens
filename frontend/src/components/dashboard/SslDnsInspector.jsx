import React, { useState } from 'react';
import { 
  Lock, 
  Network, 
  Key, 
  Search
} from 'lucide-react';

export default function SslDnsInspector({ ssl, dns, domain }) {
  const [activeSubTab, setActiveSubTab] = useState('ssl');
  const [dnsSearch, setDnsSearch] = useState('');

  if (!ssl && !dns) return null;

  const filteredDnsRecords = (dns?.records || []).filter(rec => 
    rec.type.toLowerCase().includes(dnsSearch.toLowerCase()) ||
    rec.value.toLowerCase().includes(dnsSearch.toLowerCase()) ||
    (rec.note && rec.note.toLowerCase().includes(dnsSearch.toLowerCase()))
  );

  return (
    <div className="space-y-6">
      
      {/* Tab Switcher Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 p-6 rounded-2xl bg-white border border-[#e5e5e5]">
        <div className="flex items-center space-x-3">
          <div className="p-2.5 rounded-xl border border-[#e5e5e5] bg-[#fafafa] text-[#111111]">
            {activeSubTab === 'ssl' ? <Lock className="w-5 h-5" /> : <Network className="w-5 h-5" />}
          </div>
          <div>
            <h3 className="text-base font-bold text-[#111111]">
              {activeSubTab === 'ssl' ? 'SSL / TLS Encryption Inspector' : 'DNS Record Enumeration'}
            </h3>
            <p className="text-xs text-[#777777] font-medium">
              {activeSubTab === 'ssl' 
                ? 'Certificate issuer, validity window & protocol cipher audit (SRS 5.4)' 
                : 'Passively queried A, AAAA, MX, NS, TXT, and SOA records (SRS 5.5)'}
            </p>
          </div>
        </div>

        <div className="flex rounded-full border border-[#e5e5e5] p-1 bg-[#fafafa] text-xs font-mono">
          <button
            onClick={() => setActiveSubTab('ssl')}
            className={`flex items-center space-x-2 px-4 py-1.5 rounded-full font-bold transition-all cursor-pointer ${
              activeSubTab === 'ssl' 
                ? 'border-[1.5px] border-[#111111] bg-white text-[#111111] shadow-sm' 
                : 'text-[#777777] hover:text-[#111111] border-[1.5px] border-transparent'
            }`}
          >
            <Lock className="w-3.5 h-3.5" />
            <span>SSL/TLS Analysis</span>
          </button>
          <button
            onClick={() => setActiveSubTab('dns')}
            className={`flex items-center space-x-2 px-4 py-1.5 rounded-full font-bold transition-all cursor-pointer ${
              activeSubTab === 'dns' 
                ? 'border-[1.5px] border-[#111111] bg-white text-[#111111] shadow-sm' 
                : 'text-[#777777] hover:text-[#111111] border-[1.5px] border-transparent'
            }`}
          >
            <Network className="w-3.5 h-3.5" />
            <span>DNS Records ({dns?.records?.length || 0})</span>
          </button>
        </div>
      </div>

      {/* SSL / TLS Tab Content */}
      {activeSubTab === 'ssl' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          
          {/* Certificate Summary Card */}
          <div className="lg:col-span-1 p-6 rounded-2xl bg-white border border-[#e5e5e5] hover:border-[#111111] transition-all flex flex-col justify-between space-y-6">
            <div>
              <span className="text-xs font-mono text-[#777777] uppercase tracking-wider block mb-3 font-semibold">
                Overall SSL Grade
              </span>
              <div className="flex items-center space-x-4">
                <div className="w-16 h-16 rounded-2xl flex items-center justify-center font-sans text-3xl font-black border border-[#111111] text-[#111111] bg-white">
                  {ssl?.grade || 'N/A'}
                </div>
                <div>
                  <h4 className="text-sm font-bold text-[#111111]">
                    {ssl?.isExpired ? 'Certificate Expired' : ssl?.valid === false ? 'Certificate Invalid' : ssl?.valid === true ? 'Certificate Valid' : 'Certificate Status Unknown'}
                  </h4>
                  <p className="text-xs text-[#777777] font-mono mt-0.5 font-medium">
                    {ssl?.daysRemaining != null ? (ssl.daysRemaining >= 0 ? `${ssl.daysRemaining} days remaining` : 'Expired') : 'Expiry unavailable'}
                  </p>
                </div>
              </div>
            </div>

            <div className="space-y-3 pt-4 border-t border-[#f0f0f0] text-xs">
              <div>
                <span className="text-[#777777] font-mono block text-[11px] font-medium">Issuer CA:</span>
                <span className="text-[#111111] font-semibold">{ssl?.issuer}</span>
              </div>
              <div>
                <span className="text-[#777777] font-mono block text-[11px] font-medium">Subject Common Name:</span>
                <span className="text-[#111111] font-mono">{ssl?.subject}</span>
              </div>
              <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
                <div>
                  <span className="text-[#777777] block font-medium">Valid From:</span>
                  <span className="text-[#111111]">{ssl?.validFrom}</span>
                </div>
                <div>
                  <span className="text-[#777777] block font-medium">Valid Until:</span>
                  <span className="text-[#111111]">{ssl?.validTo}</span>
                </div>
              </div>
            </div>
          </div>

          {/* TLS observations returned by the backend */}
          <div className="lg:col-span-2 rounded-2xl border border-[#e5e5e5] bg-white p-6 space-y-5">
            <div>
              <h4 className="text-sm font-bold text-[#111111] mb-2 flex items-center gap-2"><Lock className="w-4 h-4" /> Negotiated TLS protocol</h4>
              <p className="rounded-xl border border-[#e5e5e5] bg-[#fafafa] p-4 font-mono text-sm font-bold text-[#111]">{ssl?.protocol || 'Not available'}</p>
              <p className="mt-2 text-[11px] text-[#888]">This is the protocol negotiated for the inspected connection; it is not a full supported-protocol or cipher-suite enumeration.</p>
            </div>
            <div className="border-t border-[#eee] pt-4">
              <h4 className="text-sm font-bold text-[#111] mb-2">Certificate observations</h4>
              {ssl?.issues?.length ? <ul className="list-disc space-y-1 pl-5 text-xs text-[#555]">{ssl.issues.map((issue, index) => <li key={index}>{issue}</li>)}</ul> : <p className="text-xs text-[#777]">No additional certificate issues were reported by the TLS analyzer.</p>}
            </div>
          </div>

        </div>
      )}

      {/* DNS Records Tab Content */}
      {activeSubTab === 'dns' && (
        <div className="space-y-4">
          
          {/* DNS Compliance Status Chips */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="p-4 rounded-xl bg-white border border-[#e5e5e5] flex items-center justify-between">
              <div>
                <span className="text-xs font-mono text-[#777777] block font-medium">SPF Record</span>
                <span className="text-sm font-bold text-[#111111]">{dns?.spfStatus}</span>
              </div>
              <span className="w-2 h-2 rounded-full bg-[#999]" />
            </div>

            <div className="p-4 rounded-xl bg-white border border-[#e5e5e5] flex items-center justify-between">
              <div>
                <span className="text-xs font-mono text-[#777777] block font-medium">DMARC Record</span>
                <span className="text-sm font-bold text-[#111111]">{dns?.dmarcStatus}</span>
              </div>
              <span className="w-2 h-2 rounded-full bg-[#999]" />
            </div>

            <div className="p-4 rounded-xl bg-white border border-[#e5e5e5] flex items-center justify-between">
              <div>
                <span className="text-xs font-mono text-[#777777] block font-medium">DNSSEC</span>
                <span className="text-sm font-bold text-[#111111]">{dns?.dnssecStatus}</span>
              </div>
              <span className="w-2 h-2 rounded-full bg-[#111111]" />
            </div>
          </div>

          {/* Search DNS */}
          <div className="relative">
            <Search className="w-4 h-4 text-[#999999] absolute left-4 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={dnsSearch}
              onChange={(e) => setDnsSearch(e.target.value)}
              placeholder="Search DNS records by type (A, MX, TXT...) or value..."
              className="w-full bg-white border border-[#e5e5e5] rounded-full pl-10 pr-4 py-2.5 text-xs font-mono text-[#111111] placeholder:text-[#999999] focus:outline-none focus:border-[#111111]"
            />
          </div>

          {/* DNS Records Table */}
          <div className="rounded-2xl bg-white border border-[#e5e5e5] overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-[#fafafa] border-b border-[#e5e5e5] text-[#777777] uppercase tracking-wider text-[11px] font-bold">
                  <tr>
                    <th className="px-5 py-3.5">Type</th>
                    <th className="px-5 py-3.5">Record Value</th>
                    <th className="px-5 py-3.5">TTL</th>
                    <th className="px-5 py-3.5">Note</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#f0f0f0] text-[#333333]">
                  {filteredDnsRecords.map((rec, idx) => (
                    <tr key={idx} className="hover:bg-[#fafafa] transition-colors">
                      <td className="px-5 py-3.5">
                        <span className="px-2 py-0.5 rounded-full border border-[#111111] text-[#111111] bg-white font-bold text-[11px]">
                          {rec.type}
                        </span>
                      </td>
                      <td className="px-5 py-3.5 text-[#111111] break-all select-all font-medium">
                        {rec.value}
                      </td>
                      <td className="px-5 py-3.5 text-[#777777]">
                        {rec.ttl != null ? `${rec.ttl}s` : "—"}
                      </td>
                      <td className="px-5 py-3.5 text-[#777777] text-[11px]">
                        {rec.note || 'Host resolution'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
          {Object.keys(dns?.lookupErrors || {}).length > 0 && (
            <div className="rounded-xl border border-amber-200 bg-amber-50 p-4 text-xs text-amber-900">
              <strong>DNS lookup warnings</strong>
              <ul className="mt-2 list-disc space-y-1 pl-5">
                {Object.entries(dns.lookupErrors).map(([type, message]) => <li key={type}>{type}: {message}</li>)}
              </ul>
            </div>
          )}

        </div>
      )}

    </div>
  );
}
