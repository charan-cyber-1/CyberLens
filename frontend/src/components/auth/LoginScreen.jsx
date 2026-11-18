import React, { useState } from 'react';
import { ShieldCheck, LockKeyhole, Loader2, AlertCircle } from 'lucide-react';
import { useScan } from '../../context/ScanContext';

export default function LoginScreen() {
  const { signIn, authError } = useScan();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);

  const submit = async event => {
    event.preventDefault();
    setLoading(true);
    await signIn(username.trim(), password);
    setLoading(false);
  };

  return (
    <main className="min-h-screen flex items-center justify-center px-4 py-12 bg-[#f8f9fb]">
      <div className="w-full max-w-md bg-white border border-[#e5e5e5] rounded-3xl p-8 shadow-sm">
        <div className="w-12 h-12 rounded-2xl bg-[#111111] text-white flex items-center justify-center mb-6">
          <ShieldCheck className="w-6 h-6" />
        </div>
        <p className="text-xs uppercase tracking-[0.2em] font-bold text-[#777]">Secure workspace</p>
        <h1 className="text-3xl font-black tracking-tight mt-2">CyberLens</h1>
        <p className="text-sm text-[#777] mt-2">Sign in with your CyberLens operator account to access scans and reports.</p>
        <form onSubmit={submit} className="mt-8 space-y-4">
          <label className="block text-xs font-semibold text-[#444]">
            Username or email
            <input value={username} onChange={e => setUsername(e.target.value)} autoComplete="username" required
              className="mt-2 w-full rounded-xl border border-[#ddd] px-4 py-3 text-sm outline-none focus:border-[#111]"
              placeholder="Enter your username" />
          </label>
          <label className="block text-xs font-semibold text-[#444]">
            Password
            <div className="relative mt-2">
              <LockKeyhole className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-[#999]" />
              <input type="password" value={password} onChange={e => setPassword(e.target.value)} autoComplete="current-password" required
                className="w-full rounded-xl border border-[#ddd] pl-10 pr-4 py-3 text-sm outline-none focus:border-[#111]"
                placeholder="Enter your password" />
            </div>
          </label>
          {authError && <div className="flex items-start gap-2 rounded-xl bg-red-50 border border-red-100 p-3 text-xs text-red-700"><AlertCircle className="w-4 h-4 shrink-0" />{authError}</div>}
          <button disabled={loading || !username || !password} className="w-full rounded-xl bg-[#111] text-white py-3 text-sm font-bold hover:bg-[#333] disabled:opacity-50 flex items-center justify-center gap-2">
            {loading && <Loader2 className="w-4 h-4 animate-spin" />}
            {loading ? 'Signing in…' : 'Sign in'}
          </button>
        </form>
        <p className="mt-6 text-[11px] text-[#999] leading-relaxed">Accounts are provisioned by the project administrator. There is no public registration endpoint.</p>
      </div>
    </main>
  );
}
