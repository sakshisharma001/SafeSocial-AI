import { useState } from 'react';
import { Eye, Link2, Lock, ShieldCheck } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import type { AuthResponse } from '../types/api';

interface AuthViewProps {
  onAuthenticated: (auth: AuthResponse) => void;
}

export function AuthView({ onAuthenticated }: AuthViewProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    if (!email.trim() || password.length < 8) {
      setError('Enter a valid email and a password of at least 8 characters.');
      return;
    }

    setLoading(true);
    try {
      const response =
        mode === 'login'
          ? await api.login(email.trim(), password)
          : await api.register(email.trim(), password);
      onAuthenticated(response);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to reach server. Please try again.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen bg-slate-50 flex flex-col lg:flex-row">
      {/* Left branding / value proposition */}
      <div className="lg:w-1/2 bg-slate-900 text-white px-8 py-12 lg:px-16 lg:py-20 flex flex-col justify-between">
        <div>
          <div className="inline-flex items-center gap-2.5 text-emerald-400 font-semibold text-lg">
            <ShieldCheck className="w-7 h-7" />
            <span>SafeSocial AI</span>
          </div>
          <h1 className="mt-10 text-3xl lg:text-4xl font-bold tracking-tight leading-tight">
            Check suspicious messages, job offers, and links before you trust them.
          </h1>
          <p className="mt-4 text-slate-300 text-base leading-relaxed max-w-xl">
            Explainable digital safety built for everyday users. Every result clearly separates
            machine-learning predictions, transparent rule checks, and SSRF-safe URL analysis.
          </p>

          <div className="mt-10 space-y-5 max-w-lg">
            <FeatureRow
              icon={<Eye className="w-5 h-5 text-emerald-400" />}
              title="Explainable risk scores"
              desc="See clear Low, Medium, High, or Uncertain levels with concrete reasons and next steps."
            />
            <FeatureRow
              icon={<Link2 className="w-5 h-5 text-emerald-400" />}
              title="SSRF-safe URL inspection"
              desc="Detects Punycode, IDN homographs, and typosquatting lookalikes without blindly visiting links."
            />
            <FeatureRow
              icon={<Lock className="w-5 h-5 text-emerald-400" />}
              title="Privacy-first by design"
              desc="No social-media scraping or private message access. You submit only what you want checked."
            />
          </div>
        </div>

        <p className="mt-12 text-xs text-slate-400">
          SafeSocial AI • MVP • Always verify critical requests through official channels.
        </p>
      </div>

      {/* Right auth card */}
      <div className="flex-1 flex items-center justify-center px-6 py-12">
        <div className="w-full max-w-md bg-white border border-slate-200 rounded-2xl shadow-sm p-8">
          <div className="flex rounded-lg bg-slate-100 p-1 mb-6">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setError(null);
              }}
              className={`flex-1 py-2 text-sm font-medium rounded-md transition ${
                mode === 'login' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Sign in
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setError(null);
              }}
              className={`flex-1 py-2 text-sm font-medium rounded-md transition ${
                mode === 'register' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Create account
            </button>
          </div>

          <h2 className="text-xl font-semibold text-slate-900">
            {mode === 'login' ? 'Welcome back' : 'Get started'}
          </h2>
          <p className="mt-1 text-sm text-slate-500">
            {mode === 'login'
              ? 'Sign in to analyze content and view your history.'
              : 'Create a free account to save your analysis history.'}
          </p>

          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
            <div>
              <label htmlFor="email" className="block text-sm font-medium text-slate-700">
                Email address
              </label>
              <input
                id="email"
                type="email"
                required
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@example.com"
                className="mt-1.5 w-full rounded-lg border border-slate-300 px-3.5 py-2.5 text-sm focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
              />
            </div>

            <div>
              <label htmlFor="password" className="block text-sm font-medium text-slate-700">
                Password
              </label>
              <input
                id="password"
                type="password"
                required
                minLength={8}
                autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="At least 8 characters"
                className="mt-1.5 w-full rounded-lg border border-slate-300 px-3.5 py-2.5 text-sm focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
              />
            </div>

            {error && (
              <div className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-700" role="alert">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 disabled:opacity-60 transition"
            >
              {loading
                ? mode === 'login'
                  ? 'Signing in...'
                  : 'Creating account...'
                : mode === 'login'
                  ? 'Sign in'
                  : 'Create account'}
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}

function FeatureRow({ icon, title, desc }: { icon: React.ReactNode; title: string; desc: string }) {
  return (
    <div className="flex items-start gap-3.5">
      <div className="mt-0.5 flex-shrink-0">{icon}</div>
      <div>
        <h3 className="text-sm font-semibold text-white">{title}</h3>
        <p className="text-sm text-slate-400">{desc}</p>
      </div>
    </div>
  );
}
