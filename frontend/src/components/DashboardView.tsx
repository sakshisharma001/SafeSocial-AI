import { useCallback, useEffect, useMemo, useState } from 'react';
import { History, Link2, Loader2, LogOut, Search, ShieldCheck } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import type { AnalysisDetailResponse, AnalysisSummaryResponse, UserProfile } from '../types/api';
import { AnalysisResultCard } from './AnalysisResultCard';
import { RiskBadge } from './RiskBadge';

interface DashboardViewProps {
  user: UserProfile;
  onLogout: () => void;
}

const SAMPLE_PRESETS = [
  {
    label: 'Fake Job Scam',
    text: 'Congratulations! Direct selection for remote internship with no interview. Earn Rs 5000 per day. Pay Rs 1499 registration fee via Telegram within 2 hours.',
    url: 'https://paypa1-job.xyz/fee',
  },
  {
    label: 'Legitimate Interview',
    text: 'Hi, your technical interview for the Software Engineer Intern role is scheduled for Thursday at 3 PM via Google Meet.',
    url: '',
  },
];

export function DashboardView({ user, onLogout }: DashboardViewProps) {
  const [text, setText] = useState('');
  const [url, setUrl] = useState('');
  const [analyzing, setAnalyzing] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const [history, setHistory] = useState<AnalysisSummaryResponse[]>([]);
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState<string | null>(null);

  const [selected, setSelected] = useState<AnalysisDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const loadHistory = useCallback(async () => {
    setHistoryLoading(true);
    setHistoryError(null);
    try {
      const items = await api.getHistory();
      setHistory(items);
    } catch (err) {
      setHistoryError(err instanceof ApiError ? err.message : 'Unable to load history.');
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  const stats = useMemo(() => {
    const high = history.filter((h) => h.riskLevel === 'HIGH').length;
    const medium = history.filter((h) => h.riskLevel === 'MEDIUM').length;
    const low = history.filter((h) => h.riskLevel === 'LOW').length;
    return { total: history.length, high, medium, low };
  }, [history]);

  async function handleAnalyze(e: React.FormEvent) {
    e.preventDefault();
    setFormError(null);

    const trimmedText = text.trim();
    const trimmedUrl = url.trim();
    if (!trimmedText && !trimmedUrl) {
      setFormError('Paste a message, a URL, or both before running analysis.');
      return;
    }

    setAnalyzing(true);
    try {
      const result = await api.createAnalysis({
        text: trimmedText || undefined,
        url: trimmedUrl || undefined,
      });
      setSelected(result);
      await loadHistory();
    } catch (err) {
      setFormError(err instanceof ApiError ? err.message : 'Analysis failed. Please check that backend services are running.');
    } finally {
      setAnalyzing(false);
    }
  }

  async function handleSelectHistory(id: string) {
    setDetailLoading(true);
    setFormError(null);
    try {
      const detail = await api.getAnalysisById(id);
      setSelected(detail);
    } catch (err) {
      setFormError(err instanceof ApiError ? err.message : 'Could not load analysis detail.');
    } finally {
      setDetailLoading(false);
    }
  }

  return (
    <div className="min-h-screen bg-slate-50">
      {/* Top Navbar */}
      <header className="sticky top-0 z-10 bg-white border-b border-slate-200">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between">
          <div className="flex items-center gap-2.5 text-slate-900 font-semibold">
            <ShieldCheck className="w-6 h-6 text-emerald-600" />
            <span>SafeSocial AI</span>
          </div>

          <div className="flex items-center gap-4">
            <span className="hidden sm:inline text-sm text-slate-600">{user.email}</span>
            <button
              type="button"
              onClick={onLogout}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50 transition"
            >
              <LogOut className="w-4 h-4" />
              Sign out
            </button>
          </div>
        </div>
      </header>

      <main className="max-w-6xl mx-auto px-4 sm:px-6 py-8 space-y-8">
        {/* Summary Stats */}
        <section className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <StatCard label="Total Checks" value={stats.total} accent="text-slate-900" />
          <StatCard label="High Risk" value={stats.high} accent="text-red-600" />
          <StatCard label="Medium Risk" value={stats.medium} accent="text-amber-600" />
          <StatCard label="Low Risk" value={stats.low} accent="text-emerald-600" />
        </section>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 items-start">
          {/* Left 2 columns: Form + Active Result */}
          <div className="lg:col-span-2 space-y-6">
            <section className="bg-white border border-slate-200 rounded-2xl shadow-sm p-6">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
                <div>
                  <h2 className="text-lg font-semibold text-slate-900">Analyze a message or link</h2>
                  <p className="text-sm text-slate-500">
                    Submit suspicious text, a recruitment offer, or a URL for explainable risk analysis.
                  </p>
                </div>
                <div className="flex gap-2">
                  {SAMPLE_PRESETS.map((preset) => (
                    <button
                      key={preset.label}
                      type="button"
                      onClick={() => {
                        setText(preset.text);
                        setUrl(preset.url);
                        setFormError(null);
                      }}
                      className="text-xs font-medium px-2.5 py-1 rounded-md border border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 transition"
                    >
                      Try: {preset.label}
                    </button>
                  ))}
                </div>
              </div>

              <form onSubmit={handleAnalyze} className="space-y-4">
                <div>
                  <label htmlFor="analysis-text" className="block text-sm font-medium text-slate-700">
                    Message or job offer text
                  </label>
                  <textarea
                    id="analysis-text"
                    rows={4}
                    maxLength={5000}
                    value={text}
                    onChange={(e) => setText(e.target.value)}
                    placeholder="Paste the message, email, or recruitment offer here..."
                    className="mt-1.5 w-full rounded-lg border border-slate-300 px-3.5 py-2.5 text-sm focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                  />
                  <div className="mt-1 text-right text-xs text-slate-400">{text.length} / 5000</div>
                </div>

                <div>
                  <label htmlFor="analysis-url" className="flex items-center gap-1.5 text-sm font-medium text-slate-700">
                    <Link2 className="w-4 h-4 text-slate-500" />
                    Suspicious URL (optional)
                  </label>
                  <input
                    id="analysis-url"
                    type="text"
                    maxLength={2048}
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                    placeholder="https://example.com/verify"
                    className="mt-1.5 w-full rounded-lg border border-slate-300 px-3.5 py-2.5 text-sm focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                  />
                </div>

                {formError && (
                  <div className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-700" role="alert">
                    {formError}
                  </div>
                )}

                <div className="flex items-center justify-end gap-3">
                  <button
                    type="button"
                    onClick={() => {
                      setText('');
                      setUrl('');
                      setFormError(null);
                    }}
                    className="rounded-lg border border-slate-300 px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 transition"
                  >
                    Clear
                  </button>
                  <button
                    type="submit"
                    disabled={analyzing}
                    className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-5 py-2 text-sm font-semibold text-white hover:bg-slate-800 disabled:opacity-60 transition"
                  >
                    {analyzing ? (
                      <>
                        <Loader2 className="w-4 h-4 animate-spin" />
                        Analyzing...
                      </>
                    ) : (
                      <>
                        <Search className="w-4 h-4" />
                        Analyze now
                      </>
                    )}
                  </button>
                </div>
              </form>
            </section>

            {detailLoading && (
              <div className="bg-white border border-slate-200 rounded-2xl p-8 flex items-center justify-center gap-2 text-sm text-slate-500">
                <Loader2 className="w-4 h-4 animate-spin" />
                Loading analysis details...
              </div>
            )}

            {!detailLoading && selected && <AnalysisResultCard analysis={selected} />}
          </div>

          {/* Right column: Analysis History */}
          <aside className="bg-white border border-slate-200 rounded-2xl shadow-sm overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-100 flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <History className="w-4 h-4 text-slate-600" />
                Recent History
              </div>
              <span className="text-xs text-slate-500">{history.length} saved</span>
            </div>

            {historyLoading ? (
              <div className="p-6 text-center text-sm text-slate-500">Loading history...</div>
            ) : historyError ? (
              <div className="p-6 text-sm text-red-600">{historyError}</div>
            ) : history.length === 0 ? (
              <div className="p-6 text-center text-sm text-slate-500">
                No analyses yet. Submit your first message or URL to get started.
              </div>
            ) : (
              <ul className="divide-y divide-slate-100 max-h-[600px] overflow-y-auto">
                {history.map((item) => {
                  const isActive = selected?.id === item.id;
                  return (
                    <li key={item.id}>
                      <button
                        type="button"
                        onClick={() => void handleSelectHistory(item.id)}
                        className={`w-full text-left px-5 py-3.5 hover:bg-slate-50 transition ${
                          isActive ? 'bg-slate-50 border-l-2 border-slate-900' : ''
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 mb-1">
                          <RiskBadge level={item.riskLevel} size="sm" />
                          <span className="text-[11px] text-slate-400">
                            {new Date(item.createdAt).toLocaleDateString()}
                          </span>
                        </div>
                        <p className="text-xs text-slate-700 line-clamp-2">{item.contentPreview}</p>
                        <div className="mt-1 flex items-center gap-2 text-[11px] text-slate-400">
                          <span>{item.inputType}</span>
                          <span>•</span>
                          <span>Score {item.riskScore.toFixed(2)}</span>
                        </div>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </aside>
        </div>
      </main>
    </div>
  );
}

function StatCard({ label, value, accent }: { label: string; value: number; accent: string }) {
  return (
    <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm">
      <div className="text-xs font-medium text-slate-500">{label}</div>
      <div className={`mt-1 text-2xl font-bold ${accent}`}>{value}</div>
    </div>
  );
}
