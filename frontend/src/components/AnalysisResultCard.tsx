import { useEffect, useState } from 'react';
import { Bot, Check, Globe, ListChecks, MessageSquare, ShieldAlert } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import type { AnalysisDetailResponse, FeedbackLabel, FeedbackResponse, FindingSource } from '../types/api';
import { RiskBadge, SeverityPill } from './RiskBadge';

interface AnalysisResultCardProps {
  analysis: AnalysisDetailResponse;
}

const SOURCE_META: Record<FindingSource, { label: string; badgeClass: string; Icon: typeof Bot }> = {
  ML: {
    label: 'ML Model',
    badgeClass: 'bg-indigo-50 text-indigo-700 border-indigo-200',
    Icon: Bot,
  },
  RULE: {
    label: 'Rule Check',
    badgeClass: 'bg-slate-100 text-slate-700 border-slate-200',
    Icon: ShieldAlert,
  },
  URL_INTEL: {
    label: 'URL Intel',
    badgeClass: 'bg-sky-50 text-sky-700 border-sky-200',
    Icon: Globe,
  },
};

const FEEDBACK_OPTIONS: { value: FeedbackLabel; label: string }[] = [
  { value: 'HELPFUL', label: 'Helpful' },
  { value: 'FALSE_POSITIVE', label: 'False positive' },
  { value: 'MISSED_SCAM', label: 'Missed scam' },
];

export function AnalysisResultCard({ analysis }: AnalysisResultCardProps) {
  const [feedbackList, setFeedbackList] = useState<FeedbackResponse[]>([]);
  const [selectedLabel, setSelectedLabel] = useState<FeedbackLabel>('HELPFUL');
  const [notes, setNotes] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [feedbackMsg, setFeedbackMsg] = useState<string | null>(null);
  const [feedbackError, setFeedbackError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setFeedbackMsg(null);
    setFeedbackError(null);
    setNotes('');
    api
      .getFeedback(analysis.id)
      .then((list) => {
        if (active) setFeedbackList(list);
      })
      .catch(() => {
        if (active) setFeedbackList([]);
      });
    return () => {
      active = false;
    };
  }, [analysis.id]);

  async function handleFeedbackSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setFeedbackMsg(null);
    setFeedbackError(null);
    try {
      const created = await api.submitFeedback(analysis.id, {
        label: selectedLabel,
        notes: notes.trim() || undefined,
      });
      setFeedbackList((prev) => [created, ...prev]);
      setNotes('');
      setFeedbackMsg('Thanks — your feedback has been saved.');
    } catch (err) {
      setFeedbackError(err instanceof ApiError ? err.message : 'Could not submit feedback.');
    } finally {
      setSubmitting(false);
    }
  }

  const scorePct = Math.round(analysis.riskScore * 100);
  const barColor =
    analysis.riskLevel === 'HIGH'
      ? 'bg-red-500'
      : analysis.riskLevel === 'MEDIUM'
        ? 'bg-amber-500'
        : analysis.riskLevel === 'LOW'
          ? 'bg-emerald-500'
          : 'bg-slate-400';

  return (
    <div className="bg-white border border-slate-200 rounded-2xl shadow-sm overflow-hidden">
      {/* Header */}
      <div className="p-6 border-b border-slate-100 flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5 flex-wrap">
            <RiskBadge level={analysis.riskLevel} />
            <span className="text-xs font-medium px-2.5 py-1 rounded-full bg-slate-100 text-slate-600">
              {analysis.inputType}
            </span>
            <span className="text-xs text-slate-500">
              Model: <code className="font-mono text-slate-700">{analysis.modelVersion}</code>
            </span>
          </div>
          <p className="mt-3 text-sm text-slate-600 break-words max-w-2xl">
            <span className="font-medium text-slate-800">Submitted:</span> {analysis.contentPreview}
          </p>
        </div>

        <div className="min-w-[140px] text-right">
          <div className="text-xs uppercase tracking-wide font-semibold text-slate-500">Risk Score</div>
          <div className="text-3xl font-bold text-slate-900">{analysis.riskScore.toFixed(2)}</div>
          <div className="mt-1.5 h-2 w-full bg-slate-100 rounded-full overflow-hidden">
            <div className={`h-full ${barColor} transition-all`} style={{ width: `${scorePct}%` }} />
          </div>
        </div>
      </div>

      {/* Findings */}
      <div className="p-6 border-b border-slate-100">
        <h3 className="text-sm font-semibold text-slate-900 mb-3">
          Findings ({analysis.findings.length})
        </h3>
        {analysis.findings.length === 0 ? (
          <p className="text-sm text-slate-500">
            No suspicious ML, rule, or URL indicators were triggered for this submission.
          </p>
        ) : (
          <div className="space-y-3">
            {analysis.findings.map((finding, idx) => {
              const meta = SOURCE_META[finding.source];
              const SourceIcon = meta.Icon;
              return (
                <div
                  key={`${finding.indicator}-${idx}`}
                  className="rounded-xl border border-slate-200 bg-slate-50/70 p-4"
                >
                  <div className="flex flex-wrap items-center gap-2 mb-1.5">
                    <span
                      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full border text-xs font-medium ${meta.badgeClass}`}
                    >
                      <SourceIcon className="w-3.5 h-3.5" />
                      {meta.label}
                    </span>
                    <SeverityPill severity={finding.severity} />
                    <code className="text-xs font-mono text-slate-700">{finding.indicator}</code>
                  </div>
                  <p className="text-sm text-slate-700 leading-relaxed">{finding.explanation}</p>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Recommended Actions */}
      <div className="p-6 border-b border-slate-100 bg-slate-50/40">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 mb-2.5">
          <ListChecks className="w-4 h-4 text-emerald-600" />
          Recommended next steps
        </div>
        <ul className="space-y-1.5 text-sm text-slate-700 list-disc pl-5">
          {analysis.recommendedActions.map((action, idx) => (
            <li key={idx}>{action}</li>
          ))}
        </ul>
      </div>

      {/* Feedback */}
      <div className="p-6">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 mb-3">
          <MessageSquare className="w-4 h-4 text-slate-600" />
          Was this assessment accurate?
        </div>

        <form onSubmit={handleFeedbackSubmit} className="space-y-3">
          <div className="flex flex-wrap gap-2">
            {FEEDBACK_OPTIONS.map((opt) => (
              <button
                key={opt.value}
                type="button"
                onClick={() => setSelectedLabel(opt.value)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition ${
                  selectedLabel === opt.value
                    ? 'bg-slate-900 text-white border-slate-900'
                    : 'bg-white text-slate-700 border-slate-300 hover:border-slate-400'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <div className="flex flex-col sm:flex-row gap-2.5">
            <input
              type="text"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              maxLength={1000}
              placeholder="Optional note (e.g., why you think this was safe or a scam)"
              className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
            />
            <button
              type="submit"
              disabled={submitting}
              className="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-700 disabled:opacity-60 transition"
            >
              {submitting ? 'Saving...' : 'Submit feedback'}
            </button>
          </div>

          {feedbackMsg && (
            <p className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700">
              <Check className="w-3.5 h-3.5" />
              {feedbackMsg}
            </p>
          )}
          {feedbackError && <p className="text-xs font-medium text-red-600">{feedbackError}</p>}
        </form>

        {feedbackList.length > 0 && (
          <div className="mt-4 pt-3 border-t border-slate-100 space-y-1.5">
            <div className="text-xs font-medium text-slate-500">Previous feedback</div>
            {feedbackList.map((fb) => (
              <div key={fb.id} className="text-xs text-slate-600 flex flex-wrap gap-2">
                <span className="font-semibold text-slate-800">{fb.label}</span>
                {fb.notes && <span>— {fb.notes}</span>}
                <span className="text-slate-400">({new Date(fb.createdAt).toLocaleString()})</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
