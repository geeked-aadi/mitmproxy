import React, { useState } from 'react';
import { ShieldCheck, ShieldAlert, Info, HelpCircle, CheckCircle2, XCircle } from 'lucide-react';
import { TrustScoreResponse } from '../../types/api';

interface TrustScoreWidgetProps {
  trustScore: TrustScoreResponse | null | undefined;
}

export const TrustScoreWidget: React.FC<TrustScoreWidgetProps> = ({ trustScore }) => {
  const [showBreakdown, setShowBreakdown] = useState<boolean>(false);

  if (!trustScore) {
    return null;
  }

  const overall_score = trustScore.overall_score ?? 0;
  const rating = trustScore.rating || 'MEDIUM_TRUST';
  const breakdown = trustScore.breakdown;
  const explanation = trustScore.explanation || 'Composite verification across detection, compliance, and zero-leakage.';

  const getScoreColor = (score: number) => {
    if (score >= 85) return 'text-emerald-700 bg-emerald-50 border-emerald-200';
    if (score >= 70) return 'text-blue-700 bg-blue-50 border-blue-200';
    if (score >= 50) return 'text-amber-700 bg-amber-50 border-amber-200';
    return 'text-rose-700 bg-rose-50 border-rose-200';
  };

  const isFailed = overall_score === 0 || rating === 'CRITICAL_FAIL';

  return (
    <div className="bg-white rounded-xl border border-slate-200/80 shadow-sm p-5 space-y-4">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          {isFailed ? (
            <ShieldAlert className="w-5 h-5 text-rose-600" />
          ) : (
            <ShieldCheck className="w-5 h-5 text-emerald-600" />
          )}
          <h3 className="text-sm font-semibold text-slate-900">Explainable Trust Score</h3>
        </div>

        <button
          onClick={() => setShowBreakdown(!showBreakdown)}
          className="text-xs text-brand-600 hover:text-brand-700 font-medium flex items-center gap-1 transition-colors"
        >
          <HelpCircle className="w-3.5 h-3.5" />
          <span>{showBreakdown ? 'Hide Breakdown' : 'View Gates'}</span>
        </button>
      </div>

      <div className="flex items-center gap-4">
        <div className={`px-4 py-2.5 rounded-xl border flex items-baseline gap-1.5 font-bold ${getScoreColor(overall_score)}`}>
          <span className="text-2xl tracking-tight">{overall_score.toFixed(1)}</span>
          <span className="text-xs opacity-75">/ 100</span>
        </div>

        <div className="space-y-0.5">
          <span className="text-xs font-semibold text-slate-800 tracking-wide uppercase">
            {rating.replace(/_/g, ' ')}
          </span>
          <p className="text-xs text-slate-500 line-clamp-2">
            {explanation}
          </p>
        </div>
      </div>

      {/* Expandable Breakdown Drawer */}
      {showBreakdown && breakdown && (
        <div className="pt-3 border-t border-slate-100 space-y-3 animate-fade-in text-xs">
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
            {/* 1. Detection Confidence */}
            <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200/60">
              <span className="text-[11px] text-slate-500 block">Detection Conf.</span>
              <span className="font-semibold text-slate-800">
                {breakdown.detection_confidence != null
                  ? `${breakdown.detection_confidence.toFixed(1)}%`
                  : 'N/A (0 Entities)'}
              </span>
            </div>

            {/* 2. Policy Compliance */}
            <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200/60">
              <span className="text-[11px] text-slate-500 block">Policy Compliance</span>
              <span className={`font-semibold ${(breakdown.policy_compliance ?? 100) === 100 ? 'text-emerald-700' : 'text-rose-700'}`}>
                {(breakdown.policy_compliance ?? 100).toFixed(0)}%
              </span>
            </div>

            {/* 3. Sanitization Integrity */}
            <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200/60">
              <span className="text-[11px] text-slate-500 block">Sanitization</span>
              <span className="font-semibold text-slate-800">
                {(breakdown.sanitization_integrity ?? 100).toFixed(0)}%
              </span>
            </div>

            {/* 4. Multi-Layer Leakage */}
            <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200/60">
              <span className="text-[11px] text-slate-500 block">Zero Leakage</span>
              <span className={`font-semibold ${(breakdown.leakage_validation ?? 100) === 100 ? 'text-emerald-700' : 'text-rose-700'}`}>
                {(breakdown.leakage_validation ?? 100).toFixed(0)}%
              </span>
            </div>

            {/* 5. Schema Validity */}
            <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200/60">
              <span className="text-[11px] text-slate-500 block">Schema Validity</span>
              <span className={`font-semibold ${(breakdown.schema_validity ?? 100) === 100 ? 'text-emerald-700' : 'text-rose-700'}`}>
                {(breakdown.schema_validity ?? 100).toFixed(0)}%
              </span>
            </div>

            {/* 6. Completeness */}
            <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200/60">
              <span className="text-[11px] text-slate-500 block">Extraction Comp.</span>
              <span className="font-semibold text-slate-800">
                {(breakdown.extraction_completeness ?? 100).toFixed(0)}%
              </span>
            </div>
          </div>

          <p className="text-[11px] text-slate-400 italic">
            * Detection confidence reflects mean NER model probability. It is marked N/A when zero entities are detected and its weight is proportionally redistributed to verification gates.
          </p>
        </div>
      )}
    </div>
  );
};
