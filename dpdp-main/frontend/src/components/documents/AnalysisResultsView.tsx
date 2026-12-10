import React, { useState } from 'react';
import {
  FileText,
  AlertTriangle,
  CheckCircle,
  TrendingUp,
  DollarSign,
  User,
  ShieldCheck,
  Cpu,
  Layers,
  Sparkles,
  AlertOctagon,
  HelpCircle,
  ShieldAlert,
  Sliders,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  Briefcase,
  Wallet,
  Scale,
  ListChecks,
  AlertCircle,
  Info,
  Download,
  Lock,
} from 'lucide-react';
import { DocumentAnalysisResponse } from '../../types/api';
import { documentApi } from '../../services/api';
import { useToast } from '../../context/ToastContext';
import { PageWiseAnalysisViewer } from './PageWiseAnalysisViewer';
import { ModelEvaluationWidget } from './ModelEvaluationWidget';
import { ErrorBoundary } from '../ErrorBoundary';

interface AnalysisResultsViewProps {
  analysisResponse: DocumentAnalysisResponse;
  onOpenReview: () => void;
}

const getSeverityBadge = (severity: string) => {
  const upper = (severity || 'MEDIUM').toUpperCase();
  switch (upper) {
    case 'CRITICAL':
      return 'bg-rose-100 text-rose-800 border-rose-300';
    case 'HIGH':
      return 'bg-amber-100 text-amber-800 border-amber-300';
    case 'MEDIUM':
      return 'bg-yellow-100 text-yellow-800 border-yellow-300';
    case 'LOW':
      return 'bg-emerald-100 text-emerald-800 border-emerald-300';
    default:
      return 'bg-slate-100 text-slate-700 border-slate-300';
  }
};

const getTrustRatingBadge = (rating: string) => {
  switch (rating) {
    case 'VERIFIED_TRUST':
      return 'bg-emerald-50 text-emerald-700 border-emerald-200';
    case 'HIGH_TRUST':
      return 'bg-blue-50 text-blue-700 border-blue-200';
    case 'MEDIUM_TRUST':
      return 'bg-amber-50 text-amber-700 border-amber-200';
    case 'LOW_TRUST':
    case 'CRITICAL_FAIL':
      return 'bg-rose-50 text-rose-700 border-rose-200';
    default:
      return 'bg-slate-100 text-slate-700 border-slate-200';
  }
};

export const AnalysisResultsView: React.FC<AnalysisResultsViewProps> = ({
  analysisResponse,
  onOpenReview,
}) => {
  const { showToast } = useToast();
  const [showPromptPreview, setShowPromptPreview] = useState<boolean>(false);
  const [showTrustDetails, setShowTrustDetails] = useState<boolean>(true);
  const [isDownloadingPdf, setIsDownloadingPdf] = useState<boolean>(false);

  const {
    document_id,
    analysis,
    provider,
    model,
    purpose,
    status,
    review_status,
    diagnostic,
    policy_version_tag,
    applied_actions,
    trust_score,
    page_analyses,
    sanitized_prompt_preview,
  } = analysisResponse;

  const handleDownloadPdf = async () => {
    if (review_status !== 'APPROVED') {
      showToast(
        'PDF report can only be generated after the document analysis has been manually reviewed and APPROVED.',
        'error'
      );
      return;
    }
    setIsDownloadingPdf(true);
    try {
      const blob = await documentApi.downloadPdfReport(document_id);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `Document_${document_id.slice(0, 8)}_Analysis_Report.pdf`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
      showToast('Verified DPDP compliance PDF Report downloaded successfully.', 'success');
    } catch (err: any) {
      showToast(
        err.response?.data?.detail || 'Failed to generate PDF report.',
        'error'
      );
    } finally {
      setIsDownloadingPdf(false);
    }
  };

  // ---------------------------------------------------------------------------
  // Case A: Diagnostic Failure Card (Pipeline Error, Leakage Block, or Unconfigured LLM)
  // ---------------------------------------------------------------------------
  if (status !== 'COMPLETED' || diagnostic || !analysis) {
    const errorCode = diagnostic?.error_code || status;
    const stage = diagnostic?.pipeline_stage || diagnostic?.stage || 'GATEWAY_PIPELINE';
    const reason = diagnostic?.reason || diagnostic?.message || 'Privacy Gateway Processing Failed';
    const detail =
      diagnostic?.detail ||
      diagnostic?.message ||
      'An unexpected condition prevented completion of the LLM analysis.';
    const remediation =
      diagnostic?.remediation ||
      diagnostic?.recommended_action ||
      'Inspect platform logs and contact your security administrator.';

    return (
      <div className="bg-white rounded-xl border border-rose-200/90 shadow-sm overflow-hidden p-6 space-y-6 animate-fade-in">
        {/* Diagnostic Banner Header */}
        <div className="flex items-start gap-4 p-4 bg-rose-50/70 border border-rose-200 rounded-xl">
          <div className="w-10 h-10 rounded-lg bg-rose-100 border border-rose-200 flex items-center justify-center shrink-0 text-rose-700">
            <AlertOctagon className="w-5 h-5" />
          </div>
          <div className="flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs font-bold text-rose-800 uppercase px-2 py-0.5 rounded bg-rose-100 border border-rose-200">
                {errorCode}
              </span>
              <span className="text-xs text-rose-700 font-semibold">• Pipeline Stage: {stage}</span>
            </div>
            <h3 className="text-sm font-bold text-slate-900 mt-1">{reason}</h3>
            <p className="text-xs text-slate-700 mt-1 leading-relaxed font-sans">{detail}</p>
          </div>
        </div>

        {/* 3-Part Diagnostic Breakdown */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="p-4 bg-slate-50 rounded-xl border border-slate-200 space-y-1.5">
            <span className="font-bold text-slate-700 uppercase tracking-wider text-[11px] flex items-center gap-1.5">
              <AlertCircle className="w-3.5 h-3.5 text-rose-600" />
              1. What Happened
            </span>
            <p className="text-slate-600 leading-relaxed font-sans">{reason}</p>
          </div>

          <div className="p-4 bg-slate-50 rounded-xl border border-slate-200 space-y-1.5">
            <span className="font-bold text-slate-700 uppercase tracking-wider text-[11px] flex items-center gap-1.5">
              <Info className="w-3.5 h-3.5 text-amber-600" />
              2. Why It Occurred
            </span>
            <p className="text-slate-600 leading-relaxed font-sans">{detail}</p>
          </div>

          <div className="p-4 bg-slate-50 rounded-xl border border-slate-200 space-y-1.5">
            <span className="font-bold text-slate-700 uppercase tracking-wider text-[11px] flex items-center gap-1.5">
              <CheckCircle className="w-3.5 h-3.5 text-emerald-600" />
              3. Recommended Action
            </span>
            <p className="text-slate-800 font-medium leading-relaxed font-sans bg-white p-2.5 rounded border border-slate-200">
              {remediation}
            </p>
          </div>
        </div>

        {/* Technical Context Footer */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2 text-xs border-t border-slate-100 font-mono">
          <div className="p-3 bg-slate-50 rounded-lg border border-slate-100">
            <span className="text-slate-400 block text-[10px] uppercase font-sans">Target Purpose</span>
            <span className="font-semibold text-slate-800">{purpose}</span>
          </div>
          <div className="p-3 bg-slate-50 rounded-lg border border-slate-100">
            <span className="text-slate-400 block text-[10px] uppercase font-sans">Target Provider</span>
            <span className="font-semibold text-slate-800">
              {provider?.toUpperCase() || 'NOT_SELECTED'} ({model || 'N/A'})
            </span>
          </div>
          <div className="p-3 bg-slate-50 rounded-lg border border-slate-100">
            <span className="text-slate-400 block text-[10px] uppercase font-sans">Policy Snapshot</span>
            <span className="font-semibold text-slate-800">{policy_version_tag || '2026.11.1'}</span>
          </div>
        </div>
      </div>
    );
  }

  // ---------------------------------------------------------------------------
  // Case B: Completed Successful Analysis (7 Core Enterprise Cards)
  // ---------------------------------------------------------------------------
  const {
    business_information,
    financial_observations,
    risk_indicators,
    recommendations,
    key_findings,
    executive_summary,
  } = analysis;

  return (
    <div className="bg-white rounded-xl border border-slate-200/90 shadow-sm overflow-hidden space-y-6 p-6 animate-fade-in">
      {/* Top Header & Review Status Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-100">
        <div>
          <div className="flex flex-wrap items-center gap-2 mb-1">
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-semibold bg-brand-50 text-brand-700 border border-brand-200 font-mono">
              <Cpu className="w-3 h-3" />
              <span>
                {provider?.toUpperCase()} ({model})
              </span>
            </span>
            <span className="text-xs text-slate-400">•</span>
            <span className="text-xs font-semibold text-slate-700 font-mono">Purpose: {purpose}</span>
            {policy_version_tag && (
              <>
                <span className="text-xs text-slate-400">•</span>
                <span className="text-[11px] font-mono font-medium text-slate-500 bg-slate-100 px-1.5 py-0.5 rounded border border-slate-200">
                  Policy {policy_version_tag}
                </span>
              </>
            )}
          </div>
          <h3 className="text-base font-bold text-slate-900 flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-brand-600" />
            <span>Intelligent Document Analysis & Underwriting Findings</span>
          </h3>
        </div>

        <div className="flex items-center gap-3">
          <span
            className={`px-2.5 py-1 rounded-full text-xs font-semibold border ${
              review_status === 'APPROVED'
                ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                : review_status === 'REJECTED'
                ? 'bg-rose-50 text-rose-700 border-rose-200'
                : 'bg-amber-50 text-amber-700 border-amber-200'
            }`}
          >
            Review: {review_status || 'PENDING'}
          </span>

          <button
            onClick={onOpenReview}
            className="px-3.5 py-1.5 text-xs font-semibold text-white bg-brand-600 rounded-lg hover:bg-brand-700 transition-colors shadow-2xs"
          >
            Review & Compliance
          </button>

          {/* Generate PDF Report Button */}
          <button
            type="button"
            onClick={handleDownloadPdf}
            disabled={isDownloadingPdf || review_status !== 'APPROVED'}
            title={
              review_status === 'APPROVED'
                ? 'Generate verified DPDP-compliant executive PDF report'
                : 'Review & approve analysis first to enable PDF generation'
            }
            className={`px-3.5 py-1.5 text-xs font-semibold rounded-lg flex items-center gap-1.5 transition-all shadow-2xs ${
              review_status === 'APPROVED'
                ? 'bg-emerald-600 hover:bg-emerald-700 text-white cursor-pointer ring-1 ring-emerald-500'
                : 'bg-slate-100 text-slate-400 border border-slate-200 cursor-not-allowed opacity-75'
            }`}
          >
            {review_status === 'APPROVED' ? (
              <Download className={`w-3.5 h-3.5 ${isDownloadingPdf ? 'animate-bounce' : ''}`} />
            ) : (
              <Lock className="w-3.5 h-3.5 text-slate-400" />
            )}
            <span>{isDownloadingPdf ? 'Generating PDF...' : 'Download Analysis PDF'}</span>
          </button>
        </div>
      </div>

      {/* Applied Privacy Actions Matrix */}
      {applied_actions && Object.keys(applied_actions).length > 0 && (
        <div className="p-3.5 bg-slate-50/80 rounded-xl border border-slate-200/80">
          <div className="flex items-center justify-between mb-2">
            <span className="text-[11px] font-bold text-slate-500 uppercase tracking-wider flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
              Privacy Policy Actions Applied (DPDP Compliant Sanitization)
            </span>
            {trust_score && (
              <span className="text-[11px] font-bold text-slate-700">
                Trust Score:{' '}
                <span className="font-mono text-emerald-700">
                  {(trust_score.overall_score ?? 0).toFixed(1)}/100
                </span>
              </span>
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            {Object.entries(applied_actions).map(([ent, act]) => (
              <div
                key={ent}
                className="flex items-center gap-1.5 px-2 py-0.5 rounded text-xs bg-white border border-slate-200 shadow-2xs font-mono"
              >
                <span className="font-semibold text-slate-700">{ent}:</span>
                <span
                  className={`font-bold text-[10px] px-1 rounded ${
                    act === 'TOKENIZE'
                      ? 'bg-blue-50 text-blue-700'
                      : act === 'MASK'
                      ? 'bg-amber-50 text-amber-700'
                      : act === 'BLOCK'
                      ? 'bg-rose-50 text-rose-700'
                      : 'bg-emerald-50 text-emerald-700'
                  }`}
                >
                  {act}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ----------------------------------------------------------------------- */}
      {/* PAGE-BY-PAGE DOCUMENT ANALYSIS BREAKDOWN */}
      {/* ----------------------------------------------------------------------- */}
      {page_analyses && page_analyses.length > 0 && (
        <PageWiseAnalysisViewer pageAnalyses={page_analyses} />
      )}

      {/* ----------------------------------------------------------------------- */}
      {/* 1. EXECUTIVE SUMMARY CARD */}
      {/* ----------------------------------------------------------------------- */}
      <div className="p-5 bg-white rounded-xl border border-slate-200/90 shadow-sm space-y-2.5">
        <div className="flex items-center justify-between">
          <h4 className="text-xs font-bold text-slate-800 uppercase tracking-wider flex items-center gap-1.5">
            <FileText className="w-4 h-4 text-brand-600" />
            <span>A. Executive Summary</span>
          </h4>
          <span className="text-[10px] text-slate-400 bg-slate-100 px-2 py-0.5 rounded font-medium">
            AI Advisory Analysis
          </span>
        </div>
        <p className="text-xs text-slate-700 leading-relaxed font-sans">
          {executive_summary || analysis.analysis_summary}
        </p>
        <div className="pt-2 border-t border-slate-100 flex items-center gap-2 text-[11px] text-slate-400 italic">
          <Info className="w-3.5 h-3.5 text-slate-400 shrink-0" />
          <span>Observations are generated for decision-support and should be verified against source documentation.</span>
        </div>
      </div>

      {/* ----------------------------------------------------------------------- */}
      {/* 2. EXTRACTED BUSINESS INFORMATION CARD */}
      {/* ----------------------------------------------------------------------- */}
      <div className="p-5 bg-white rounded-xl border border-slate-200/90 shadow-sm space-y-3.5">
        <h4 className="text-xs font-bold text-slate-800 uppercase tracking-wider flex items-center gap-1.5">
          <TrendingUp className="w-4 h-4 text-brand-600" />
          <span>B. Extracted Business Information (Permitted Non-PII)</span>
        </h4>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {/* Customer Reference */}
          <div className="p-3.5 bg-slate-50/70 rounded-lg border border-slate-200">
            <span className="text-[11px] text-slate-400 block mb-1">Customer Reference</span>
            <span className="font-mono font-bold text-xs text-brand-700 bg-white px-2 py-0.5 rounded border border-brand-200 inline-block shadow-2xs">
              {business_information?.applicant_reference || '<ANONYMIZED_APPLICANT>'}
            </span>
          </div>

          {/* Loan Amount Requested */}
          <div className="p-3.5 bg-slate-50/70 rounded-lg border border-slate-200">
            <span className="text-[11px] text-slate-400 block mb-1">Requested Loan Amount</span>
            <span className="font-bold text-xs text-slate-900">
              {business_information?.loan_amount_requested != null
                ? `₹ ${business_information.loan_amount_requested.toLocaleString()}`
                : 'Not available in the document'}
            </span>
          </div>

          {/* Stated Annual Income */}
          <div className="p-3.5 bg-slate-50/70 rounded-lg border border-slate-200">
            <span className="text-[11px] text-slate-400 block mb-1">Stated Annual Income</span>
            <span className="font-bold text-xs text-slate-900">
              {business_information?.annual_income_stated != null
                ? `₹ ${business_information.annual_income_stated.toLocaleString()}`
                : 'Not available in the document'}
            </span>
          </div>

          {/* Debt-to-Income */}
          <div className="p-3.5 bg-slate-50/70 rounded-lg border border-slate-200">
            <span className="text-[11px] text-slate-400 block mb-1">Debt-to-Income (DTI)</span>
            <span className="font-bold text-xs text-slate-900">
              {business_information?.debt_to_income_ratio != null
                ? `${business_information.debt_to_income_ratio.toFixed(2)}x`
                : 'Not available in the document'}
            </span>
          </div>
        </div>

        {/* Additional Commercial Attributes */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1 text-xs">
          <div className="p-3 bg-slate-50/50 rounded-lg border border-slate-200/70">
            <span className="text-[11px] text-slate-500 font-semibold block mb-0.5">
              Employment or Business Details:
            </span>
            <span className="text-slate-800">
              {business_information?.employment_details || 'Not available in the document'}
            </span>
          </div>
          <div className="p-3 bg-slate-50/50 rounded-lg border border-slate-200/70">
            <span className="text-[11px] text-slate-500 font-semibold block mb-0.5">
              Relevant Financial Summary:
            </span>
            <span className="text-slate-800">
              {business_information?.relevant_financial_info || 'Not available in the document'}
            </span>
          </div>
        </div>
      </div>

      {/* ----------------------------------------------------------------------- */}
      {/* 3. FINANCIAL ANALYSIS CARD */}
      {/* ----------------------------------------------------------------------- */}
      <div className="p-5 bg-white rounded-xl border border-slate-200/90 shadow-sm space-y-3">
        <h4 className="text-xs font-bold text-slate-800 uppercase tracking-wider flex items-center gap-1.5">
          <Scale className="w-4 h-4 text-emerald-600" />
          <span>C. Financial Analysis & Solvency Observations</span>
        </h4>

        {Array.isArray(financial_observations) && financial_observations.length > 0 ? (
          <div className="grid grid-cols-1 gap-2">
            {financial_observations.map((obs, idx) => (
              <div
                key={idx}
                className="flex items-start gap-2.5 p-3 bg-slate-50/70 rounded-lg border border-slate-200/70 text-xs text-slate-700"
              >
                <CheckCircle className="w-4 h-4 text-emerald-600 mt-0.5 shrink-0" />
                <span className="leading-relaxed">{obs}</span>
              </div>
            ))}
          </div>
        ) : (
          <p className="text-xs text-slate-400 italic p-3 bg-slate-50 rounded-lg">
            Not available in the document.
          </p>
        )}
      </div>

      {/* ----------------------------------------------------------------------- */}
      {/* 4. RISK ASSESSMENT CARD */}
      {/* ----------------------------------------------------------------------- */}
      <div className="p-5 bg-white rounded-xl border border-slate-200/90 shadow-sm space-y-3">
        <div className="flex items-center justify-between">
          <h4 className="text-xs font-bold text-slate-800 uppercase tracking-wider flex items-center gap-1.5">
            <AlertTriangle className="w-4 h-4 text-amber-600" />
            <span>D. Evaluated Risk Indicators</span>
          </h4>
          <span className="text-xs text-slate-400 font-mono">
            {Array.isArray(risk_indicators) ? risk_indicators.length : 0} Indicator(s) Detected
          </span>
        </div>

        {Array.isArray(risk_indicators) && risk_indicators.length > 0 ? (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {risk_indicators.map((risk, idx) => (
              <div
                key={idx}
                className="p-3.5 bg-slate-50/70 rounded-lg border border-slate-200/80 space-y-1.5"
              >
                <div className="flex items-center justify-between">
                  <span className="font-bold text-xs text-slate-900 font-mono">
                    {risk.category}
                  </span>
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-bold border ${getSeverityBadge(
                      risk.severity
                    )}`}
                  >
                    {risk.severity}
                  </span>
                </div>
                <p className="text-xs text-slate-600 leading-relaxed font-sans">{risk.description}</p>
              </div>
            ))}
          </div>
        ) : (
          <div className="p-3.5 bg-emerald-50/50 border border-emerald-200 rounded-lg text-xs text-emerald-800 flex items-center gap-2">
            <CheckCircle className="w-4 h-4 text-emerald-600 shrink-0" />
            <span>Zero elevated financial or operational risk indicators detected.</span>
          </div>
        )}
      </div>

      {/* ----------------------------------------------------------------------- */}
      {/* 5. KEY FINDINGS CARD */}
      {/* ----------------------------------------------------------------------- */}
      <div className="p-5 bg-white rounded-xl border border-slate-200/90 shadow-sm space-y-3">
        <h4 className="text-xs font-bold text-slate-800 uppercase tracking-wider flex items-center gap-1.5">
          <ListChecks className="w-4 h-4 text-indigo-600" />
          <span>E. Key Findings & Verification Items</span>
        </h4>

        {Array.isArray(key_findings) && key_findings.length > 0 ? (
          <ul className="space-y-2 text-xs text-slate-700">
            {key_findings.map((finding, idx) => (
              <li
                key={idx}
                className="flex items-start gap-2.5 p-3 bg-slate-50/70 rounded-lg border border-slate-200/70"
              >
                <span className="w-5 h-5 rounded bg-indigo-50 text-indigo-700 font-bold font-mono text-[11px] flex items-center justify-center shrink-0 mt-0.5 border border-indigo-200">
                  {idx + 1}
                </span>
                <span className="leading-relaxed">{finding}</span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-xs text-slate-400 italic p-3 bg-slate-50 rounded-lg">
            No additional secondary findings recorded in the document.
          </p>
        )}
      </div>

      {/* ----------------------------------------------------------------------- */}
      {/* 6. RECOMMENDATIONS CARD */}
      {/* ----------------------------------------------------------------------- */}
      <div className="p-5 bg-white rounded-xl border border-slate-200/90 shadow-sm space-y-3">
        <h4 className="text-xs font-bold text-slate-800 uppercase tracking-wider flex items-center gap-1.5">
          <CheckCircle className="w-4 h-4 text-brand-600" />
          <span>F. Underwriting & Compliance Recommendations</span>
        </h4>

        {Array.isArray(recommendations) && recommendations.length > 0 ? (
          <div className="space-y-2 text-xs text-slate-700">
            {recommendations.map((rec, idx) => (
              <div
                key={idx}
                className="flex items-start gap-2.5 p-3 bg-brand-50/30 border border-brand-100 rounded-lg leading-relaxed"
              >
                <span className="w-5 h-5 rounded-full bg-brand-100 text-brand-700 font-bold font-mono text-[11px] flex items-center justify-center shrink-0 mt-0.5">
                  {idx + 1}
                </span>
                <span>{rec}</span>
              </div>
            ))}
          </div>
        ) : (
          <p className="text-xs text-slate-400 italic p-3 bg-slate-50 rounded-lg">
            Standard compliance verification recommended.
          </p>
        )}
      </div>

      {/* ----------------------------------------------------------------------- */}
      {/* 7. TRUST SCORE CARD */}
      {/* ----------------------------------------------------------------------- */}
      {trust_score && (
        <div className="p-5 bg-white rounded-xl border border-slate-200/90 shadow-sm space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-100">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-emerald-50 border border-emerald-200 flex items-center justify-center text-emerald-700 font-mono font-bold text-base shadow-2xs">
                {(trust_score.overall_score ?? 0).toFixed(0)}
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <h4 className="text-xs font-bold text-slate-900 uppercase tracking-wider">
                    G. Composite Trust Score & Verification Gates
                  </h4>
                  <span
                    className={`px-2 py-0.5 rounded-full text-[10px] font-semibold border ${getTrustRatingBadge(
                      trust_score.rating || 'MEDIUM_TRUST'
                    )}`}
                  >
                    {trust_score.rating || 'MEDIUM_TRUST'}
                  </span>
                </div>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  Multi-factor explainable validation: detection confidence, sanitization, schema, and leakage proofing.
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={() => setShowTrustDetails(!showTrustDetails)}
              className="text-xs font-semibold text-slate-600 hover:text-slate-900 flex items-center gap-1 self-start sm:self-auto"
            >
              <span>{showTrustDetails ? 'Hide Factors' : 'View Factors'}</span>
              {showTrustDetails ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
            </button>
          </div>

          <p className="text-xs text-slate-600 leading-relaxed font-sans bg-slate-50/70 p-3 rounded-lg border border-slate-200/70">
            {trust_score.explanation || 'Explainable trust score breakdown.'}
          </p>

          {showTrustDetails && trust_score.breakdown && (
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 text-xs font-mono">
              <div className="p-3 bg-slate-50 rounded-lg border border-slate-200 text-center">
                <span className="text-[10px] text-slate-400 block font-sans uppercase">Detection Conf</span>
                <span className="font-bold text-slate-800 text-sm mt-0.5 block">
                  {trust_score.breakdown.detection_confidence != null
                    ? `${trust_score.breakdown.detection_confidence.toFixed(1)}%`
                    : 'N/A'}
                </span>
              </div>

              <div className="p-3 bg-slate-50 rounded-lg border border-slate-200 text-center">
                <span className="text-[10px] text-slate-400 block font-sans uppercase">Policy Compl</span>
                <span className="font-bold text-slate-800 text-sm mt-0.5 block">
                  {(trust_score.breakdown.policy_compliance ?? 100).toFixed(1)}%
                </span>
              </div>

              <div className="p-3 bg-slate-50 rounded-lg border border-slate-200 text-center">
                <span className="text-[10px] text-slate-400 block font-sans uppercase">Sanitization</span>
                <span className="font-bold text-slate-800 text-sm mt-0.5 block">
                  {(trust_score.breakdown.sanitization_integrity ?? 100).toFixed(1)}%
                </span>
              </div>

              <div className="p-3 bg-slate-50 rounded-lg border border-slate-200 text-center">
                <span className="text-[10px] text-slate-400 block font-sans uppercase">Leakage Check</span>
                <span className="font-bold text-slate-800 text-sm mt-0.5 block">
                  {(trust_score.breakdown.leakage_validation ?? 100).toFixed(1)}%
                </span>
              </div>

              <div className="p-3 bg-slate-50 rounded-lg border border-slate-200 text-center">
                <span className="text-[10px] text-slate-400 block font-sans uppercase">Schema Valid</span>
                <span className="font-bold text-slate-800 text-sm mt-0.5 block">
                  {(trust_score.breakdown.schema_validity ?? 100).toFixed(1)}%
                </span>
              </div>

              <div className="p-3 bg-slate-50 rounded-lg border border-slate-200 text-center">
                <span className="text-[10px] text-slate-400 block font-sans uppercase">Extraction</span>
                <span className="font-bold text-slate-800 text-sm mt-0.5 block">
                  {(trust_score.breakdown.extraction_completeness ?? 100).toFixed(1)}%
                </span>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ----------------------------------------------------------------------- */}
      {/* 8. GROUND-TRUTH MODEL EVALUATION BENCHMARK */}
      {/* ----------------------------------------------------------------------- */}
      <ErrorBoundary fallbackTitle="Ground-Truth Evaluation Advisory">
        <ModelEvaluationWidget />
      </ErrorBoundary>

      {/* ----------------------------------------------------------------------- */}
      {/* 9. PROMINENT ANALYSIS PDF DOWNLOAD ACTION */}
      {/* ----------------------------------------------------------------------- */}
      <div className="p-6 bg-gradient-to-r from-slate-900 to-slate-800 rounded-xl border border-slate-700/80 shadow-md text-white flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <FileText className="w-5 h-5 text-emerald-400" />
            <h4 className="text-sm font-bold tracking-tight text-white">
              Official Underwriting & Privacy Analysis Report
            </h4>
            <span
              className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                review_status === 'APPROVED'
                  ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                  : 'bg-amber-500/20 text-amber-300 border-amber-500/40'
              }`}
            >
              {review_status === 'APPROVED' ? 'REVIEW APPROVED' : 'REVIEW PENDING'}
            </span>
          </div>
          <p className="text-xs text-slate-300 max-w-xl leading-relaxed">
            {review_status === 'APPROVED'
              ? 'Download the complete verified DPDP compliance analysis report including executive summary, page-by-page findings, trust score verification, and policy enforcement.'
              : 'This analysis must be manually reviewed and approved before the formal executive PDF report can be generated.'}
          </p>
        </div>

        <div className="flex items-center gap-3 self-start sm:self-auto shrink-0">
          {review_status !== 'APPROVED' && (
            <button
              type="button"
              onClick={onOpenReview}
              className="px-4 py-2 text-xs font-semibold text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-600 rounded-lg transition-colors shadow-2xs cursor-pointer"
            >
              Review & Approve
            </button>
          )}

          <button
            type="button"
            onClick={handleDownloadPdf}
            disabled={isDownloadingPdf || review_status !== 'APPROVED'}
            title={
              review_status === 'APPROVED'
                ? 'Generate verified DPDP-compliant executive PDF report'
                : 'Review & approve analysis first to enable PDF generation'
            }
            className={`px-5 py-2.5 rounded-lg text-xs font-bold flex items-center gap-2 transition-all shadow-md ${
              review_status === 'APPROVED'
                ? 'bg-emerald-500 hover:bg-emerald-400 text-slate-950 cursor-pointer ring-2 ring-emerald-400/50'
                : 'bg-slate-800 text-slate-500 border border-slate-700 cursor-not-allowed opacity-60'
            }`}
          >
            {isDownloadingPdf ? (
              <>
                <div className="w-4 h-4 border-2 border-slate-950 border-t-transparent rounded-full animate-spin" />
                <span>Generating PDF...</span>
              </>
            ) : review_status === 'APPROVED' ? (
              <>
                <Download className="w-4 h-4 text-slate-950" />
                <span>Download Analysis PDF</span>
              </>
            ) : (
              <>
                <Lock className="w-4 h-4 text-slate-500" />
                <span>Download Analysis PDF</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* Optional Sanitized Prompt Copy Drawer Toggle */}
      {sanitized_prompt_preview && (
        <div className="pt-2">
          <button
            type="button"
            onClick={() => setShowPromptPreview(!showPromptPreview)}
            className="text-xs font-semibold text-slate-500 hover:text-slate-800 flex items-center gap-1.5"
          >
            <span>{showPromptPreview ? 'Hide Sanitized Prompt Preview' : 'Inspect Sanitized LLM Prompt Copy'}</span>
            {showPromptPreview ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
          </button>

          {showPromptPreview && (
            <div className="mt-2 p-4 bg-slate-900 text-slate-200 rounded-xl font-mono text-xs overflow-auto max-h-60 leading-relaxed border border-slate-800 shadow-inner">
              {sanitized_prompt_preview}
            </div>
          )}
        </div>
      )}
    </div>
  );
};

export default AnalysisResultsView;
