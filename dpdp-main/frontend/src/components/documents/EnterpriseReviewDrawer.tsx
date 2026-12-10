import React, { useState } from 'react';
import {
  X,
  ShieldCheck,
  AlertCircle,
  KeyRound,
  Clock,
  CheckCircle2,
  Lock,
  Download,
} from 'lucide-react';
import { documentApi } from '../../services/api';
import {
  DocumentAnalysisResponse,
  DocumentReviewRequest,
  TokenRestorationResponse,
} from '../../types/api';
import { useToast } from '../../context/ToastContext';

interface EnterpriseReviewDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  analysisResponse: DocumentAnalysisResponse;
  onReviewSubmitted: () => void;
}

export const EnterpriseReviewDrawer: React.FC<EnterpriseReviewDrawerProps> = ({
  isOpen,
  onClose,
  analysisResponse,
  onReviewSubmitted,
}) => {
  const { showToast } = useToast();

  const [reviewStatus, setReviewStatus] = useState<'APPROVED' | 'REJECTED'>('APPROVED');
  const [reviewerNotes, setReviewerNotes] = useState<string>('');
  const [acknowledgedRisks, setAcknowledgedRisks] = useState<string[]>([]);
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);

  // Local token restoration state
  const [restoredData, setRestoredData] = useState<TokenRestorationResponse | null>(null);
  const [isRestoring, setIsRestoring] = useState<boolean>(false);
  const [isDownloadingPdf, setIsDownloadingPdf] = useState<boolean>(false);

  if (!isOpen) return null;

  const { analysis_id, document_id, analysis } = analysisResponse;

  const handleDownloadPdf = async () => {
    setIsDownloadingPdf(true);
    try {
      const blob = await documentApi.downloadPdfReport(document_id);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `Document_${document_id.slice(0, 8)}_Privacy_Report.pdf`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
      showToast('Verified DPDP compliance PDF Report downloaded successfully.', 'success');
    } catch (err: any) {
      showToast(err.response?.data?.detail || 'Failed to download PDF report.', 'error');
    } finally {
      setIsDownloadingPdf(false);
    }
  };

  const handleToggleRisk = (category: string) => {
    if (acknowledgedRisks.includes(category)) {
      setAcknowledgedRisks(acknowledgedRisks.filter((r) => r !== category));
    } else {
      setAcknowledgedRisks([...acknowledgedRisks, category]);
    }
  };

  const handleSubmitReview = async () => {
    setIsSubmitting(true);
    try {
      const payload: DocumentReviewRequest = {
        review_status: reviewStatus,
        reviewer_notes: reviewerNotes,
        acknowledged_risks: acknowledgedRisks,
      };
      await documentApi.reviewDocumentAnalysis(document_id, payload);
      showToast(`Document analysis successfully marked as ${reviewStatus}.`, 'success');
      onReviewSubmitted();
      onClose();
    } catch (err: any) {
      showToast(err.response?.data?.detail || 'Failed to submit review.', 'error');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleRestoreTokens = async () => {
    setIsRestoring(true);
    try {
      const res = await documentApi.restoreDocumentTokens(document_id, {
        analysis_id: analysis_id,
      });
      setRestoredData(res);
      showToast(
        `Locally restored ${res.restored_count} tokenized placeholders (Masked values preserved).`,
        'success'
      );
    } catch (err: any) {
      const status = err.response?.status;
      if (status === 410) {
        showToast(
          'Token mapping has expired (900s TTL elapsed) or the server was restarted. Tokens cannot be restored.',
          'error'
        );
      } else {
        showToast(err.response?.data?.detail || 'Failed to restore tokens.', 'error');
      }
    } finally {
      setIsRestoring(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 overflow-hidden bg-slate-900/50 backdrop-blur-xs flex justify-end animate-fade-in">
      <div className="w-full max-w-xl bg-white h-full shadow-2xl flex flex-col justify-between overflow-y-auto">
        {/* Header */}
        <div className="p-6 border-b border-slate-100 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-5 h-5 text-brand-600" />
            <h3 className="font-bold text-base text-slate-900">
              Enterprise Compliance Review & Action
            </h3>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 text-slate-400 hover:text-slate-600 rounded-lg hover:bg-slate-100 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Content Body */}
        <div className="p-6 space-y-6 flex-1 text-xs text-slate-700">
          {/* 1. Review Decision */}
          <div className="space-y-2">
            <label className="font-bold text-slate-800 uppercase tracking-wider block">
              Underwriting / Compliance Decision
            </label>
            <div className="grid grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => setReviewStatus('APPROVED')}
                className={`py-2.5 px-3 rounded-lg border font-semibold text-center transition-all ${
                  reviewStatus === 'APPROVED'
                    ? 'bg-emerald-50 text-emerald-800 border-emerald-300 ring-2 ring-emerald-500/20'
                    : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50'
                }`}
              >
                Approve Analysis
              </button>
              <button
                type="button"
                onClick={() => setReviewStatus('REJECTED')}
                className={`py-2.5 px-3 rounded-lg border font-semibold text-center transition-all ${
                  reviewStatus === 'REJECTED'
                    ? 'bg-rose-50 text-rose-800 border-rose-300 ring-2 ring-rose-500/20'
                    : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50'
                }`}
              >
                Flag / Reject
              </button>
            </div>
          </div>

          {/* 2. Acknowledge Risks */}
          {analysis?.risk_indicators && analysis.risk_indicators.length > 0 && (
            <div className="space-y-2.5">
              <label className="font-bold text-slate-800 uppercase tracking-wider block">
                Acknowledge Detected Risk Factors
              </label>
              <div className="space-y-1.5">
                {analysis.risk_indicators.map((risk, idx) => {
                  const isChecked = acknowledgedRisks.includes(risk.category);
                  return (
                    <div
                      key={idx}
                      onClick={() => handleToggleRisk(risk.category)}
                      className={`p-2.5 rounded-lg border cursor-pointer flex items-center justify-between transition-colors ${
                        isChecked ? 'bg-brand-50/70 border-brand-200' : 'bg-slate-50 border-slate-200'
                      }`}
                    >
                      <div>
                        <span className="font-semibold text-slate-900 block">{risk.category}</span>
                        <span className="text-[11px] text-slate-500">{risk.description}</span>
                      </div>
                      <input
                        type="checkbox"
                        checked={isChecked}
                        onChange={() => {}}
                        className="rounded text-brand-600 focus:ring-brand-500"
                      />
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* 3. Reviewer Notes */}
          <div className="space-y-2">
            <label className="font-bold text-slate-800 uppercase tracking-wider block">
              Reviewer Justification & Notes
            </label>
            <textarea
              rows={3}
              value={reviewerNotes}
              onChange={(e) => setReviewerNotes(e.target.value)}
              placeholder="Record underwriting rationale, verified secondary documents, or conditions..."
              className="w-full px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-brand-500 text-xs"
            />
          </div>

          {/* 4. Local Token Restoration Section */}
          <div className="p-4 bg-slate-50 rounded-xl border border-slate-200 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-brand-600" />
                <span className="font-bold text-slate-800">Local Token Restoration (Audit Review)</span>
              </div>
              <span className="text-[10px] text-slate-400 flex items-center gap-1">
                <Clock className="w-3 h-3" />
                <span>900s Vault TTL</span>
              </span>
            </div>

            <p className="text-[11px] text-slate-500 leading-relaxed">
              Authorized compliance officers may inspect restored applicant names locally within the 900-second session window. Irreversibly masked values (e.g. Aadhaar) can never be restored.
            </p>

            {!restoredData ? (
              <button
                type="button"
                onClick={handleRestoreTokens}
                disabled={isRestoring}
                className="w-full py-2 px-3 bg-white border border-slate-300 hover:bg-slate-100 rounded-lg font-semibold text-slate-700 flex items-center justify-center gap-2 transition-colors"
              >
                <KeyRound className="w-3.5 h-3.5 text-slate-500" />
                <span>{isRestoring ? 'Decrypting Vault...' : 'Restore Tokens for Local Inspection'}</span>
              </button>
            ) : (
              <div className="p-3 bg-white rounded-lg border border-emerald-200 space-y-2">
                <div className="flex items-center justify-between text-emerald-700 font-semibold text-[11px]">
                  <span className="flex items-center gap-1">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    <span>Restored {restoredData.restored_count} tokenized placeholders</span>
                  </span>
                  <span className="text-slate-400 font-normal">Status: {restoredData.reinsertion_status}</span>
                </div>
                <p className="font-mono text-[11px] text-slate-800 bg-slate-50 p-2 rounded border border-slate-100 leading-relaxed whitespace-pre-wrap">
                  {restoredData.restored_summary}
                </p>
                <p className="text-[10px] text-slate-400 italic">
                  * Original values are held strictly in local memory and are never sent to external LLMs.
                </p>
              </div>
            )}
          </div>
        </div>

        {/* Footer Actions */}
        <div className="p-6 border-t border-slate-100 bg-slate-50 flex items-center justify-between gap-3">
          <div>
            {analysisResponse.review_status === 'APPROVED' && (
              <button
                type="button"
                onClick={handleDownloadPdf}
                disabled={isDownloadingPdf}
                className="px-4 py-2 bg-emerald-600 text-white rounded-lg hover:bg-emerald-700 text-xs font-semibold shadow-xs transition-colors flex items-center gap-1.5"
              >
                <Download className={`w-3.5 h-3.5 ${isDownloadingPdf ? 'animate-bounce' : ''}`} />
                <span>{isDownloadingPdf ? 'Generating PDF...' : 'Download PDF Report'}</span>
              </button>
            )}
          </div>
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 border border-slate-200 text-slate-700 rounded-lg hover:bg-white text-xs font-medium transition-colors"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={handleSubmitReview}
              disabled={isSubmitting}
              className="px-5 py-2 bg-brand-600 text-white rounded-lg hover:bg-brand-700 text-xs font-semibold shadow-xs transition-colors"
            >
              {isSubmitting ? 'Recording Review...' : 'Submit Compliance Review'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
