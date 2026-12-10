import React, { useState } from 'react';
import { PageAnalysisItem } from '../../types/api';
import { FileText, ChevronLeft, ChevronRight, Shield, Tag, CheckCircle2, AlertCircle } from 'lucide-react';

interface PageWiseAnalysisViewerProps {
  pageAnalyses: PageAnalysisItem[];
}

export const PageWiseAnalysisViewer: React.FC<PageWiseAnalysisViewerProps> = ({ pageAnalyses }) => {
  const [currentPageIndex, setCurrentPageIndex] = useState<number>(0);

  if (!pageAnalyses || pageAnalyses.length === 0) {
    return null;
  }

  const currentPage = pageAnalyses[currentPageIndex] || pageAnalyses[0];
  const totalPages = pageAnalyses.length;

  // Safe extraction fallbacks
  const pageText = currentPage.extracted_text_preview ?? currentPage.extracted_text ?? '';
  const textCharsCount = pageText.length;

  const tokenizedList: string[] = Array.isArray(currentPage.tokenized_values) && currentPage.tokenized_values.length > 0
    ? currentPage.tokenized_values
    : Array.isArray(currentPage.tokenized_entities)
    ? currentPage.tokenized_entities.map((t) => (typeof t === 'string' ? t : t.token || t.entity_type || ''))
    : [];

  const maskedList: string[] = Array.isArray(currentPage.masked_values) && currentPage.masked_values.length > 0
    ? currentPage.masked_values
    : Array.isArray(currentPage.masked_entities)
    ? currentPage.masked_entities.map((m) => (typeof m === 'string' ? m : m.mask || m.entity_type || ''))
    : [];

  const permittedList: string[] = Array.isArray(currentPage.permitted_values)
    ? currentPage.permitted_values.map((p) => (typeof p === 'string' ? p : p.value || p.entity_type || ''))
    : [];

  const findingsList: string[] = Array.isArray(currentPage.page_findings) && currentPage.page_findings.length > 0
    ? currentPage.page_findings
    : Array.isArray(currentPage.important_findings) && currentPage.important_findings.length > 0
    ? currentPage.important_findings
    : Array.isArray(currentPage.page_observations)
    ? currentPage.page_observations
    : [];

  return (
    <div className="bg-white rounded-xl border border-slate-200/90 shadow-sm overflow-hidden space-y-4 p-5">
      {/* Header and Page Navigator */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-100">
        <div>
          <div className="flex items-center gap-2">
            <FileText className="w-4 h-4 text-brand-600" />
            <h4 className="text-xs font-bold text-slate-900 uppercase tracking-wider">
              Page-by-Page Document Analysis & Sanitization Breakdown
            </h4>
          </div>
          <p className="text-[11px] text-slate-500 mt-0.5">
            Granular per-page extracted data, detected PII entities, DPDP policy actions, and page-level underwriting findings.
          </p>
        </div>

        {/* Page Switcher */}
        <div className="flex items-center gap-2 self-start sm:self-auto">
          <button
            type="button"
            onClick={() => setCurrentPageIndex((prev) => Math.max(0, prev - 1))}
            disabled={currentPageIndex === 0}
            className="p-1.5 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed transition"
            title="Previous Page"
          >
            <ChevronLeft className="w-4 h-4" />
          </button>

          <span className="text-xs font-semibold text-slate-700 font-mono px-2 py-0.5 bg-slate-100 rounded">
            Page {currentPage.page_number} of {totalPages}
          </span>

          <button
            type="button"
            onClick={() => setCurrentPageIndex((prev) => Math.min(totalPages - 1, prev + 1))}
            disabled={currentPageIndex === totalPages - 1}
            className="p-1.5 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed transition"
            title="Next Page"
          >
            <ChevronRight className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Page Content Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Left Column: Extracted Preview for Current Page */}
        <div className="lg:col-span-6 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-bold text-slate-600 uppercase tracking-wider">
              Extracted Page Text (Sanitized)
            </span>
            <span className="text-[10px] text-slate-400 font-mono">
              ~{textCharsCount} chars
            </span>
          </div>

          <div className="p-3.5 bg-slate-900 text-slate-100 rounded-lg font-mono text-xs overflow-auto max-h-56 leading-relaxed border border-slate-800 shadow-inner whitespace-pre-wrap">
            {pageText || 'No text extracted for this page.'}
          </div>
        </div>

        {/* Right Column: Detected Entities & Actions for this Page */}
        <div className="lg:col-span-6 space-y-4">
          {/* Policy Enforcement on this page */}
          <div className="space-y-2">
            <span className="text-[11px] font-bold text-slate-600 uppercase tracking-wider block">
              Entities & Policy Actions Applied on Page {currentPage.page_number}
            </span>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs">
              {/* Tokenized */}
              <div className="p-2.5 rounded-lg bg-blue-50/70 border border-blue-200 space-y-1">
                <div className="flex items-center justify-between text-blue-800 font-bold text-[10px] uppercase">
                  <span>Tokenized</span>
                  <span className="px-1.5 py-0.2 bg-blue-200/70 rounded-full font-mono text-[10px]">
                    {tokenizedList.length}
                  </span>
                </div>
                {tokenizedList.length > 0 ? (
                  <div className="flex flex-wrap gap-1 max-h-36 overflow-y-auto">
                    {tokenizedList.map((v, i) => (
                      <span key={i} className="text-[10px] font-mono bg-white px-1.5 py-0.5 rounded border border-blue-200 text-blue-900">
                        {v}
                      </span>
                    ))}
                  </div>
                ) : (
                  <span className="text-[10px] text-blue-600 italic">None on this page</span>
                )}
              </div>

              {/* Masked */}
              <div className="p-2.5 rounded-lg bg-amber-50/70 border border-amber-200 space-y-1">
                <div className="flex items-center justify-between text-amber-800 font-bold text-[10px] uppercase">
                  <span>Masked</span>
                  <span className="px-1.5 py-0.2 bg-amber-200/70 rounded-full font-mono text-[10px]">
                    {maskedList.length}
                  </span>
                </div>
                {maskedList.length > 0 ? (
                  <div className="flex flex-wrap gap-1 max-h-36 overflow-y-auto">
                    {maskedList.map((v, i) => (
                      <span key={i} className="text-[10px] font-mono bg-white px-1.5 py-0.5 rounded border border-amber-200 text-amber-900">
                        {v}
                      </span>
                    ))}
                  </div>
                ) : (
                  <span className="text-[10px] text-amber-600 italic">None on this page</span>
                )}
              </div>

              {/* Permitted */}
              <div className="p-2.5 rounded-lg bg-emerald-50/70 border border-emerald-200 space-y-1">
                <div className="flex items-center justify-between text-emerald-800 font-bold text-[10px] uppercase">
                  <span>Permitted</span>
                  <span className="px-1.5 py-0.2 bg-emerald-200/70 rounded-full font-mono text-[10px]">
                    {permittedList.length}
                  </span>
                </div>
                {permittedList.length > 0 ? (
                  <div className="flex flex-wrap gap-1 max-h-36 overflow-y-auto">
                    {permittedList.map((v, i) => (
                      <span key={i} className="text-[10px] font-mono bg-white px-1.5 py-0.5 rounded border border-emerald-200 text-emerald-900">
                        {v}
                      </span>
                    ))}
                  </div>
                ) : (
                  <span className="text-[10px] text-emerald-600 italic">None on this page</span>
                )}
              </div>
            </div>
          </div>

          {/* Page-Specific Findings */}
          <div className="space-y-1.5">
            <span className="text-[11px] font-bold text-slate-600 uppercase tracking-wider block">
              Page Findings & Observations
            </span>
            {findingsList.length > 0 ? (
              <div className="space-y-1">
                {findingsList.map((finding, idx) => (
                  <div
                    key={idx}
                    className="p-2 bg-slate-50 border border-slate-200/80 rounded-lg text-xs text-slate-700 flex items-start gap-2"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5 text-brand-600 shrink-0 mt-0.5" />
                    <span className="leading-snug">{finding}</span>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-slate-400 italic p-2 bg-slate-50 rounded-lg border border-slate-100">
                Standard documentation page with no adverse findings noted.
              </p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
