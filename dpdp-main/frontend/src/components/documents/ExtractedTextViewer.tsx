import React from 'react';
import {
  FileText,
  ShieldCheck,
  ShieldAlert,
  Table as TableIcon,
  Tag,
  CheckCircle,
  Eye,
} from 'lucide-react';
import {
  DocumentExtractionResponse,
  DocumentEntityResponse,
  PolicyAction,
} from '../../types/api';
import { PaginatedDocumentViewer } from './PaginatedDocumentViewer';
import { DetectedEntitiesCollapsibleCard } from './DetectedEntitiesCollapsibleCard';

interface ExtractedTextViewerProps {
  filename?: string;
  extraction: DocumentExtractionResponse | null;
  entities: DocumentEntityResponse | null;
  onOpenTableModal: () => void;
  isLoading: boolean;
}

const getActionBadgeColor = (action: string) => {
  switch (action) {
    case 'ALLOW':
      return 'bg-emerald-50 text-emerald-700 border-emerald-200';
    case 'TOKENIZE':
      return 'bg-blue-50 text-blue-700 border-blue-200';
    case 'MASK':
      return 'bg-amber-50 text-amber-700 border-amber-200';
    case 'BLOCK':
      return 'bg-rose-50 text-rose-700 border-rose-200';
    default:
      return 'bg-slate-100 text-slate-700 border-slate-200';
  }
};

export const ExtractedTextViewer: React.FC<ExtractedTextViewerProps> = ({
  filename = 'Document Content',
  extraction,
  entities,
  onOpenTableModal,
  isLoading,
}) => {
  if (isLoading) {
    return (
      <div className="bg-white rounded-xl border border-slate-200 p-8 flex flex-col items-center justify-center min-h-[300px]">
        <div className="w-8 h-8 border-2 border-brand-600 border-t-transparent rounded-full animate-spin mb-3" />
        <p className="text-xs font-medium text-slate-500">Retrieving extracted document and detection results...</p>
      </div>
    );
  }

  if (!extraction || !entities) {
    return (
      <div className="bg-white rounded-xl border border-slate-200 p-8 text-center text-slate-400 min-h-[200px] flex flex-col items-center justify-center">
        <FileText className="w-8 h-8 mb-2 opacity-50" />
        <p className="text-sm">Select a document from the history list to inspect its extraction preview and detected entities.</p>
      </div>
    );
  }

  const blockedList = entities.blocked_entity_types || [];
  const isBlocked = entities.policy_decision === 'BLOCK' || blockedList.length > 0;

  return (
    <div className="bg-white rounded-xl border border-slate-200/80 shadow-sm overflow-hidden space-y-6 p-6">
      {/* Header and Policy Outcome Summary */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-100">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Format: {extraction.file_format || 'TXT'}
            </span>
            <span className="text-xs text-slate-400">•</span>
            <span className="text-xs text-slate-500">
              {extraction.page_count ?? 1} Page(s) • {extraction.table_count ?? 0} Table(s)
            </span>
          </div>
          <h3 className="text-base font-semibold text-slate-900">
            Intelligent Extraction & Policy Inspection
          </h3>
        </div>

        <div className="flex items-center gap-3">
          {(extraction.table_count ?? 0) > 0 && (
            <button
              onClick={onOpenTableModal}
              className="flex items-center gap-2 px-3 py-1.5 text-xs font-medium text-brand-700 bg-brand-50 border border-brand-200 rounded-lg hover:bg-brand-100 transition-colors"
            >
              <TableIcon className="w-3.5 h-3.5" />
              <span>View Tables ({extraction.table_count})</span>
            </button>
          )}

          <div
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-semibold ${
              isBlocked
                ? 'bg-rose-50 text-rose-700 border-rose-200'
                : 'bg-emerald-50 text-emerald-700 border-emerald-200'
            }`}
          >
            {isBlocked ? (
              <>
                <ShieldAlert className="w-4 h-4" />
                <span>Policy: {entities.policy_decision || 'BLOCK'}</span>
              </>
            ) : (
              <>
                <ShieldCheck className="w-4 h-4" />
                <span>Policy: {entities.policy_decision || 'ALLOW'}</span>
              </>
            )}
          </div>
        </div>
      </div>

      {/* Blocked entity alert if present */}
      {blockedList.length > 0 && (
        <div className="p-3.5 bg-rose-50 border border-rose-200 rounded-lg text-xs text-rose-800">
          <p className="font-semibold mb-0.5">Policy Block Enforcement</p>
          <p>
            The following entity type(s) violated enterprise permissions or global privacy policy:
            <span className="font-mono font-semibold ml-1">
              {blockedList.join(', ')}
            </span>
          </p>
        </div>
      )}

      {/* --------------------------------------------------------------------- */}
      {/* Detected Entities — Single Consolidated Collapsible Card */}
      {/* --------------------------------------------------------------------- */}
      <DetectedEntitiesCollapsibleCard entities={entities} />

      {/* Paginated Sanitized Document Content (Phase 2) */}
      <div>
        <div className="flex items-center justify-between mb-3">
          <h4 className="text-xs font-semibold text-slate-700 uppercase tracking-wider flex items-center gap-1.5">
            <Eye className="w-3.5 h-3.5 text-slate-400" />
            <span>Paginated Document Viewer (Phase 2 Presentation)</span>
          </h4>
          <span className="text-[11px] text-slate-400">
            One page at a time • Format-aware physical/logical pagination • Visual token chips
          </span>
        </div>

        <PaginatedDocumentViewer
          filename={filename}
          fileFormat={extraction.file_format}
          content={extraction.sanitized_preview}
          tables={extraction.tables}
          entities={entities}
          policyDecision={entities.policy_decision}
        />
      </div>
    </div>
  );
};
