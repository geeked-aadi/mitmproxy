import React, { useState, useMemo, useEffect } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight,
  FileText,
  Table as TableIcon,
  Eye,
  Info,
  ShieldAlert,
  ShieldCheck,
  Tag,
  CheckCircle,
  Hash,
  Layers,
  Columns,
} from 'lucide-react';
import {
  DocumentExtractionResponse,
  DocumentEntityResponse,
  TableStructure,
} from '../../types/api';

export interface PaginatedDocumentViewerProps {
  filename?: string;
  fileFormat: string;
  content: string; // sanitized preview or full tokenized prompt
  tables?: TableStructure[];
  entities?: DocumentEntityResponse | null;
  policyDecision?: string;
}

interface PageSlice {
  pageNumber: number;
  totalPageCount: number;
  content: string;
  isPhysical: boolean;
  pageTitle: string;
}

export const PaginatedDocumentViewer: React.FC<PaginatedDocumentViewerProps> = ({
  filename = 'Document',
  fileFormat,
  content,
  tables = [],
  entities = null,
  policyDecision,
}) => {
  const [currentPage, setCurrentPage] = useState<number>(1);
  const [jumpInput, setJumpInput] = useState<string>('1');
  const [viewMode, setViewMode] = useState<'text' | 'table'>('text');
  const [selectedTableIdx, setSelectedTableIdx] = useState<number>(0);
  const [tablePage, setTablePage] = useState<number>(1);
  const tableRowsPerPage = 15;

  const upperFormat = (fileFormat || 'TXT').toUpperCase();
  const hasTables = tables && tables.length > 0;

  // ---------------------------------------------------------------------------
  // 1. Format-Aware Content Pagination
  // ---------------------------------------------------------------------------
  const pages: PageSlice[] = useMemo(() => {
    if (!content || !content.trim()) {
      return [
        {
          pageNumber: 1,
          totalPageCount: 1,
          content: '[No extracted content available]',
          isPhysical: false,
          pageTitle: 'Page 1',
        },
      ];
    }

    // A. PDF Physical Page Slicing
    if (upperFormat === 'PDF') {
      const pageRegex = /(?:^|\n)--- Page (\d+) ---\n?/g;
      const markers: { pageNum: number; index: number; end: number }[] = [];
      let match: RegExpExecArray | null;

      while ((match = pageRegex.exec(content)) !== null) {
        markers.push({
          pageNum: parseInt(match[1], 10),
          index: match.index,
          end: pageRegex.lastIndex,
        });
      }

      if (markers.length > 0) {
        const slices: PageSlice[] = [];
        for (let i = 0; i < markers.length; i++) {
          const start = markers[i].end;
          const end = i + 1 < markers.length ? markers[i + 1].index : content.length;
          const pageText = content.slice(start, end).trim();
          slices.push({
            pageNumber: markers[i].pageNum,
            totalPageCount: markers.length,
            content: pageText || '[Blank or image-only page]',
            isPhysical: true,
            pageTitle: `Physical Page ${markers[i].pageNum}`,
          });
        }
        return slices;
      }
    }

    // B. DOCX Logical Section Slicing
    if (upperFormat === 'DOCX') {
      // Split on heading markers or logical paragraph blocks (~35 lines)
      const rawLines = content.split('\n');
      const slices: PageSlice[] = [];
      const linesPerPage = 35;
      const totalPages = Math.max(1, Math.ceil(rawLines.length / linesPerPage));

      for (let i = 0; i < totalPages; i++) {
        const chunk = rawLines.slice(i * linesPerPage, (i + 1) * linesPerPage).join('\n').trim();
        slices.push({
          pageNumber: i + 1,
          totalPageCount: totalPages,
          content: chunk || '[Empty section]',
          isPhysical: false,
          pageTitle: `Logical Section ${i + 1}`,
        });
      }
      return slices;
    }

    // C. JSON Structured Section Slicing
    if (upperFormat === 'JSON') {
      const rawLines = content.split('\n');
      const linesPerPage = 30;
      const totalPages = Math.max(1, Math.ceil(rawLines.length / linesPerPage));
      const slices: PageSlice[] = [];

      for (let i = 0; i < totalPages; i++) {
        const chunk = rawLines.slice(i * linesPerPage, (i + 1) * linesPerPage).join('\n').trim();
        slices.push({
          pageNumber: i + 1,
          totalPageCount: totalPages,
          content: chunk || '[Empty records]',
          isPhysical: false,
          pageTitle: `Logical Section ${i + 1}`,
        });
      }
      return slices;
    }

    // D. CSV / XLSX Text Fallback or Sheet Chunks
    if (upperFormat === 'CSV' || upperFormat === 'XLSX') {
      const rawLines = content.split('\n');
      const linesPerPage = 35;
      const totalPages = Math.max(1, Math.ceil(rawLines.length / linesPerPage));
      const slices: PageSlice[] = [];

      for (let i = 0; i < totalPages; i++) {
        const chunk = rawLines.slice(i * linesPerPage, (i + 1) * linesPerPage).join('\n').trim();
        slices.push({
          pageNumber: i + 1,
          totalPageCount: totalPages,
          content: chunk || '[Empty rows]',
          isPhysical: false,
          pageTitle: `Sheet View Page ${i + 1}`,
        });
      }
      return slices;
    }

    // E. Plain Text (TXT) Logical Pagination (~35 lines per page)
    const rawLines = content.split('\n');
    const linesPerPage = 35;
    const totalPages = Math.max(1, Math.ceil(rawLines.length / linesPerPage));
    const slices: PageSlice[] = [];

    for (let i = 0; i < totalPages; i++) {
      const chunk = rawLines.slice(i * linesPerPage, (i + 1) * linesPerPage).join('\n').trim();
      slices.push({
        pageNumber: i + 1,
        totalPageCount: totalPages,
        content: chunk || '[Empty page]',
        isPhysical: false,
        pageTitle: `Logical Page ${i + 1}`,
      });
    }
    return slices;
  }, [content, upperFormat]);

  const totalPages = pages.length;
  const activePage = pages[currentPage - 1] || pages[0];

  // Sync jump input when page changes
  useEffect(() => {
    setJumpInput(String(currentPage));
  }, [currentPage]);

  // Keep page in valid bounds when content changes
  useEffect(() => {
    if (currentPage > totalPages) {
      setCurrentPage(1);
    }
  }, [totalPages, currentPage]);

  const handleNextPage = () => {
    if (currentPage < totalPages) {
      setCurrentPage((p) => p + 1);
    }
  };

  const handlePrevPage = () => {
    if (currentPage > 1) {
      setCurrentPage((p) => p - 1);
    }
  };

  const handleJumpSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = parseInt(jumpInput, 10);
    if (!isNaN(parsed) && parsed >= 1 && parsed <= totalPages) {
      setCurrentPage(parsed);
    } else {
      setJumpInput(String(currentPage));
    }
  };

  // ---------------------------------------------------------------------------
  // 2. Entity Action Breakdown & Page-Level Entity Detection
  // ---------------------------------------------------------------------------
  const { tokenizedCount, maskedCount, blockedCount, allowedCount } = useMemo(() => {
    if (!entities?.entities) {
      return { tokenizedCount: 0, maskedCount: 0, blockedCount: 0, allowedCount: 0 };
    }
    let tok = 0;
    let msk = 0;
    let blk = 0;
    let alw = 0;

    entities.entities.forEach((e) => {
      if (e.policy_action === 'TOKENIZE') tok++;
      else if (e.policy_action === 'MASK') msk++;
      else if (e.policy_action === 'BLOCK') blk++;
      else if (e.policy_action === 'ALLOW') alw++;
    });

    return { tokenizedCount: tok, maskedCount: msk, blockedCount: blk, allowedCount: alw };
  }, [entities]);

  // Page-level entity summary
  const entitiesOnCurrentPage = useMemo(() => {
    if (!activePage || !activePage.content) return [];
    const pageText = activePage.content;
    const foundEntities: { type: string; action: string; count: number }[] = [];

    // Scan for tokens: <ENTITY_N>
    const tokenRegex = /<([A-Z_]+)(?:_\d+)?>/g;
    const tokenCounts: Record<string, number> = {};
    let tMatch: RegExpExecArray | null;
    while ((tMatch = tokenRegex.exec(pageText)) !== null) {
      const type = tMatch[1];
      tokenCounts[type] = (tokenCounts[type] || 0) + 1;
    }
    Object.entries(tokenCounts).forEach(([type, count]) => {
      foundEntities.push({ type, action: 'TOKENIZE', count });
    });

    // Scan for masks: [ENTITY: ...] or [ENTITY_REDACTED] or [MASKED_ENTITY]
    const maskRegex = /\[([A-Z_]+): [^\]]+\]|\[MASKED_([A-Z_]+)\]|\[([A-Z_]+)_REDACTED\]/g;
    const maskCounts: Record<string, number> = {};
    let mMatch: RegExpExecArray | null;
    while ((mMatch = maskRegex.exec(pageText)) !== null) {
      const type = mMatch[1] || mMatch[2] || mMatch[3];
      if (type && type !== 'POLICY_BLOCKED') {
        maskCounts[type] = (maskCounts[type] || 0) + 1;
      }
    }
    Object.entries(maskCounts).forEach(([type, count]) => {
      foundEntities.push({ type, action: 'MASK', count });
    });

    return foundEntities;
  }, [activePage]);

  // ---------------------------------------------------------------------------
  // 3. Privacy Visual Syntax Highlighting
  // ---------------------------------------------------------------------------
  const renderPrivacyStyledContent = (rawText: string) => {
    // Regex matches tokens <TOKEN_N>, masks [ENTITY: ...], blocks [BLOCK], and permitted values
    const privacyPattern = /(<[A-Z_]+(?:_\d+)?>|\[[A-Z_]+: [^\]]+\]|\[MASKED_[A-Z_]+\]|\[[A-Z_]+_REDACTED\]|\[POLICY_BLOCKED\])/g;
    const parts = rawText.split(privacyPattern);

    return parts.map((part, index) => {
      if (!part) return null;

      // Tokenized entity chip: <PERSON_1>
      if (/^<[A-Z_]+(?:_\d+)?>$/.test(part)) {
        return (
          <span
            key={index}
            className="inline-flex items-center gap-1 mx-0.5 px-1.5 py-0.5 rounded font-mono text-[11px] font-bold bg-blue-100 text-blue-800 border border-blue-300 shadow-2xs select-all"
            title="Tokenized Entity (Secure pseudonym sent to LLM; original preserved in ephemeral vault)"
          >
            <span className="text-[9px] font-semibold text-blue-600 uppercase tracking-tighter">TOKEN</span>
            {part}
          </span>
        );
      }

      // Masked entity chip: [AADHAAR: 1234-****-9012] or [MASKED_AADHAAR]
      if (
        /^\[[A-Z_]+: [^\]]+\]$/.test(part) ||
        /^\[MASKED_[A-Z_]+\]$/.test(part) ||
        /^\[[A-Z_]+_REDACTED\]$/.test(part)
      ) {
        return (
          <span
            key={index}
            className="inline-flex items-center gap-1 mx-0.5 px-1.5 py-0.5 rounded font-mono text-[11px] font-bold bg-amber-100 text-amber-800 border border-amber-300 shadow-2xs select-all"
            title="Masked Entity (Irreversibly obfuscated; raw PII never exposed)"
          >
            <span className="text-[9px] font-semibold text-amber-600 uppercase tracking-tighter">MASK</span>
            {part}
          </span>
        );
      }

      // Blocked entity notice
      if (part === '[POLICY_BLOCKED]' || /^\[BLOCKED_[A-Z_]+\]$/.test(part)) {
        return (
          <span
            key={index}
            className="inline-flex items-center gap-1 mx-0.5 px-1.5 py-0.5 rounded font-mono text-[11px] font-bold bg-rose-100 text-rose-800 border border-rose-300 shadow-2xs"
            title="Blocked by Security Policy"
          >
            <span className="text-[9px] font-semibold text-rose-600 uppercase tracking-tighter">BLOCK</span>
            {part}
          </span>
        );
      }

      // Plain document text
      return <span key={index}>{part}</span>;
    });
  };

  // ---------------------------------------------------------------------------
  // 4. Tabular View for CSV/XLSX
  // ---------------------------------------------------------------------------
  const currentTable = tables[selectedTableIdx] || tables[0];
  const tableTotalRows = currentTable?.rows?.length || 0;
  const tableTotalPages = Math.max(1, Math.ceil(tableTotalRows / tableRowsPerPage));
  const tableVisibleRows = useMemo(() => {
    if (!currentTable || !currentTable.rows) return [];
    const start = (tablePage - 1) * tableRowsPerPage;
    return currentTable.rows.slice(start, start + tableRowsPerPage);
  }, [currentTable, tablePage, tableRowsPerPage]);

  return (
    <div className="bg-white rounded-xl border border-slate-200/90 shadow-sm overflow-hidden flex flex-col">
      {/* Header Bar */}
      <div className="p-4 border-b border-slate-100 flex flex-col md:flex-row md:items-center justify-between gap-3 bg-slate-50/50">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-brand-50 border border-brand-200 flex items-center justify-center text-brand-600 shrink-0">
            <FileText className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-sm font-bold text-slate-900">{filename}</span>
              <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-slate-200 text-slate-700">
                {upperFormat}
              </span>
              <span
                className={`px-2 py-0.5 rounded-full text-[10px] font-semibold border ${
                  activePage.isPhysical
                    ? 'bg-blue-50 text-blue-700 border-blue-200'
                    : 'bg-slate-100 text-slate-600 border-slate-200'
                }`}
                title={
                  activePage.isPhysical
                    ? 'Matches physical printed page boundary in the PDF'
                    : 'Original file format does not define physical paper pages; logically partitioned for readable inspection.'
                }
              >
                {activePage.isPhysical ? 'Physical PDF Page' : 'Logical Section'}
              </span>
            </div>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Inspecting privacy-processed document content with zero raw PII exposure.
            </p>
          </div>
        </div>

        {/* View Mode Toggle for Tabular Formats */}
        {hasTables && (
          <div className="flex items-center gap-1 bg-slate-200/70 p-1 rounded-lg self-start md:self-auto text-xs">
            <button
              type="button"
              onClick={() => setViewMode('text')}
              className={`flex items-center gap-1.5 px-3 py-1 rounded-md font-semibold transition ${
                viewMode === 'text'
                  ? 'bg-white text-slate-900 shadow-2xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Eye className="w-3.5 h-3.5" />
              <span>Document Text</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode('table')}
              className={`flex items-center gap-1.5 px-3 py-1 rounded-md font-semibold transition ${
                viewMode === 'table'
                  ? 'bg-white text-slate-900 shadow-2xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <TableIcon className="w-3.5 h-3.5" />
              <span>Table Grid ({tables.length})</span>
            </button>
          </div>
        )}
      </div>

      {/* Statistics and Action Chips Bar */}
      <div className="px-4 py-2.5 bg-slate-50 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-3 flex-wrap">
          <span className="text-slate-500 font-medium">Document Privacy Metrics:</span>
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-blue-50 text-blue-700 border border-blue-200">
            TOKENIZE: {tokenizedCount}
          </span>
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-amber-50 text-amber-700 border border-amber-200">
            MASK: {maskedCount}
          </span>
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-rose-50 text-rose-700 border border-rose-200">
            BLOCK: {blockedCount}
          </span>
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-emerald-50 text-emerald-700 border border-emerald-200">
            ALLOW: {allowedCount}
          </span>
        </div>

        <div className="flex items-center gap-2 text-slate-400 text-[11px] font-mono">
          <span>Total Detected: {entities?.total_entities || 0}</span>
          <span>•</span>
          <span>Total Document Pages: {totalPages}</span>
        </div>
      </div>

      {/* Main Paginated Display Area */}
      {viewMode === 'text' ? (
        <div className="p-5 flex-1 flex flex-col space-y-3">
          {/* Page Title & Navigation Bar */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-100">
            <div className="flex items-center gap-2">
              <span className="text-xs font-bold text-slate-800 uppercase tracking-wider">
                {activePage.pageTitle}
              </span>
              {!activePage.isPhysical && (
                <span className="flex items-center gap-1 text-[10px] text-slate-400 bg-slate-100 px-2 py-0.5 rounded">
                  <Info className="w-3 h-3 text-slate-400" />
                  Logical chunk
                </span>
              )}
            </div>

            {/* Pagination Controls */}
            <div className="flex items-center gap-2 self-start sm:self-auto">
              <button
                type="button"
                disabled={currentPage === 1}
                onClick={() => setCurrentPage(1)}
                title="First Page"
                className="p-1.5 text-slate-600 bg-white border border-slate-200 rounded hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed transition"
              >
                <ChevronsLeft className="w-4 h-4" />
              </button>

              <button
                type="button"
                disabled={currentPage === 1}
                onClick={handlePrevPage}
                title="Previous Page"
                className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-semibold text-slate-700 bg-white border border-slate-200 rounded hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed transition shadow-2xs"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
                <span>Prev</span>
              </button>

              {/* Current Page / Total Pages & Direct Jump Form */}
              <form onSubmit={handleJumpSubmit} className="flex items-center gap-1 text-xs font-medium text-slate-700">
                <span>Page</span>
                <input
                  type="text"
                  value={jumpInput}
                  onChange={(e) => setJumpInput(e.target.value)}
                  onBlur={handleJumpSubmit}
                  className="w-10 text-center py-0.5 px-1 border border-slate-300 rounded font-mono text-xs font-bold text-slate-900 focus:outline-none focus:ring-1 focus:ring-brand-500"
                />
                <span>of</span>
                <span className="font-bold text-slate-900">{totalPages}</span>
              </form>

              <button
                type="button"
                disabled={currentPage === totalPages}
                onClick={handleNextPage}
                title="Next Page"
                className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-semibold text-slate-700 bg-white border border-slate-200 rounded hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed transition shadow-2xs"
              >
                <span>Next</span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>

              <button
                type="button"
                disabled={currentPage === totalPages}
                onClick={() => setCurrentPage(totalPages)}
                title="Last Page"
                className="p-1.5 text-slate-600 bg-white border border-slate-200 rounded hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed transition"
              >
                <ChevronsRight className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Current Page Entity Summary */}
          <div className="px-3.5 py-2 bg-slate-50/80 rounded-lg border border-slate-200/80 flex items-center justify-between text-xs flex-wrap gap-2">
            <div className="flex items-center gap-2">
              <span className="text-[11px] font-semibold text-slate-600 uppercase tracking-wider flex items-center gap-1">
                <Tag className="w-3 h-3 text-slate-400" />
                Entities on this Page:
              </span>
              {entitiesOnCurrentPage.length === 0 ? (
                <span className="text-slate-400 italic text-[11px]">No sensitive entities detected on this page</span>
              ) : (
                <div className="flex items-center gap-1.5 flex-wrap">
                  {entitiesOnCurrentPage.map((item, idx) => (
                    <span
                      key={idx}
                      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${
                        item.action === 'TOKENIZE'
                          ? 'bg-blue-50 text-blue-700 border-blue-200'
                          : 'bg-amber-50 text-amber-700 border-amber-200'
                      }`}
                    >
                      {item.type} ({item.count})
                    </span>
                  ))}
                </div>
              )}
            </div>

            <span className="text-[11px] text-slate-400 font-mono">
              Characters: {activePage.content.length}
            </span>
          </div>

          {/* Paginated Text Content Box */}
          <div className="p-5 bg-slate-900 text-slate-100 rounded-xl font-mono text-xs overflow-auto min-h-[320px] max-h-[500px] whitespace-pre-wrap leading-relaxed shadow-inner select-text border border-slate-800">
            {renderPrivacyStyledContent(activePage.content)}
          </div>
        </div>
      ) : (
        /* Tabular Grid View for CSV/XLSX */
        <div className="p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-100">
            <div className="flex items-center gap-2">
              <span className="text-xs font-bold text-slate-800">
                Sheet / Table: {currentTable?.sheet_or_page || `Table ${selectedTableIdx + 1}`}
              </span>
              {tables.length > 1 && (
                <select
                  value={selectedTableIdx}
                  onChange={(e) => {
                    setSelectedTableIdx(Number(e.target.value));
                    setTablePage(1);
                  }}
                  className="px-2 py-1 text-xs border border-slate-200 rounded font-medium bg-white"
                >
                  {tables.map((t, idx) => (
                    <option key={idx} value={idx}>
                      {t.sheet_or_page || `Table ${idx + 1}`}
                    </option>
                  ))}
                </select>
              )}
            </div>

            {/* Table Row Pagination Controls */}
            <div className="flex items-center gap-2 self-start sm:self-auto text-xs">
              <button
                type="button"
                disabled={tablePage === 1}
                onClick={() => setTablePage((p) => Math.max(1, p - 1))}
                className="px-2.5 py-1 font-semibold text-slate-700 bg-white border border-slate-200 rounded hover:bg-slate-50 disabled:opacity-40 transition shadow-2xs"
              >
                Prev
              </button>
              <span className="text-slate-600 font-medium">
                Page {tablePage} of {tableTotalPages} ({tableTotalRows} rows)
              </span>
              <button
                type="button"
                disabled={tablePage === tableTotalPages}
                onClick={() => setTablePage((p) => Math.min(tableTotalPages, p + 1))}
                className="px-2.5 py-1 font-semibold text-slate-700 bg-white border border-slate-200 rounded hover:bg-slate-50 disabled:opacity-40 transition shadow-2xs"
              >
                Next
              </button>
            </div>
          </div>

          {/* Grid Table Display */}
          <div className="border border-slate-200 rounded-xl overflow-x-auto shadow-sm">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="bg-slate-100/80 border-b border-slate-200 text-slate-700 font-semibold">
                  <th className="p-2.5 w-12 text-center text-slate-400 font-mono">#</th>
                  {currentTable?.headers?.map((h, idx) => (
                    <th key={idx} className="p-2.5 font-bold uppercase tracking-wider text-[11px]">
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 font-mono">
                {tableVisibleRows.map((row, rIdx) => {
                  const globalRowIdx = (tablePage - 1) * tableRowsPerPage + rIdx + 1;
                  return (
                    <tr key={rIdx} className="hover:bg-slate-50/70 transition">
                      <td className="p-2.5 text-center text-slate-400 text-[10px] bg-slate-50/50">
                        {globalRowIdx}
                      </td>
                      {row.map((cell, cIdx) => (
                        <td key={cIdx} className="p-2.5 text-slate-800 text-xs whitespace-nowrap">
                          {renderPrivacyStyledContent(cell)}
                        </td>
                      ))}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Footer Navigation Bar */}
      <div className="p-4 bg-slate-50 border-t border-slate-100 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs text-slate-500">
        <div className="flex items-center gap-2">
          <CheckCircle className="w-4 h-4 text-emerald-500" />
          <span>Complete document processed securely for enterprise LLM analysis.</span>
        </div>

        {/* Quick jump pagination shortcuts */}
        <div className="flex items-center gap-1.5 self-end sm:self-auto">
          <span className="text-[11px] text-slate-400">Jump:</span>
          {Array.from({ length: Math.min(5, totalPages) }, (_, i) => i + 1).map((pNum) => (
            <button
              key={pNum}
              type="button"
              onClick={() => setCurrentPage(pNum)}
              className={`w-6 h-6 rounded text-xs font-mono font-bold transition ${
                currentPage === pNum
                  ? 'bg-brand-600 text-white'
                  : 'bg-white border border-slate-200 text-slate-600 hover:bg-slate-100'
              }`}
            >
              {pNum}
            </button>
          ))}
          {totalPages > 5 && <span className="text-slate-400">...</span>}
          {totalPages > 5 && (
            <button
              type="button"
              onClick={() => setCurrentPage(totalPages)}
              className={`px-1.5 h-6 rounded text-xs font-mono font-bold transition ${
                currentPage === totalPages
                  ? 'bg-brand-600 text-white'
                  : 'bg-white border border-slate-200 text-slate-600 hover:bg-slate-100'
              }`}
            >
              {totalPages}
            </button>
          )}
        </div>
      </div>
    </div>
  );
};

export default PaginatedDocumentViewer;
