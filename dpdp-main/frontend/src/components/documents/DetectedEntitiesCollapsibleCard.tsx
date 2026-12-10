import React, { useState, useMemo } from 'react';
import {
  Tag,
  ChevronDown,
  ChevronUp,
  ChevronLeft,
  ChevronRight,
  Search,
  Filter,
  CheckCircle,
  Shield,
  Layers,
} from 'lucide-react';
import { DocumentEntityResponse, DetectedDocumentEntity } from '../../types/api';

interface DetectedEntitiesCollapsibleCardProps {
  entities: DocumentEntityResponse;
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

export const DetectedEntitiesCollapsibleCard: React.FC<DetectedEntitiesCollapsibleCardProps> = ({
  entities,
}) => {
  const [isExpanded, setIsExpanded] = useState<boolean>(false);
  const [searchFilter, setSearchFilter] = useState<string>('');
  const [selectedTypeFilter, setSelectedTypeFilter] = useState<string | null>(null);
  const [currentPage, setCurrentPage] = useState<number>(1);
  const pageSize = 30;

  const allItems: DetectedDocumentEntity[] = entities.entities || [];
  const totalCount = entities.total_entities ?? allItems.length;

  // Compute summary of entity types and counts
  const typeCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const item of allItems) {
      counts[item.entity_type] = (counts[item.entity_type] || 0) + 1;
    }
    return counts;
  }, [allItems]);

  // Compute summary of privacy actions applied
  const actionCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const item of allItems) {
      counts[item.policy_action] = (counts[item.policy_action] || 0) + 1;
    }
    return counts;
  }, [allItems]);

  // Filter items for expanded view (by search query or selected type filter)
  const filteredItems = useMemo(() => {
    return allItems.filter((item) => {
      if (selectedTypeFilter && item.entity_type !== selectedTypeFilter) {
        return false;
      }
      if (searchFilter.trim()) {
        const query = searchFilter.toLowerCase();
        const matchesType = item.entity_type.toLowerCase().includes(query);
        const matchesSource = (item.source || '').toLowerCase().includes(query);
        const matchesPreview = (item.masked_preview || '').toLowerCase().includes(query);
        const matchesAction = (item.policy_action || '').toLowerCase().includes(query);
        return matchesType || matchesSource || matchesPreview || matchesAction;
      }
      return true;
    });
  }, [allItems, searchFilter, selectedTypeFilter]);

  // Paginated slice for smooth rendering of large datasets
  const totalPages = Math.max(1, Math.ceil(filteredItems.length / pageSize));
  const validCurrentPage = Math.min(currentPage, totalPages);
  const paginatedItems = useMemo(() => {
    const start = (validCurrentPage - 1) * pageSize;
    return filteredItems.slice(start, start + pageSize);
  }, [filteredItems, validCurrentPage, pageSize]);

  return (
    <div className="bg-white rounded-xl border border-slate-200/90 shadow-sm overflow-hidden transition-all duration-200">
      {/* --------------------------------------------------------------------- */}
      {/* 1. Header with Total Count and Expand/Collapse Button */}
      {/* --------------------------------------------------------------------- */}
      <div className="p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-slate-50/70 border-b border-slate-100">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-brand-50 border border-brand-200 flex items-center justify-center text-brand-600 shrink-0">
            <Tag className="w-4 h-4" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h4 className="text-sm font-bold text-slate-900 tracking-tight">
                Detected Entities ({totalCount})
              </h4>
              <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-white text-slate-600 border border-slate-200 shadow-2xs">
                {Object.keys(typeCounts).length} Distinct Types
              </span>
            </div>
            <p className="text-[11px] text-slate-500 mt-0.5">
              Consolidated enterprise PII detection and DPDP policy sanitization registry.
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={() => setIsExpanded(!isExpanded)}
          className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg border border-slate-200 text-xs font-semibold text-slate-700 bg-white hover:bg-slate-50 transition-colors shadow-2xs self-start sm:self-auto cursor-pointer"
        >
          <span>{isExpanded ? 'Collapse' : `Expand Details (${totalCount})`}</span>
          {isExpanded ? (
            <ChevronUp className="w-3.5 h-3.5 text-slate-500" />
          ) : (
            <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
          )}
        </button>
      </div>

      {/* --------------------------------------------------------------------- */}
      {/* 2. Summary of Entity Types & Action Counts (Visible in both states) */}
      {/* --------------------------------------------------------------------- */}
      <div className="p-4 sm:p-5 space-y-3 bg-white">
        {totalCount === 0 ? (
          <p className="text-xs text-slate-400 italic py-1">
            No sensitive entities or business fields detected in document text.
          </p>
        ) : (
          <div className="space-y-2.5">
            {/* Entity Types Breakdown */}
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mr-1">
                Types:
              </span>
              {Object.entries(typeCounts).map(([type, count]) => {
                const isSelected = selectedTypeFilter === type;
                return (
                  <button
                    key={type}
                    type="button"
                    onClick={() => {
                      if (!isExpanded) setIsExpanded(true);
                      setSelectedTypeFilter(isSelected ? null : type);
                      setCurrentPage(1);
                    }}
                    title={isExpanded ? 'Click to filter details' : 'Click to expand and view this type'}
                    className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-mono transition-all cursor-pointer ${
                      isSelected
                        ? 'bg-brand-600 text-white shadow-2xs font-bold'
                        : 'bg-slate-100 hover:bg-slate-200 text-slate-700 border border-slate-200/70'
                    }`}
                  >
                    <span>{type}</span>
                    <span
                      className={`text-[10px] px-1.5 py-0.2 rounded-full font-bold ${
                        isSelected ? 'bg-brand-700 text-white' : 'bg-white text-slate-600'
                      }`}
                    >
                      {count}
                    </span>
                  </button>
                );
              })}
              {selectedTypeFilter && (
                <button
                  type="button"
                  onClick={() => setSelectedTypeFilter(null)}
                  className="text-[11px] text-brand-600 hover:text-brand-800 font-medium underline ml-1 cursor-pointer"
                >
                  Clear Filter
                </button>
              )}
            </div>

            {/* Privacy Actions Summary Pills */}
            <div className="flex flex-wrap items-center gap-2 pt-1 border-t border-slate-100 text-[11px]">
              <span className="font-semibold text-slate-400 uppercase tracking-wider">
                Policy Actions:
              </span>
              {Object.entries(actionCounts).map(([act, cnt]) => (
                <span
                  key={act}
                  className={`px-2 py-0.5 rounded font-mono font-semibold border ${getActionBadgeColor(
                    act
                  )}`}
                >
                  {act}: {cnt}
                </span>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* --------------------------------------------------------------------- */}
      {/* 3. Expanded Section: Detailed Entity Cards with Large Dataset Support */}
      {/* --------------------------------------------------------------------- */}
      {isExpanded && totalCount > 0 && (
        <div className="border-t border-slate-100 bg-slate-50/50 p-4 sm:p-5 space-y-4 animate-fade-in">
          {/* Controls Bar: Search & Pagination Controls */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-white p-3 rounded-lg border border-slate-200/80 shadow-2xs">
            {/* Search filter */}
            <div className="relative flex-1 max-w-sm">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchFilter}
                onChange={(e) => {
                  setSearchFilter(e.target.value);
                  setCurrentPage(1);
                }}
                placeholder="Search type, preview text, or source..."
                className="w-full pl-8 pr-3 py-1.5 text-xs border border-slate-200 rounded-md focus:outline-none focus:ring-1 focus:ring-brand-500 bg-slate-50/50 focus:bg-white"
              />
            </div>

            {/* Pagination Controls */}
            <div className="flex items-center gap-2 self-start sm:self-auto text-xs text-slate-600">
              <span className="font-mono text-[11px] text-slate-500">
                Showing {filteredItems.length === 0 ? 0 : (validCurrentPage - 1) * pageSize + 1}-
                {Math.min(validCurrentPage * pageSize, filteredItems.length)} of {filteredItems.length}
              </span>

              <div className="flex items-center gap-1">
                <button
                  type="button"
                  onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                  disabled={validCurrentPage <= 1}
                  className="p-1 rounded border border-slate-200 text-slate-600 hover:bg-slate-100 disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
                  title="Previous Page"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                </button>

                <span className="font-mono font-semibold px-2 text-slate-800">
                  {validCurrentPage} / {totalPages}
                </span>

                <button
                  type="button"
                  onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                  disabled={validCurrentPage >= totalPages}
                  className="p-1 rounded border border-slate-200 text-slate-600 hover:bg-slate-100 disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
                  title="Next Page"
                >
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          </div>

          {/* Detailed Entity Cards Grid (Virtual-friendly internal scrolling container) */}
          <div className="max-h-[500px] overflow-y-auto pr-1">
            {filteredItems.length === 0 ? (
              <div className="p-8 text-center text-slate-400 text-xs italic bg-white rounded-lg border border-slate-200">
                No detected entities match the filter criteria.
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
                {paginatedItems.map((item, idx) => {
                  const globalIdx = (validCurrentPage - 1) * pageSize + idx + 1;
                  return (
                    <div
                      key={idx}
                      className="p-3 bg-white border border-slate-200/90 rounded-lg text-xs space-y-1.5 shadow-2xs hover:border-slate-300 transition-colors"
                    >
                      {/* Top Row: Entity Type & Action Badge */}
                      <div className="flex items-center justify-between gap-1">
                        <div className="flex items-center gap-1.5 overflow-hidden">
                          <span className="font-mono text-[10px] text-slate-400">#{globalIdx}</span>
                          <span className="font-mono font-bold text-slate-900 bg-slate-100 px-2 py-0.5 rounded border border-slate-200 truncate">
                            {item.entity_type}
                          </span>
                        </div>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-semibold border shrink-0 ${getActionBadgeColor(
                            item.policy_action
                          )}`}
                        >
                          {item.policy_action}
                        </span>
                      </div>

                      {/* Middle Row: Source & Confidence */}
                      <div className="flex items-center justify-between text-slate-500 text-[11px]">
                        <span>Source: {item.source}</span>
                        <span className="font-mono">
                          Confidence: {(item.confidence * 100).toFixed(0)}%
                        </span>
                      </div>

                      {/* Bottom Row: Sanitized Preview */}
                      <div className="pt-1.5 border-t border-slate-100 flex items-center justify-between">
                        <span className="text-slate-400 text-[10px] uppercase font-semibold">
                          Preview:
                        </span>
                        <span className="font-mono text-slate-800 font-medium text-[11px] truncate max-w-[200px]" title={item.masked_preview}>
                          {item.masked_preview}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

export default DetectedEntitiesCollapsibleCard;
