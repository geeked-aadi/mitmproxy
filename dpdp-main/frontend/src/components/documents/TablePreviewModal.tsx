import React, { useState } from 'react';
import { X, Table, FileSpreadsheet } from 'lucide-react';
import { TableStructure } from '../../types/api';

interface TablePreviewModalProps {
  tables: TableStructure[];
  isOpen: boolean;
  onClose: () => void;
  filename: string;
}

export const TablePreviewModal: React.FC<TablePreviewModalProps> = ({
  tables,
  isOpen,
  onClose,
  filename,
}) => {
  const [activeTableIndex, setActiveTableIndex] = useState<number>(0);

  if (!isOpen || tables.length === 0) return null;

  const currentTable = tables[activeTableIndex] || tables[0];

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-sm animate-fade-in">
      <div className="bg-white rounded-xl shadow-xl border border-slate-200 w-full max-w-4xl max-h-[85vh] flex flex-col overflow-hidden">
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-100 flex items-center justify-between bg-slate-50">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-brand-100 text-brand-700 flex items-center justify-center">
              <FileSpreadsheet className="w-4 h-4" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-900">Extracted Tabular Data</h3>
              <p className="text-xs text-slate-500">{filename} ({tables.length} table(s) extracted)</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-slate-600 p-1 rounded-lg hover:bg-slate-200/60 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Tab Selector if multiple tables */}
        {tables.length > 1 && (
          <div className="px-6 py-2.5 border-b border-slate-200 bg-white flex gap-2 overflow-x-auto">
            {tables.map((t, idx) => (
              <button
                key={idx}
                onClick={() => setActiveTableIndex(idx)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap ${
                  activeTableIndex === idx
                    ? 'bg-brand-50 text-brand-700 border border-brand-200'
                    : 'text-slate-600 hover:bg-slate-100 border border-transparent'
                }`}
              >
                {t.sheet_or_page || `Table ${idx + 1}`}
              </button>
            ))}
          </div>
        )}

        {/* Table Content */}
        <div className="p-6 overflow-auto flex-1">
          <div className="border border-slate-200 rounded-lg overflow-hidden shadow-xs">
            <table className="min-w-full divide-y divide-slate-200 text-xs">
              <thead className="bg-slate-100 text-slate-700 font-semibold">
                <tr>
                  {currentTable.headers.map((h, i) => (
                    <th key={i} className="px-4 py-2.5 text-left border-r border-slate-200 last:border-r-0">
                      {h || `Column ${i + 1}`}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 bg-white">
                {currentTable.rows.length === 0 ? (
                  <tr>
                    <td
                      colSpan={currentTable.headers.length || 1}
                      className="px-4 py-6 text-center text-slate-400 italic"
                    >
                      No data rows in this table.
                    </td>
                  </tr>
                ) : (
                  currentTable.rows.map((row, rIdx) => (
                    <tr key={rIdx} className="hover:bg-slate-50/70 transition-colors">
                      {row.map((cell, cIdx) => (
                        <td
                          key={cIdx}
                          className="px-4 py-2 text-slate-800 border-r border-slate-100 last:border-r-0 whitespace-pre-wrap"
                        >
                          {cell}
                        </td>
                      ))}
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Footer */}
        <div className="px-6 py-3 border-t border-slate-100 bg-slate-50 flex justify-between items-center text-xs text-slate-500">
          <span>Row count: {currentTable.rows.length}</span>
          <button
            onClick={onClose}
            className="px-4 py-2 bg-slate-200 hover:bg-slate-300 text-slate-800 rounded-lg font-medium transition-colors"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
