import React, { useEffect, useState } from 'react';
import { enterpriseApi } from '../../services/api';
import { AccessRequestResponse } from '../../types/api';
import { StatusBadge } from '../../components/StatusBadge';
import { formatDate } from '../../utils/formatters';
import {
  FileText,
  AlertCircle,
  Clock,
  CheckCircle2,
  XCircle,
  Eye,
  X,
  ShieldAlert,
} from 'lucide-react';

export const RequestTrackingPage: React.FC = () => {
  const [requests, setRequests] = useState<AccessRequestResponse[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedRequest, setSelectedRequest] = useState<AccessRequestResponse | null>(null);

  useEffect(() => {
    const fetchRequests = async () => {
      try {
        const resp = await enterpriseApi.listAccessRequests();
        setRequests(resp.requests || []);
      } catch (err) {
        console.error('Failed to load access requests', err);
      } finally {
        setLoading(false);
      }
    };
    fetchRequests();
  }, []);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className="text-xl font-bold text-slate-900 tracking-tight">
          Access Requests History
        </h2>
        <p className="text-xs text-slate-500 mt-1">
          Track the approval status and administrative audit decisions for all submitted requests.
        </p>
      </div>

      {/* Main Table Card */}
      <div className="bg-white rounded-xl border border-slate-200/80 shadow-sm overflow-hidden">
        {loading ? (
          <div className="p-12 text-center text-xs text-slate-400">Loading requests...</div>
        ) : requests.length === 0 ? (
          <div className="p-12 text-center">
            <FileText className="w-10 h-10 text-slate-300 mx-auto mb-2" />
            <h3 className="text-sm font-semibold text-slate-800">No requests submitted</h3>
            <p className="text-xs text-slate-400 mt-1">
              Your organization has not submitted any data access requests yet.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-slate-50/75 border-b border-slate-200 text-slate-500 font-semibold uppercase tracking-wider text-[11px]">
                  <th className="py-3 px-4">Request ID</th>
                  <th className="py-3 px-4">Purpose</th>
                  <th className="py-3 px-4">Entities</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Submitted</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-slate-700">
                {requests.map((req) => (
                  <tr key={req.request_id} className="hover:bg-slate-50/60 transition">
                    <td className="py-3 px-4 font-mono font-medium text-slate-900">
                      {req.request_id.slice(0, 8)}...
                    </td>
                    <td className="py-3 px-4 font-semibold text-slate-900">
                      {req.purpose}
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex flex-wrap gap-1 max-w-xs">
                        {req.requested_entities.slice(0, 3).map((e) => (
                          <span
                            key={e}
                            className="bg-slate-100 text-slate-600 px-1.5 py-0.5 rounded text-[10px] font-mono"
                          >
                            {e}
                          </span>
                        ))}
                        {req.requested_entities.length > 3 && (
                          <span className="text-[10px] text-slate-400 font-medium">
                            +{req.requested_entities.length - 3} more
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <StatusBadge status={req.status} />
                    </td>
                    <td className="py-3 px-4 text-slate-500 font-medium">
                      {formatDate(req.created_at)}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        onClick={() => setSelectedRequest(req)}
                        className="inline-flex items-center gap-1.5 text-xs font-semibold text-brand-600 hover:text-brand-800 bg-brand-50 hover:bg-brand-100/70 px-2.5 py-1 rounded-md transition"
                      >
                        <Eye className="w-3.5 h-3.5" />
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Detail Modal */}
      {selectedRequest && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-white rounded-xl max-w-xl w-full border border-slate-200 shadow-xl overflow-hidden animate-in fade-in zoom-in-95 duration-150">
            <div className="p-5 border-b border-slate-100 flex items-center justify-between">
              <div>
                <h3 className="text-sm font-bold text-slate-900">Access Request Details</h3>
                <p className="text-[11px] font-mono text-slate-400 mt-0.5">
                  ID: {selectedRequest.request_id}
                </p>
              </div>
              <button
                onClick={() => setSelectedRequest(null)}
                className="text-slate-400 hover:text-slate-600 p-1 rounded-lg hover:bg-slate-100 transition"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-6 space-y-5 text-xs">
              <div className="grid grid-cols-2 gap-4">
                <div className="p-3 bg-slate-50 rounded-lg border border-slate-200/60">
                  <span className="text-[11px] font-semibold text-slate-500 uppercase tracking-wider block mb-1">
                    Status
                  </span>
                  <StatusBadge status={selectedRequest.status} />
                </div>
                <div className="p-3 bg-slate-50 rounded-lg border border-slate-200/60">
                  <span className="text-[11px] font-semibold text-slate-500 uppercase tracking-wider block mb-1">
                    Purpose
                  </span>
                  <span className="font-bold text-slate-900">{selectedRequest.purpose}</span>
                </div>
              </div>

              <div>
                <h4 className="font-semibold text-slate-700 uppercase tracking-wider text-[11px] mb-2">
                  Requested Entities & Actions
                </h4>
                <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg overflow-hidden">
                  {selectedRequest.requested_entities.map((etype) => (
                    <div key={etype} className="p-2.5 flex items-center justify-between">
                      <span className="font-mono font-medium text-slate-900">{etype}</span>
                      <StatusBadge status={selectedRequest.requested_actions[etype] || 'TOKENIZE'} />
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <h4 className="font-semibold text-slate-700 uppercase tracking-wider text-[11px] mb-1">
                  Business Justification
                </h4>
                <p className="bg-slate-50 p-3 rounded-lg border border-slate-200/60 text-slate-700 italic">
                  "{selectedRequest.justification}"
                </p>
              </div>

              {/* Review / Decision Info */}
              {selectedRequest.status !== 'PENDING' && (
                <div className="p-4 rounded-lg border space-y-2 bg-slate-50/70 border-slate-200">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="font-semibold text-slate-500 uppercase tracking-wider">
                      Reviewer Decision
                    </span>
                    <span className="text-slate-400 font-mono">
                      {formatDate(selectedRequest.reviewed_at)}
                    </span>
                  </div>

                  {selectedRequest.status === 'REJECTED' ? (
                    <div className="flex items-start gap-2.5 text-rose-800 text-xs mt-1">
                      <XCircle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
                      <div>
                        <strong className="font-semibold">Rejection Reason:</strong>{' '}
                        <span>{selectedRequest.review_notes || 'No reason specified'}</span>
                      </div>
                    </div>
                  ) : (
                    <div className="flex items-start gap-2.5 text-emerald-800 text-xs mt-1">
                      <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
                      <div>
                        <strong className="font-semibold">Administrator Notes:</strong>{' '}
                        <span>{selectedRequest.review_notes || 'Approved as requested'}</span>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>

            <div className="p-4 bg-slate-50 border-t border-slate-100 text-right">
              <button
                onClick={() => setSelectedRequest(null)}
                className="px-4 py-2 bg-white border border-slate-200 text-slate-700 text-xs font-semibold rounded-lg hover:bg-slate-50 transition"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
