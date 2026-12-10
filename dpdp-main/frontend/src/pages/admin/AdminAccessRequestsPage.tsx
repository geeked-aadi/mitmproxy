import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { adminApi } from '../../services/api';
import { useToast } from '../../context/ToastContext';
import { getErrorMessage } from '../../services/apiClient';
import { AccessRequestResponse, PolicyAction } from '../../types/api';
import { StatusBadge } from '../../components/StatusBadge';
import { formatDate } from '../../utils/formatters';
import {
  FileText,
  CheckCircle2,
  XCircle,
  Clock,
  Eye,
  Check,
  X,
  Filter,
  ShieldCheck,
  AlertTriangle,
} from 'lucide-react';

const ACTIONS: PolicyAction[] = ['TOKENIZE', 'MASK', 'BLOCK', 'ALLOW'];

export const AdminAccessRequestsPage: React.FC = () => {
  const [requests, setRequests] = useState<AccessRequestResponse[]>([]);
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [loading, setLoading] = useState(true);

  // Review modal state
  const [selectedRequest, setSelectedRequest] = useState<AccessRequestResponse | null>(null);
  const [selectiveActions, setSelectiveActions] = useState<Record<string, PolicyAction>>({});
  const [selectedEntityKeys, setSelectedEntityKeys] = useState<string[]>([]);
  const [reviewNotes, setReviewNotes] = useState('');
  const [rejectionReason, setRejectionReason] = useState('');
  const [isRejecting, setIsRejecting] = useState(false);
  const [actionLoading, setActionLoading] = useState(false);

  const { showToast } = useToast();
  const [searchParams] = useSearchParams();

  const fetchRequests = async () => {
    setLoading(true);
    try {
      const filter = statusFilter === 'ALL' ? undefined : statusFilter;
      const resp = await adminApi.listAccessRequests(filter);
      setRequests(resp.requests || []);

      // If URL param open=<request_id> is set, open it
      const openId = searchParams.get('open');
      if (openId && !selectedRequest) {
        const match = resp.requests?.find((r) => r.request_id === openId);
        if (match) {
          openReviewModal(match);
        }
      }
    } catch (err) {
      showToast(getErrorMessage(err, 'Failed to load requests'), 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchRequests();
  }, [statusFilter]);

  const openReviewModal = (req: AccessRequestResponse) => {
    setSelectedRequest(req);
    setSelectiveActions({ ...req.requested_actions });
    setSelectedEntityKeys([...req.requested_entities]);
    setReviewNotes('');
    setRejectionReason('');
    setIsRejecting(false);
  };

  const handleToggleSelectEntity = (etype: string) => {
    if (selectedEntityKeys.includes(etype)) {
      setSelectedEntityKeys((prev) => prev.filter((k) => k !== etype));
    } else {
      setSelectedEntityKeys((prev) => [...prev, etype]);
    }
  };

  const handleActionChange = (etype: string, action: PolicyAction) => {
    setSelectiveActions((prev) => ({ ...prev, [etype]: action }));
  };

  const handleApprove = async () => {
    if (!selectedRequest) return;
    if (selectedEntityKeys.length === 0) {
      showToast('Select at least one entity to approve', 'error');
      return;
    }

    // Build the approved_actions map for only selected entities
    const approvedMap: Record<string, PolicyAction> = {};
    for (const k of selectedEntityKeys) {
      approvedMap[k] = selectiveActions[k] || 'TOKENIZE';
    }

    setActionLoading(true);
    try {
      await adminApi.approveAccessRequest(selectedRequest.request_id, {
        approved_actions: approvedMap,
        review_notes: reviewNotes.trim() || undefined,
      });
      showToast('Access request approved and enterprise permissions granted', 'success');
      setSelectedRequest(null);
      fetchRequests();
    } catch (err) {
      showToast(getErrorMessage(err, 'Failed to approve request'), 'error');
    } finally {
      setActionLoading(false);
    }
  };

  const handleReject = async () => {
    if (!selectedRequest) return;
    if (!rejectionReason.trim() || rejectionReason.trim().length < 3) {
      showToast('Please provide a rejection reason (min 3 characters)', 'error');
      return;
    }

    setActionLoading(true);
    try {
      await adminApi.rejectAccessRequest(selectedRequest.request_id, {
        reason: rejectionReason.trim(),
      });
      showToast('Access request rejected', 'info');
      setSelectedRequest(null);
      fetchRequests();
    } catch (err) {
      showToast(getErrorMessage(err, 'Failed to reject request'), 'error');
    } finally {
      setActionLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Page Title & Filter Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-slate-900 tracking-tight">
            Access Request Management
          </h2>
          <p className="text-xs text-slate-500 mt-1">
            Review, selectively approve, or reject tenant PII & data processing access requests.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Filter className="w-4 h-4 text-slate-400" />
          <span className="text-xs font-medium text-slate-600">Filter:</span>
          {['ALL', 'PENDING', 'APPROVED', 'REJECTED'].map((st) => (
            <button
              key={st}
              onClick={() => setStatusFilter(st)}
              className={`px-3 py-1 text-xs font-semibold rounded-lg border transition ${
                statusFilter === st
                  ? 'bg-brand-600 text-white border-brand-600'
                  : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50'
              }`}
            >
              {st}
            </button>
          ))}
        </div>
      </div>

      {/* Main Table */}
      <div className="bg-white rounded-xl border border-slate-200/80 shadow-sm overflow-hidden">
        {loading ? (
          <div className="p-12 text-center text-xs text-slate-400">Loading requests...</div>
        ) : requests.length === 0 ? (
          <div className="p-12 text-center">
            <FileText className="w-10 h-10 text-slate-300 mx-auto mb-2" />
            <h3 className="text-sm font-semibold text-slate-800">No requests found</h3>
            <p className="text-xs text-slate-400 mt-1">No requests match the selected status filter.</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-slate-50/75 border-b border-slate-200 text-slate-500 font-semibold uppercase tracking-wider text-[11px]">
                  <th className="py-3 px-4">Request ID</th>
                  <th className="py-3 px-4">Enterprise ID</th>
                  <th className="py-3 px-4">Purpose</th>
                  <th className="py-3 px-4">Entities</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Submitted</th>
                  <th className="py-3 px-4 text-right">Decision</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-slate-700">
                {requests.map((req) => (
                  <tr key={req.request_id} className="hover:bg-slate-50/60 transition">
                    <td className="py-3 px-4 font-mono font-medium text-slate-900">
                      {req.request_id.slice(0, 8)}...
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-500">
                      {req.enterprise_id.slice(0, 8)}...
                    </td>
                    <td className="py-3 px-4 font-semibold text-slate-900">
                      {req.purpose}
                    </td>
                    <td className="py-3 px-4">
                      <span className="font-medium text-slate-600 bg-slate-100 px-2 py-0.5 rounded text-[11px] font-mono">
                        {req.requested_entities.length} entities
                      </span>
                    </td>
                    <td className="py-3 px-4">
                      <StatusBadge status={req.status} />
                    </td>
                    <td className="py-3 px-4 text-slate-500">
                      {formatDate(req.created_at)}
                    </td>
                    <td className="py-3 px-4 text-right">
                      {req.status === 'PENDING' ? (
                        <button
                          onClick={() => openReviewModal(req)}
                          className="inline-flex items-center gap-1.5 text-xs font-semibold text-white bg-brand-600 hover:bg-brand-700 px-3 py-1 rounded-md shadow-xs transition"
                        >
                          Review & Decide
                        </button>
                      ) : (
                        <button
                          onClick={() => openReviewModal(req)}
                          className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-600 hover:text-slate-900 bg-slate-100 hover:bg-slate-200/80 px-2.5 py-1 rounded-md transition"
                        >
                          <Eye className="w-3.5 h-3.5" />
                          View Record
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Decision / Inspection Modal */}
      {selectedRequest && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-white rounded-xl max-w-2xl w-full border border-slate-200 shadow-xl overflow-hidden animate-in fade-in zoom-in-95 duration-150 max-h-[90vh] flex flex-col">
            {/* Modal Header */}
            <div className="p-5 border-b border-slate-100 flex items-center justify-between shrink-0">
              <div>
                <div className="flex items-center gap-2.5">
                  <h3 className="text-sm font-bold text-slate-900">
                    {selectedRequest.status === 'PENDING' ? 'Review Access Request' : 'Access Request Audit'}
                  </h3>
                  <StatusBadge status={selectedRequest.status} />
                </div>
                <p className="text-[11px] font-mono text-slate-400 mt-0.5">
                  Request: {selectedRequest.request_id} • Tenant: {selectedRequest.enterprise_id}
                </p>
              </div>
              <button
                onClick={() => setSelectedRequest(null)}
                className="text-slate-400 hover:text-slate-600 p-1 rounded-lg hover:bg-slate-100 transition"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-6 space-y-6 overflow-y-auto text-xs flex-1">
              <div className="grid grid-cols-2 gap-4">
                <div className="p-3 bg-slate-50 rounded-lg border border-slate-200/60">
                  <span className="text-[11px] font-semibold text-slate-500 uppercase tracking-wider block mb-1">
                    Purpose
                  </span>
                  <span className="font-bold text-slate-900 text-sm">{selectedRequest.purpose}</span>
                </div>
                <div className="p-3 bg-slate-50 rounded-lg border border-slate-200/60">
                  <span className="text-[11px] font-semibold text-slate-500 uppercase tracking-wider block mb-1">
                    Submitted Date
                  </span>
                  <span className="font-medium text-slate-800">{formatDate(selectedRequest.created_at)}</span>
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

              {/* Entity Approval Configuration */}
              <div>
                <div className="flex items-center justify-between mb-2">
                  <h4 className="font-semibold text-slate-700 uppercase tracking-wider text-[11px]">
                    Requested Entities & Approval Control
                  </h4>
                  {selectedRequest.status === 'PENDING' && (
                    <span className="text-[11px] text-slate-500">
                      Check items to approve; customize actions if necessary.
                    </span>
                  )}
                </div>

                <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg overflow-hidden">
                  {selectedRequest.requested_entities.map((etype) => {
                    const isChecked = selectedEntityKeys.includes(etype);
                    const currentAction = selectiveActions[etype] || 'TOKENIZE';
                    const isPending = selectedRequest.status === 'PENDING';

                    return (
                      <div
                        key={etype}
                        className={`p-3 flex items-center justify-between transition ${
                          isChecked ? 'bg-white' : 'bg-slate-50/50 text-slate-400'
                        }`}
                      >
                        <div className="flex items-center gap-3">
                          {isPending && (
                            <input
                              type="checkbox"
                              checked={isChecked}
                              onChange={() => handleToggleSelectEntity(etype)}
                              className="rounded border-slate-300 text-brand-600 focus:ring-brand-500 w-4 h-4 cursor-pointer"
                            />
                          )}
                          <span className="font-mono font-bold text-slate-900">{etype}</span>
                        </div>

                        {isPending ? (
                          <div className="flex items-center gap-2">
                            <span className="text-[11px] text-slate-400">Action:</span>
                            <select
                              disabled={!isChecked}
                              value={currentAction}
                              onChange={(e) => handleActionChange(etype, e.target.value as PolicyAction)}
                              className="text-xs font-semibold bg-white border border-slate-200 rounded-md px-2 py-1 text-slate-800 focus:outline-none focus:ring-2 focus:ring-brand-500/20 focus:border-brand-600 disabled:opacity-50 cursor-pointer"
                            >
                              {ACTIONS.map((a) => (
                                <option key={a} value={a}>
                                  {a}
                                </option>
                              ))}
                            </select>
                          </div>
                        ) : (
                          <StatusBadge status={selectedRequest.requested_actions[etype] || 'TOKENIZE'} />
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Decision Section for PENDING */}
              {selectedRequest.status === 'PENDING' && (
                <div className="pt-4 border-t border-slate-100 space-y-4">
                  {!isRejecting ? (
                    <div>
                      <label className="block text-[11px] font-semibold text-slate-700 uppercase tracking-wider mb-1.5">
                        Approval Notes (Optional)
                      </label>
                      <input
                        type="text"
                        value={reviewNotes}
                        onChange={(e) => setReviewNotes(e.target.value)}
                        placeholder="e.g., Approved for verified loan underwriting workflow."
                        className="w-full p-2.5 bg-white border border-slate-200 rounded-lg text-xs text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-brand-500/20 focus:border-brand-600 transition"
                      />
                    </div>
                  ) : (
                    <div className="p-4 bg-rose-50/70 border border-rose-200/80 rounded-lg space-y-2">
                      <div className="flex items-center gap-2 text-rose-800 font-semibold text-xs">
                        <AlertTriangle className="w-4 h-4 text-rose-600 shrink-0" />
                        <span>Rejection Reason (Required)</span>
                      </div>
                      <textarea
                        required
                        rows={2}
                        value={rejectionReason}
                        onChange={(e) => setRejectionReason(e.target.value)}
                        placeholder="Explain why this request is being rejected (recorded in audit log)..."
                        className="w-full p-2.5 bg-white border border-rose-300 rounded-lg text-xs text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-rose-500/20 focus:border-rose-600 transition"
                      />
                    </div>
                  )}
                </div>
              )}

              {/* Reviewer record for non-PENDING */}
              {selectedRequest.status !== 'PENDING' && (
                <div className="p-4 rounded-lg bg-slate-50 border border-slate-200 space-y-1.5">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="font-semibold text-slate-500 uppercase tracking-wider">
                      Reviewed by {selectedRequest.reviewed_by ? `Admin (${selectedRequest.reviewed_by.slice(0, 8)})` : 'Admin'}
                    </span>
                    <span className="text-slate-400 font-mono">
                      {formatDate(selectedRequest.reviewed_at)}
                    </span>
                  </div>
                  <p className="text-xs text-slate-700">
                    <strong>Recorded Note:</strong> {selectedRequest.review_notes || 'No note recorded'}
                  </p>
                </div>
              )}
            </div>

            {/* Modal Footer */}
            <div className="p-4 bg-slate-50 border-t border-slate-100 flex items-center justify-between shrink-0">
              <button
                type="button"
                onClick={() => setSelectedRequest(null)}
                className="px-4 py-2 bg-white border border-slate-200 text-slate-700 text-xs font-semibold rounded-lg hover:bg-slate-50 transition"
              >
                Close
              </button>

              {selectedRequest.status === 'PENDING' && (
                <div className="flex items-center gap-2">
                  {!isRejecting ? (
                    <>
                      <button
                        type="button"
                        onClick={() => setIsRejecting(true)}
                        className="px-4 py-2 border border-rose-200 text-rose-700 hover:bg-rose-50 text-xs font-semibold rounded-lg transition"
                      >
                        Reject...
                      </button>
                      <button
                        type="button"
                        disabled={actionLoading}
                        onClick={handleApprove}
                        className="inline-flex items-center gap-1.5 px-5 py-2 bg-brand-600 hover:bg-brand-700 text-white text-xs font-semibold rounded-lg shadow-sm transition disabled:opacity-60"
                      >
                        {actionLoading ? (
                          <div className="w-3.5 h-3.5 border-2 border-white border-t-transparent rounded-full animate-spin" />
                        ) : (
                          <>
                            <Check className="w-3.5 h-3.5" />
                            <span>Approve Permissions ({selectedEntityKeys.length})</span>
                          </>
                        )}
                      </button>
                    </>
                  ) : (
                    <>
                      <button
                        type="button"
                        onClick={() => setIsRejecting(false)}
                        className="px-4 py-2 text-xs font-medium text-slate-600 hover:bg-slate-100 rounded-lg transition"
                      >
                        Cancel Rejection
                      </button>
                      <button
                        type="button"
                        disabled={actionLoading}
                        onClick={handleReject}
                        className="inline-flex items-center gap-1.5 px-4 py-2 bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold rounded-lg shadow-sm transition disabled:opacity-60"
                      >
                        {actionLoading ? (
                          <div className="w-3.5 h-3.5 border-2 border-white border-t-transparent rounded-full animate-spin" />
                        ) : (
                          <>
                            <X className="w-3.5 h-3.5" />
                            <span>Confirm Rejection</span>
                          </>
                        )}
                      </button>
                    </>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
