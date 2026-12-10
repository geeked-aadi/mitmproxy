import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../../context/AuthContext';
import { enterpriseApi } from '../../services/api';
import {
  AccessRequestResponse,
  EnterprisePermissionResponse,
} from '../../types/api';
import { StatusBadge } from '../../components/StatusBadge';
import { formatDate } from '../../utils/formatters';
import {
  FileText,
  KeyRound,
  Clock,
  CheckCircle2,
  AlertCircle,
  FilePlus2,
  Building2,
  ShieldAlert,
} from 'lucide-react';

export const EnterpriseDashboard: React.FC = () => {
  const { user } = useAuth();
  const [requests, setRequests] = useState<AccessRequestResponse[]>([]);
  const [permissions, setPermissions] = useState<EnterprisePermissionResponse[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchData = async () => {
      try {
        const [reqRes, permRes] = await Promise.all([
          enterpriseApi.listAccessRequests(),
          enterpriseApi.listPermissions(),
        ]);
        setRequests(reqRes.requests || []);
        setPermissions(permRes || []);
      } catch (err) {
        console.error('Failed to load enterprise dashboard', err);
      } finally {
        setLoading(false);
      }
    };
    fetchData();
  }, []);

  const pendingCount = requests.filter((r) => r.status === 'PENDING').length;
  const approvedCount = requests.filter((r) => r.status === 'APPROVED').length;
  const rejectedCount = requests.filter((r) => r.status === 'REJECTED').length;

  const isPendingAccount = user?.account_status === 'PENDING';

  return (
    <div className="space-y-8">
      {/* Top Banner for Pending Accounts */}
      {isPendingAccount && (
        <div className="p-4 bg-amber-50 border border-amber-200/80 rounded-xl flex items-start gap-3.5">
          <ShieldAlert className="w-5 h-5 text-amber-600 shrink-0 mt-0.5" />
          <div className="text-sm">
            <h4 className="font-semibold text-amber-900">
              Account Onboarding in Progress (PENDING)
            </h4>
            <p className="text-amber-800/90 mt-0.5">
              Your enterprise account is pending activation. Submit an access request below specifying your required processing purposes and entity actions. Once reviewed and approved by an administrator, your live tokenization and LLM processing capabilities will automatically unlock.
            </p>
          </div>
        </div>
      )}

      {/* Header Profile summary */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 bg-white p-6 rounded-xl border border-slate-200/80 shadow-sm">
        <div className="flex items-center gap-4">
          <div className="w-12 h-12 rounded-xl bg-slate-100 flex items-center justify-center text-slate-600">
            <Building2 className="w-6 h-6" />
          </div>
          <div>
            <div className="flex items-center gap-2.5">
              <h2 className="text-lg font-bold text-slate-900">{user?.email}</h2>
              <StatusBadge status={user?.account_status || 'PENDING'} />
            </div>
            <p className="text-xs text-slate-400 mt-1">
              Tenant ID: <span className="font-mono text-slate-600">{user?.user_id}</span> • Member since {formatDate(user?.created_at)}
            </p>
          </div>
        </div>

        <Link
          to="/enterprise/new-request"
          className="inline-flex items-center justify-center gap-2 px-4 py-2 bg-brand-600 hover:bg-brand-700 text-white text-xs font-semibold rounded-lg shadow-sm transition"
        >
          <FilePlus2 className="w-4 h-4" />
          Create Access Request
        </Link>
      </div>

      {/* Metric Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white p-5 rounded-xl border border-slate-200/80 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-500 uppercase tracking-wider">
              Total Requests
            </span>
            <FileText className="w-4 h-4 text-slate-400" />
          </div>
          <div className="text-2xl font-bold text-slate-900 mt-2">{requests.length}</div>
          <p className="text-xs text-slate-400 mt-1">Submitted access requests</p>
        </div>

        <div className="bg-white p-5 rounded-xl border border-slate-200/80 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-amber-600 uppercase tracking-wider">
              Pending Review
            </span>
            <Clock className="w-4 h-4 text-amber-500" />
          </div>
          <div className="text-2xl font-bold text-slate-900 mt-2">{pendingCount}</div>
          <p className="text-xs text-slate-400 mt-1">Awaiting admin decision</p>
        </div>

        <div className="bg-white p-5 rounded-xl border border-slate-200/80 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-emerald-600 uppercase tracking-wider">
              Approved Requests
            </span>
            <CheckCircle2 className="w-4 h-4 text-emerald-500" />
          </div>
          <div className="text-2xl font-bold text-slate-900 mt-2">{approvedCount}</div>
          <p className="text-xs text-slate-400 mt-1">Granted permissions</p>
        </div>

        <div className="bg-white p-5 rounded-xl border border-slate-200/80 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-indigo-600 uppercase tracking-wider">
              Active Permissions
            </span>
            <KeyRound className="w-4 h-4 text-indigo-500" />
          </div>
          <div className="text-2xl font-bold text-slate-900 mt-2">{permissions.length}</div>
          <p className="text-xs text-slate-400 mt-1">Purpose-scoped entity rules</p>
        </div>
      </div>

      {/* Two Column Section: Recent Requests & Approved Permissions */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
        {/* Recent Access Requests */}
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-sm overflow-hidden flex flex-col">
          <div className="p-5 border-b border-slate-100 flex items-center justify-between">
            <div>
              <h3 className="font-semibold text-slate-900 text-sm">Recent Access Requests</h3>
              <p className="text-xs text-slate-400 mt-0.5">Your submitted permission workflows</p>
            </div>
            <Link
              to="/enterprise/requests"
              className="text-xs font-semibold text-brand-600 hover:text-brand-700"
            >
              View all
            </Link>
          </div>

          <div className="flex-1 divide-y divide-slate-100 overflow-y-auto max-h-96">
            {loading ? (
              <div className="p-8 text-center text-xs text-slate-400">Loading requests...</div>
            ) : requests.length === 0 ? (
              <div className="p-8 text-center">
                <AlertCircle className="w-8 h-8 text-slate-300 mx-auto mb-2" />
                <p className="text-sm font-medium text-slate-700">No access requests submitted yet</p>
                <p className="text-xs text-slate-400 mt-1">
                  Create your first access request to unlock data processing purposes.
                </p>
              </div>
            ) : (
              requests.slice(0, 5).map((req) => (
                <div key={req.request_id} className="p-4 hover:bg-slate-50/70 transition flex items-start justify-between gap-4">
                  <div>
                    <div className="flex items-center gap-2 mb-1">
                      <span className="text-xs font-semibold text-slate-900">{req.purpose}</span>
                      <StatusBadge status={req.status} />
                    </div>
                    <p className="text-xs text-slate-500 line-clamp-1">{req.justification}</p>
                    <div className="flex items-center gap-2 mt-2">
                      <span className="text-[11px] text-slate-400 font-mono">
                        {req.requested_entities.length} entities: {req.requested_entities.slice(0, 3).join(', ')}
                        {req.requested_entities.length > 3 && '...'}
                      </span>
                    </div>
                  </div>
                  <span className="text-[11px] text-slate-400 shrink-0 font-medium">
                    {formatDate(req.created_at)}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Active Enterprise Permissions */}
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-sm overflow-hidden flex flex-col">
          <div className="p-5 border-b border-slate-100 flex items-center justify-between">
            <div>
              <h3 className="font-semibold text-slate-900 text-sm">Active Granted Permissions</h3>
              <p className="text-xs text-slate-400 mt-0.5">Approved entity-level processing rules</p>
            </div>
            <span className="text-xs font-mono font-medium text-slate-500 bg-slate-100 px-2 py-0.5 rounded">
              {permissions.length} active
            </span>
          </div>

          <div className="flex-1 divide-y divide-slate-100 overflow-y-auto max-h-96">
            {loading ? (
              <div className="p-8 text-center text-xs text-slate-400">Loading permissions...</div>
            ) : permissions.length === 0 ? (
              <div className="p-8 text-center">
                <KeyRound className="w-8 h-8 text-slate-300 mx-auto mb-2" />
                <p className="text-sm font-medium text-slate-700">No active permissions</p>
                <p className="text-xs text-slate-400 mt-1">
                  Permissions will appear here once an administrator approves your access requests.
                </p>
              </div>
            ) : (
              permissions.map((p) => (
                <div key={p.permission_id} className="p-4 flex items-center justify-between hover:bg-slate-50/70 transition">
                  <div className="flex items-center gap-3">
                    <div className="w-8 h-8 rounded-lg bg-indigo-50 text-indigo-600 flex items-center justify-center font-bold text-xs">
                      {p.entity_type.charAt(0)}
                    </div>
                    <div>
                      <div className="text-xs font-semibold text-slate-900">{p.entity_type}</div>
                      <div className="text-[11px] text-slate-400">Purpose: {p.purpose}</div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <StatusBadge status={p.permitted_action} />
                    <span className="text-[11px] text-slate-400 font-mono hidden sm:inline">
                      {formatDate(p.granted_at)}
                    </span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
