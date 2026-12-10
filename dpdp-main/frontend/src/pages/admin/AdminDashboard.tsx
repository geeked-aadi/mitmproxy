import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { adminApi } from '../../services/api';
import {
  AdminEnterpriseSummary,
  AccessRequestResponse,
} from '../../types/api';
import { StatusBadge } from '../../components/StatusBadge';
import { formatDate } from '../../utils/formatters';
import {
  Users,
  Building2,
  FileText,
  Clock,
  CheckCircle2,
  ArrowRight,
  ShieldCheck,
  Sliders,
} from 'lucide-react';

export const AdminDashboard: React.FC = () => {
  const [enterprises, setEnterprises] = useState<AdminEnterpriseSummary[]>([]);
  const [requests, setRequests] = useState<AccessRequestResponse[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchData = async () => {
      try {
        const [entRes, reqRes] = await Promise.all([
          adminApi.listEnterprises(),
          adminApi.listAccessRequests(),
        ]);
        setEnterprises(entRes.enterprises || []);
        setRequests(reqRes.requests || []);
      } catch (err) {
        console.error('Failed to load admin dashboard', err);
      } finally {
        setLoading(false);
      }
    };
    fetchData();
  }, []);

  const totalEnterprises = enterprises.length;
  const pendingEnterprises = enterprises.filter((e) => e.account_status === 'PENDING').length;
  const approvedEnterprises = enterprises.filter((e) => e.account_status === 'APPROVED').length;
  const pendingRequests = requests.filter((r) => r.status === 'PENDING').length;

  return (
    <div className="space-y-8">
      {/* Page Title */}
      <div>
        <h2 className="text-xl font-bold text-slate-900 tracking-tight">
          Security Administration Console
        </h2>
        <p className="text-xs text-slate-500 mt-1">
          Zero-trust enterprise tenant access control, policy governance, and request verification.
        </p>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white p-5 rounded-xl border border-slate-200/80 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-500 uppercase tracking-wider">
              Total Enterprises
            </span>
            <Users className="w-4 h-4 text-slate-400" />
          </div>
          <div className="text-2xl font-bold text-slate-900 mt-2">{totalEnterprises}</div>
          <p className="text-xs text-slate-400 mt-1">Registered tenant accounts</p>
        </div>

        <div className="bg-white p-5 rounded-xl border border-slate-200/80 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-amber-600 uppercase tracking-wider">
              Pending Onboarding
            </span>
            <Clock className="w-4 h-4 text-amber-500" />
          </div>
          <div className="text-2xl font-bold text-slate-900 mt-2">{pendingEnterprises}</div>
          <p className="text-xs text-slate-400 mt-1">Pending enterprise accounts</p>
        </div>

        <div className="bg-white p-5 rounded-xl border border-slate-200/80 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-emerald-600 uppercase tracking-wider">
              Active Enterprises
            </span>
            <CheckCircle2 className="w-4 h-4 text-emerald-500" />
          </div>
          <div className="text-2xl font-bold text-slate-900 mt-2">{approvedEnterprises}</div>
          <p className="text-xs text-slate-400 mt-1">Approved & active tenants</p>
        </div>

        <div className="bg-white p-5 rounded-xl border border-slate-200/80 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-brand-600 uppercase tracking-wider">
              Pending Requests
            </span>
            <FileText className="w-4 h-4 text-brand-500" />
          </div>
          <div className="text-2xl font-bold text-slate-900 mt-2">{pendingRequests}</div>
          <p className="text-xs text-slate-400 mt-1">Awaiting decision in queue</p>
        </div>
      </div>

      {/* Dynamic Privacy Governance Banner */}
      <div className="bg-gradient-to-r from-slate-900 via-brand-950 to-slate-900 rounded-xl p-5 text-white flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 shadow-sm">
        <div className="flex items-center gap-3.5">
          <div className="w-10 h-10 rounded-lg bg-brand-500/20 border border-brand-400/30 flex items-center justify-center shrink-0">
            <Sliders className="w-5 h-5 text-brand-300" />
          </div>
          <div>
            <h3 className="font-semibold text-sm tracking-tight text-white">Dynamic Privacy & Policy Governance</h3>
            <p className="text-xs text-slate-300 mt-0.5">
              Manage DPDP processing purposes, custom entity recognizers, and hot-reload privacy action rules.
            </p>
          </div>
        </div>
        <Link
          to="/admin/privacy-config"
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-brand-500 hover:bg-brand-600 text-white shadow transition shrink-0"
        >
          <span>Configure Privacy Rules</span>
          <ArrowRight className="w-3.5 h-3.5" />
        </Link>
      </div>

      {/* Two Column Layout: Pending Requests Queue & Enterprise Directory */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
        {/* Pending Access Requests Queue */}
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-sm overflow-hidden flex flex-col">
          <div className="p-5 border-b border-slate-100 flex items-center justify-between">
            <div>
              <h3 className="font-semibold text-slate-900 text-sm">Review Queue</h3>
              <p className="text-xs text-slate-400 mt-0.5">Pending access requests requiring security decision</p>
            </div>
            <Link
              to="/admin/access-requests"
              className="text-xs font-semibold text-brand-600 hover:text-brand-700 flex items-center gap-1"
            >
              <span>Manage all</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          <div className="flex-1 divide-y divide-slate-100 overflow-y-auto max-h-96">
            {loading ? (
              <div className="p-8 text-center text-xs text-slate-400">Loading queue...</div>
            ) : requests.filter((r) => r.status === 'PENDING').length === 0 ? (
              <div className="p-8 text-center">
                <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto mb-2" />
                <p className="text-sm font-medium text-slate-700">Queue is clear</p>
                <p className="text-xs text-slate-400 mt-1">All enterprise access requests have been reviewed.</p>
              </div>
            ) : (
              requests
                .filter((r) => r.status === 'PENDING')
                .slice(0, 5)
                .map((req) => (
                  <div key={req.request_id} className="p-4 flex items-center justify-between hover:bg-slate-50/70 transition">
                    <div>
                      <div className="flex items-center gap-2 mb-1">
                        <span className="text-xs font-semibold text-slate-900">{req.purpose}</span>
                        <StatusBadge status={req.status} />
                      </div>
                      <p className="text-xs text-slate-500 line-clamp-1 italic">"{req.justification}"</p>
                      <span className="text-[11px] text-slate-400 mt-1.5 block font-mono">
                        {req.requested_entities.length} entities • Submitted {formatDate(req.created_at)}
                      </span>
                    </div>

                    <Link
                      to={`/admin/access-requests?open=${req.request_id}`}
                      className="inline-flex items-center gap-1.5 text-xs font-semibold text-brand-600 hover:text-brand-800 bg-brand-50 hover:bg-brand-100/70 px-3 py-1.5 rounded-lg transition"
                    >
                      Review
                    </Link>
                  </div>
                ))
            )}
          </div>
        </div>

        {/* Enterprise Directory Preview */}
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-sm overflow-hidden flex flex-col">
          <div className="p-5 border-b border-slate-100 flex items-center justify-between">
            <div>
              <h3 className="font-semibold text-slate-900 text-sm">Tenant Directory</h3>
              <p className="text-xs text-slate-400 mt-0.5">Recently provisioned enterprise organizations</p>
            </div>
            <Link
              to="/admin/enterprises"
              className="text-xs font-semibold text-brand-600 hover:text-brand-700 flex items-center gap-1"
            >
              <span>View all</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          <div className="flex-1 divide-y divide-slate-100 overflow-y-auto max-h-96">
            {loading ? (
              <div className="p-8 text-center text-xs text-slate-400">Loading directory...</div>
            ) : enterprises.length === 0 ? (
              <div className="p-8 text-center">
                <Building2 className="w-8 h-8 text-slate-300 mx-auto mb-2" />
                <p className="text-sm font-medium text-slate-700">No enterprises registered</p>
              </div>
            ) : (
              enterprises.slice(0, 5).map((ent) => (
                <div key={ent.user_id} className="p-4 flex items-center justify-between hover:bg-slate-50/70 transition">
                  <div>
                    <div className="flex items-center gap-2 mb-1">
                      <span className="text-xs font-semibold text-slate-900">{ent.email}</span>
                      <StatusBadge status={ent.account_status} />
                    </div>
                    <span className="text-[11px] text-slate-400 font-mono">
                      ID: {ent.user_id.slice(0, 10)}... • Registered {formatDate(ent.created_at)}
                    </span>
                  </div>

                  <span className="text-xs font-medium text-slate-600 bg-slate-100 px-2 py-0.5 rounded border border-slate-200">
                    {ent.active_permission_count} active rules
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
