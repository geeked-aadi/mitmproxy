import React, { useEffect, useState } from 'react';
import { adminApi } from '../../services/api';
import { AdminEnterpriseSummary } from '../../types/api';
import { StatusBadge } from '../../components/StatusBadge';
import { formatDate } from '../../utils/formatters';
import { Building2, Users, KeyRound, ShieldAlert } from 'lucide-react';

export const AdminEnterprisesPage: React.FC = () => {
  const [enterprises, setEnterprises] = useState<AdminEnterpriseSummary[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchEnterprises = async () => {
      try {
        const resp = await adminApi.listEnterprises();
        setEnterprises(resp.enterprises || []);
      } catch (err) {
        console.error('Failed to load enterprise directory', err);
      } finally {
        setLoading(false);
      }
    };
    fetchEnterprises();
  }, []);

  return (
    <div className="space-y-6">
      {/* Title */}
      <div>
        <h2 className="text-xl font-bold text-slate-900 tracking-tight">
          Enterprise Organizations
        </h2>
        <p className="text-xs text-slate-500 mt-1">
          Registered enterprise tenant accounts, onboarding status, and active granted permission rules.
        </p>
      </div>

      {/* Table */}
      <div className="bg-white rounded-xl border border-slate-200/80 shadow-sm overflow-hidden">
        {loading ? (
          <div className="p-12 text-center text-xs text-slate-400">Loading organizations...</div>
        ) : enterprises.length === 0 ? (
          <div className="p-12 text-center">
            <Building2 className="w-10 h-10 text-slate-300 mx-auto mb-2" />
            <h3 className="text-sm font-semibold text-slate-800">No enterprises registered</h3>
            <p className="text-xs text-slate-400 mt-1">Enterprises will appear once they sign up.</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-slate-50/75 border-b border-slate-200 text-slate-500 font-semibold uppercase tracking-wider text-[11px]">
                  <th className="py-3 px-4">Organization Email</th>
                  <th className="py-3 px-4">Tenant User ID</th>
                  <th className="py-3 px-4">Account Status</th>
                  <th className="py-3 px-4">Active Permissions</th>
                  <th className="py-3 px-4">Registered Date</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-slate-700">
                {enterprises.map((ent) => (
                  <tr key={ent.user_id} className="hover:bg-slate-50/60 transition">
                    <td className="py-3 px-4 font-semibold text-slate-900">
                      {ent.email}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-500">
                      {ent.user_id}
                    </td>
                    <td className="py-3 px-4">
                      <StatusBadge status={ent.account_status} />
                    </td>
                    <td className="py-3 px-4">
                      <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium bg-indigo-50 text-indigo-700 border border-indigo-200">
                        <KeyRound className="w-3 h-3" />
                        {ent.active_permission_count} active rules
                      </span>
                    </td>
                    <td className="py-3 px-4 text-slate-500 font-medium">
                      {formatDate(ent.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
