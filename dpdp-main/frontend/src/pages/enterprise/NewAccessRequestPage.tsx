import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { enterpriseApi, documentApi } from '../../services/api';
import { useToast } from '../../context/ToastContext';
import { getErrorMessage } from '../../services/apiClient';
import { PolicyAction, PolicyPurpose } from '../../types/api';
import { StatusBadge } from '../../components/StatusBadge';
import {
  FilePlus2,
  Check,
  ShieldAlert,
  ArrowRight,
  Info,
} from 'lucide-react';

const SUPPORTED_ENTITIES = [
  { id: 'PERSON', label: 'Person Name', category: 'General PII' },
  { id: 'PAN', label: 'Permanent Account Number (PAN)', category: 'National ID' },
  { id: 'AADHAAR', label: 'Aadhaar Number (12 digits)', category: 'National ID' },
  { id: 'GSTIN', label: 'GST Identification Number', category: 'Tax ID' },
  { id: 'VOTER_ID', label: 'Voter ID (EPIC)', category: 'National ID' },
  { id: 'PASSPORT', label: 'Indian Passport', category: 'Travel ID' },
  { id: 'ADDRESS', label: 'Full Residential/Office Address', category: 'Location' },
  { id: 'LOCATION', label: 'City, District, State', category: 'Location' },
  { id: 'EMAIL', label: 'Electronic Mail Address', category: 'Contact' },
  { id: 'PHONE', label: 'Phone / Mobile Number', category: 'Contact' },
  { id: 'LOAN_AMOUNT', label: 'Loan Amount (Business Field)', category: 'Financial' },
  { id: 'ANNUAL_INCOME', label: 'Annual Income (Business Field)', category: 'Financial' },
];

const PURPOSES: { value: PolicyPurpose; label: string; desc: string }[] = [
  { value: 'LOAN_PROCESSING', label: 'Loan Processing', desc: 'Credit assessment, underwriting, loan verification' },
  { value: 'KYC', label: 'KYC & Onboarding', desc: 'Customer identity verification & compliance' },
  { value: 'CUSTOMER_SUPPORT', label: 'Customer Support', desc: 'Support inquiries, helpdesk ticketing' },
  { value: 'INSURANCE', label: 'Insurance Underwriting', desc: 'Policy formulation, claims, risk evaluation' },
  { value: 'GENERAL', label: 'General Processing', desc: 'Generic enterprise conversational workflows' },
];

const ACTIONS: { value: PolicyAction; label: string; desc: string }[] = [
  { value: 'TOKENIZE', label: 'Tokenize', desc: 'Replaced with reversible cryptographic placeholder' },
  { value: 'MASK', label: 'Mask', desc: 'Partially or irreversibly redacted' },
  { value: 'BLOCK', label: 'Block', desc: 'Rejects requests containing this entity' },
  { value: 'ALLOW', label: 'Allow', desc: 'Pass through (subject to global security rules)' },
];

export const NewAccessRequestPage: React.FC = () => {
  const [purposesList, setPurposesList] = useState(PURPOSES);
  const [purpose, setPurpose] = useState<PolicyPurpose>('LOAN_PROCESSING');
  const [selectedEntities, setSelectedEntities] = useState<string[]>(['PERSON', 'PAN', 'LOAN_AMOUNT']);
  const [entityActions, setEntityActions] = useState<Record<string, PolicyAction>>({
    PERSON: 'TOKENIZE',
    PAN: 'TOKENIZE',
    LOAN_AMOUNT: 'ALLOW',
  });
  const [justification, setJustification] = useState(
    'Required for automated loan underwriting and income verification in compliance with DPDP standards.'
  );
  const [reviewStep, setReviewStep] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const { showToast } = useToast();
  const navigate = useNavigate();

  useEffect(() => {
    const fetchPurposes = async () => {
      try {
        const dynPurposes = await documentApi.getAvailablePurposes();
        if (dynPurposes && dynPurposes.length > 0) {
          const mapped = dynPurposes.map((p) => ({
            value: p.purpose_code as PolicyPurpose,
            label: p.display_name,
            desc: p.description || 'Dynamic processing purpose',
          }));
          setPurposesList(mapped);
          setPurpose(mapped[0].value);
        }
      } catch (err) {
        console.error('Failed to load dynamic purposes', err);
      }
    };
    fetchPurposes();
  }, []);

  const handleToggleEntity = (entityId: string) => {
    if (selectedEntities.includes(entityId)) {
      if (selectedEntities.length === 1) {
        showToast('At least one entity must be requested', 'info');
        return;
      }
      setSelectedEntities((prev) => prev.filter((id) => id !== entityId));
      setEntityActions((prev) => {
        const next = { ...prev };
        delete next[entityId];
        return next;
      });
    } else {
      setSelectedEntities((prev) => [...prev, entityId]);
      setEntityActions((prev) => ({
        ...prev,
        [entityId]: entityId.includes('AMOUNT') || entityId.includes('INCOME') ? 'ALLOW' : 'TOKENIZE',
      }));
    }
  };

  const handleActionChange = (entityId: string, action: PolicyAction) => {
    setEntityActions((prev) => ({ ...prev, [entityId]: action }));
  };

  const handleProceedToReview = (e: React.FormEvent) => {
    e.preventDefault();
    if (!justification.trim() || justification.trim().length < 5) {
      showToast('Please provide a meaningful business justification (min 5 chars)', 'error');
      return;
    }
    if (selectedEntities.length === 0) {
      showToast('Please select at least one entity type', 'error');
      return;
    }
    setReviewStep(true);
  };

  const handleConfirmSubmit = async () => {
    setSubmitting(true);
    try {
      await enterpriseApi.submitAccessRequest({
        purpose,
        requested_entities: selectedEntities,
        requested_actions: entityActions,
        justification: justification.trim(),
      });
      showToast('Access request submitted successfully for review', 'success');
      navigate('/enterprise/requests');
    } catch (err) {
      showToast(getErrorMessage(err, 'Failed to submit request'), 'error');
      setSubmitting(false);
    }
  };

  return (
    <div className="max-w-4xl mx-auto space-y-8">
      {/* Page Header */}
      <div>
        <h2 className="text-xl font-bold text-slate-900 tracking-tight">
          Request Policy Permissions
        </h2>
        <p className="text-xs text-slate-500 mt-1">
          Submit purpose-bound data access requests to the gateway security administrators.
        </p>
      </div>

      {!reviewStep ? (
        <form onSubmit={handleProceedToReview} className="space-y-8">
          {/* Section 1: Processing Purpose */}
          <div className="bg-white p-6 rounded-xl border border-slate-200/80 shadow-sm space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">1. Select Processing Purpose</h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Under DPDP regulations, personal data processing must be explicitly scoped by business purpose.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2">
              {purposesList.map((p) => {
                const isSelected = purpose === p.value;
                return (
                  <label
                    key={p.value}
                    className={`cursor-pointer flex items-start gap-3 p-3.5 rounded-lg border transition ${
                      isSelected
                        ? 'border-brand-600 bg-brand-50/50 ring-1 ring-brand-600/30'
                        : 'border-slate-200 hover:bg-slate-50/60'
                    }`}
                  >
                    <input
                      type="radio"
                      name="purpose"
                      value={p.value}
                      checked={isSelected}
                      onChange={() => setPurpose(p.value)}
                      className="mt-0.5 text-brand-600 focus:ring-brand-500"
                    />
                    <div>
                      <div className="text-xs font-semibold text-slate-900">{p.label}</div>
                      <div className="text-[11px] text-slate-500 mt-0.5">{p.desc}</div>
                    </div>
                  </label>
                );
              })}
            </div>
          </div>

          {/* Section 2: Entity Selection and Action */}
          <div className="bg-white p-6 rounded-xl border border-slate-200/80 shadow-sm space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">2. Configure Requested Entities & Actions</h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Choose the entities your integration needs to handle, and what action the gateway should take.
                </p>
              </div>
              <span className="text-xs font-semibold text-brand-700 bg-brand-50 px-2.5 py-1 rounded border border-brand-200">
                {selectedEntities.length} selected
              </span>
            </div>

            <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg overflow-hidden">
              {SUPPORTED_ENTITIES.map((ent) => {
                const isSelected = selectedEntities.includes(ent.id);
                const currentAction = entityActions[ent.id] || 'TOKENIZE';

                return (
                  <div
                    key={ent.id}
                    className={`p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 transition ${
                      isSelected ? 'bg-white' : 'bg-slate-50/40 text-slate-400'
                    }`}
                  >
                    <div className="flex items-center gap-3">
                      <input
                        type="checkbox"
                        checked={isSelected}
                        onChange={() => handleToggleEntity(ent.id)}
                        className="rounded border-slate-300 text-brand-600 focus:ring-brand-500 w-4 h-4 cursor-pointer"
                      />
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-semibold text-slate-900 font-mono">
                            {ent.id}
                          </span>
                          <span className="text-[10px] font-medium text-slate-400 bg-slate-100 px-1.5 py-0.5 rounded">
                            {ent.category}
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-500">{ent.label}</p>
                      </div>
                    </div>

                    {isSelected && (
                      <div className="flex items-center gap-2 pl-7 sm:pl-0">
                        <span className="text-[11px] text-slate-400 font-medium">Desired Action:</span>
                        <select
                          value={currentAction}
                          onChange={(e) => handleActionChange(ent.id, e.target.value as PolicyAction)}
                          className="text-xs font-semibold bg-white border border-slate-200 rounded-md px-2.5 py-1 text-slate-800 focus:outline-none focus:ring-2 focus:ring-brand-500/20 focus:border-brand-600 cursor-pointer"
                        >
                          {ACTIONS.map((a) => (
                            <option key={a.value} value={a.value}>
                              {a.label}
                            </option>
                          ))}
                        </select>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Section 3: Business Justification */}
          <div className="bg-white p-6 rounded-xl border border-slate-200/80 shadow-sm space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">3. Business Justification</h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Explain to administrators why your application requires these specific entities and processing actions.
              </p>
            </div>

            <textarea
              required
              rows={3}
              value={justification}
              onChange={(e) => setJustification(e.target.value)}
              placeholder="Provide context on your integration, users, and compliance justifications..."
              className="w-full p-3 bg-white border border-slate-200 rounded-lg text-xs text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-brand-500/20 focus:border-brand-600 transition"
            />
          </div>

          <div className="flex items-center justify-end gap-3">
            <button
              type="button"
              onClick={() => navigate('/enterprise')}
              className="px-4 py-2 text-xs font-medium text-slate-600 hover:bg-slate-100 rounded-lg transition"
            >
              Cancel
            </button>

            <button
              type="submit"
              className="inline-flex items-center gap-2 px-5 py-2.5 bg-brand-600 hover:bg-brand-700 text-white text-xs font-semibold rounded-lg shadow-sm transition"
            >
              <span>Review Request</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>
        </form>
      ) : (
        /* Review Step */
        <div className="bg-white p-6 rounded-xl border border-slate-200/80 shadow-sm space-y-6">
          <div className="flex items-start gap-3 p-4 bg-brand-50/70 border border-brand-200/70 rounded-lg text-xs text-brand-900">
            <Info className="w-5 h-5 text-brand-600 shrink-0 mt-0.5" />
            <div>
              <h4 className="font-semibold">Review your access request before submission</h4>
              <p className="mt-0.5 text-brand-800">
                Once submitted, this request will enter the administrator review queue. Administrators may approve all or selective entity permissions.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
            <div className="p-4 bg-slate-50 rounded-lg border border-slate-200/60">
              <span className="font-semibold text-slate-500 uppercase tracking-wider block mb-1">
                Selected Purpose
              </span>
              <span className="font-bold text-slate-900 text-sm">{purpose}</span>
            </div>

            <div className="p-4 bg-slate-50 rounded-lg border border-slate-200/60">
              <span className="font-semibold text-slate-500 uppercase tracking-wider block mb-1">
                Requested Entities
              </span>
              <span className="font-bold text-slate-900 text-sm">
                {selectedEntities.length} Entity Types
              </span>
            </div>
          </div>

          <div>
            <h4 className="text-xs font-semibold text-slate-700 uppercase tracking-wider mb-2">
              Entity & Action Breakdown
            </h4>
            <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg overflow-hidden">
              {selectedEntities.map((id) => (
                <div key={id} className="p-3 flex items-center justify-between text-xs">
                  <span className="font-mono font-medium text-slate-900">{id}</span>
                  <StatusBadge status={entityActions[id] || 'TOKENIZE'} />
                </div>
              ))}
            </div>
          </div>

          <div>
            <h4 className="text-xs font-semibold text-slate-700 uppercase tracking-wider mb-1">
              Justification Statement
            </h4>
            <p className="text-xs text-slate-600 bg-slate-50 p-3 rounded-lg border border-slate-200/60 italic">
              "{justification}"
            </p>
          </div>

          <div className="flex items-center justify-end gap-3 pt-4 border-t border-slate-100">
            <button
              type="button"
              disabled={submitting}
              onClick={() => setReviewStep(false)}
              className="px-4 py-2 text-xs font-medium text-slate-600 hover:bg-slate-100 rounded-lg transition"
            >
              Back to Edit
            </button>

            <button
              type="button"
              disabled={submitting}
              onClick={handleConfirmSubmit}
              className="inline-flex items-center gap-2 px-5 py-2.5 bg-brand-600 hover:bg-brand-700 text-white text-xs font-semibold rounded-lg shadow-sm transition disabled:opacity-60"
            >
              {submitting ? (
                <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin" />
              ) : (
                <>
                  <Check className="w-4 h-4" />
                  <span>Submit Request for Approval</span>
                </>
              )}
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
