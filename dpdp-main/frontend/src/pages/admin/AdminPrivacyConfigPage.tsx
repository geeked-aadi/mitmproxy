import React, { useEffect, useState, useMemo } from 'react';
import { adminApi } from '../../services/api';
import {
  DynamicPurpose,
  DynamicPurposeUpdateRequest,
  CustomEntity,
  CustomEntityUpdateRequest,
  PolicyVersion,
  PrivacyConfigOverview,
  PolicyActionType,
} from '../../types/api';
import { useToast } from '../../context/ToastContext';
import { ErrorBoundary } from '../../components/ErrorBoundary';
import {
  Shield,
  Sliders,
  RefreshCw,
  History,
  AlertTriangle,
  Lock,
  Tag,
  FileText,
  RotateCcw,
  Check,
  X,
  Sparkles,
  Edit2,
  Trash2,
  PlusCircle,
  PowerOff,
  Power,
  ShieldCheck,
  AlertOctagon,
  ShieldAlert,
} from 'lucide-react';

// Canonical processing purposes strictly mandated by MineArena
const CANONICAL_PURPOSE_CODES = ['GENERAL', 'KYC', 'LOAN_PROCESSING', 'CUSTOMER_SUPPORT', 'INSURANCE'];

// Canonical 16 supported entities native to MineArena
const CANONICAL_ENTITY_TYPES = [
  'PERSON',
  'PAN',
  'AADHAAR',
  'GSTIN',
  'VOTER_ID',
  'PASSPORT',
  'ADDRESS',
  'LOCATION',
  'EMAIL',
  'PHONE',
  'CREDIT_CARD',
  'IP_ADDRESS',
  'URL',
  'IBAN',
  'LOAN_AMOUNT',
  'ANNUAL_INCOME',
];

const SUPPORTED_ACTIONS: PolicyActionType[] = ['TOKENIZE', 'MASK', 'BLOCK', 'ALLOW'];

const AdminPrivacyConfigContent: React.FC = () => {
  const { showToast } = useToast();
  const [activeTab, setActiveTab] = useState<'purposes' | 'entities' | 'history'>('purposes');
  const [overview, setOverview] = useState<PrivacyConfigOverview | null>(null);
  const [history, setHistory] = useState<PolicyVersion[]>([]);
  const [loading, setLoading] = useState(true);
  const [apiError, setApiError] = useState<string | null>(null);
  const [actionLoading, setActionLoading] = useState(false);

  // Edit Purpose Details Modal
  const [editingPurpose, setEditingPurpose] = useState<DynamicPurpose | null>(null);
  const [purposeForm, setPurposeForm] = useState<{
    display_name: string;
    description: string;
    mapping_ttl_seconds: number;
    is_active: boolean;
    change_summary: string;
  }>({
    display_name: '',
    description: '',
    mapping_ttl_seconds: 900,
    is_active: true,
    change_summary: '',
  });

  // Manage Entity Rules Modal
  const [rulesPurpose, setRulesPurpose] = useState<DynamicPurpose | null>(null);
  const [workingRules, setWorkingRules] = useState<Record<string, PolicyActionType>>({});
  const [selectedEntityToAdd, setSelectedEntityToAdd] = useState<string>('');
  const [rulesChangeSummary, setRulesChangeSummary] = useState<string>('');

  // Edit Entity Modal
  const [editingEntity, setEditingEntity] = useState<CustomEntity | null>(null);
  const [entityForm, setEntityForm] = useState<{
    display_name: string;
    category: string;
    description: string;
    is_active: boolean;
    change_summary: string;
  }>({
    display_name: '',
    category: '',
    description: '',
    is_active: true,
    change_summary: '',
  });

  // Purpose Deactivation Confirmation Modal
  const [deactivatingPurpose, setDeactivatingPurpose] = useState<DynamicPurpose | null>(null);

  // Rollback Confirmation Modal
  const [rollbackTarget, setRollbackTarget] = useState<PolicyVersion | null>(null);

  const fetchOverview = async () => {
    try {
      setLoading(true);
      setApiError(null);
      const [overviewData, historyData] = await Promise.all([
        adminApi.getPrivacyConfig(),
        adminApi.getPolicyHistory(30),
      ]);
      setOverview(overviewData);
      setHistory(Array.isArray(historyData) ? historyData : []);
    } catch (err: any) {
      console.error('Failed to load privacy config', err);
      const errorMsg =
        err?.response?.data?.detail ||
        err?.message ||
        'Failed to connect to the privacy configuration backend.';
      setApiError(errorMsg);
      showToast(errorMsg, 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchOverview();
  }, []);

  // Safe extraction of all registered purposes and entities
  const allPurposes = useMemo(() => {
    return overview?.purposes || [];
  }, [overview]);

  const allEntities = useMemo(() => {
    return overview?.entities || overview?.custom_entities || [];
  }, [overview]);

  // Strictly filter to the 5 canonical purposes
  const canonicalPurposes = useMemo(() => {
    const list = allPurposes.filter((p) => CANONICAL_PURPOSE_CODES.includes(p.purpose_code));
    // Sort in consistent canonical order
    return list.sort(
      (a, b) =>
        CANONICAL_PURPOSE_CODES.indexOf(a.purpose_code) -
        CANONICAL_PURPOSE_CODES.indexOf(b.purpose_code)
    );
  }, [allPurposes]);

  // Strictly filter to the 16 native supported entities
  const canonicalEntities = useMemo(() => {
    const list = allEntities.filter((e) => CANONICAL_ENTITY_TYPES.includes(e.entity_type));
    // Sort in canonical order
    return list.sort(
      (a, b) =>
        CANONICAL_ENTITY_TYPES.indexOf(a.entity_type) -
        CANONICAL_ENTITY_TYPES.indexOf(b.entity_type)
    );
  }, [allEntities]);

  // Active version string
  const activeVersionTag = useMemo(() => {
    if (!overview) return '2026.11.1';
    if (typeof overview.active_version === 'string') return overview.active_version;
    return (overview.active_version as any)?.version_tag || '2026.11.1';
  }, [overview]);

  // Entities available to add to the purpose currently being edited in rules modal
  const availableEntitiesToAdd = useMemo(() => {
    return canonicalEntities.filter((e) => !workingRules[e.entity_type]);
  }, [canonicalEntities, workingRules]);

  // Helper to determine detection badge styling
  const getDetectionEngineBadge = (ent: CustomEntity) => {
    const mechanism = ent.detection_method || ent.detection_mechanism || 'PRESIDIO';
    switch (mechanism) {
      case 'EXISTING_PRESIDIO_RECOGNIZER':
        return {
          label: 'Presidio (Native & India PII)',
          className: 'bg-blue-50 text-blue-700 border-blue-200',
        };
      case 'GLINER_LABEL':
        return {
          label: 'GLiNER (Zero-Shot Transformer)',
          className: 'bg-purple-50 text-purple-700 border-purple-200',
        };
      case 'CONTEXTUAL':
        return {
          label: 'Contextual Business Field Recognizer',
          className: 'bg-emerald-50 text-emerald-700 border-emerald-200',
        };
      case 'REGEX':
        return {
          label: 'Presidio (Safe Regex Pattern)',
          className: 'bg-amber-50 text-amber-700 border-amber-200',
        };
      default:
        return {
          label: mechanism,
          className: 'bg-slate-100 text-slate-700 border-slate-200',
        };
    }
  };

  // --- Purpose Details Editing ---
  const handleOpenEditPurpose = (p: DynamicPurpose) => {
    setEditingPurpose(p);
    setPurposeForm({
      display_name: p.display_name,
      description: p.description,
      mapping_ttl_seconds: p.mapping_ttl_seconds,
      is_active: p.is_active,
      change_summary: `Updated metadata for purpose ${p.purpose_code}`,
    });
  };

  const handleSavePurposeDetails = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingPurpose) return;
    try {
      setActionLoading(true);
      const updatePayload: DynamicPurposeUpdateRequest = {
        display_name: purposeForm.display_name,
        description: purposeForm.description,
        mapping_ttl_seconds: Number(purposeForm.mapping_ttl_seconds),
        is_active: purposeForm.is_active,
        change_summary: purposeForm.change_summary || `Updated details for ${editingPurpose.purpose_code}`,
      };
      await adminApi.updatePurpose(editingPurpose.purpose_code, updatePayload);
      showToast(`Purpose ${editingPurpose.purpose_code} updated successfully`, 'success');
      setEditingPurpose(null);
      await fetchOverview();
    } catch (err: any) {
      console.error('Save purpose error', err);
      showToast(err?.response?.data?.detail || 'Failed to update purpose details', 'error');
    } finally {
      setActionLoading(false);
    }
  };

  // --- Purpose Deactivation ---
  const handleConfirmDeactivatePurpose = async () => {
    if (!deactivatingPurpose) return;
    try {
      setActionLoading(true);
      await adminApi.deletePurpose(deactivatingPurpose.purpose_code);
      showToast(`Purpose ${deactivatingPurpose.purpose_code} has been deactivated`, 'success');
      setDeactivatingPurpose(null);
      await fetchOverview();
    } catch (err: any) {
      console.error('Deactivate purpose error', err);
      showToast(err?.response?.data?.detail || 'Failed to deactivate purpose', 'error');
    } finally {
      setActionLoading(false);
    }
  };

  // --- Manage Entity Rules ---
  const handleOpenManageRules = (p: DynamicPurpose) => {
    setRulesPurpose(p);
    setWorkingRules({ ...p.rules });
    setSelectedEntityToAdd('');
    setRulesChangeSummary(`Updated privacy action rules for ${p.purpose_code}`);
  };

  const handleSetEntityAction = (entityType: string, action: PolicyActionType) => {
    setWorkingRules((prev) => ({
      ...prev,
      [entityType]: action,
    }));
  };

  const handleRemoveEntityFromPurpose = (entityType: string) => {
    setWorkingRules((prev) => {
      const next = { ...prev };
      delete next[entityType];
      return next;
    });
  };

  const handleAddEntityToPurpose = () => {
    if (!selectedEntityToAdd) return;
    setWorkingRules((prev) => ({
      ...prev,
      [selectedEntityToAdd]: 'TOKENIZE',
    }));
    setSelectedEntityToAdd('');
  };

  const handleSaveEntityRules = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rulesPurpose) return;
    try {
      setActionLoading(true);
      const updatePayload: DynamicPurposeUpdateRequest = {
        rules: workingRules,
        change_summary: rulesChangeSummary || `Updated entity rules for ${rulesPurpose.purpose_code}`,
      };
      await adminApi.updatePurpose(rulesPurpose.purpose_code, updatePayload);
      showToast(`Privacy rules for ${rulesPurpose.purpose_code} updated successfully`, 'success');
      setRulesPurpose(null);
      await fetchOverview();
    } catch (err: any) {
      console.error('Save rules error', err);
      showToast(err?.response?.data?.detail || 'Failed to save entity privacy rules', 'error');
    } finally {
      setActionLoading(false);
    }
  };

  // --- Entity Management ---
  const handleOpenEditEntity = (ent: CustomEntity) => {
    setEditingEntity(ent);
    setEntityForm({
      display_name: ent.display_name,
      category: ent.category || 'General PII',
      description: ent.description || '',
      is_active: ent.is_active,
      change_summary: `Updated entity ${ent.entity_type}`,
    });
  };

  const handleSaveEntity = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingEntity) return;
    try {
      setActionLoading(true);
      const updatePayload: CustomEntityUpdateRequest = {
        display_name: entityForm.display_name,
        category: entityForm.category,
        description: entityForm.description,
        is_active: entityForm.is_active,
        change_summary: entityForm.change_summary || `Updated entity ${editingEntity.entity_type}`,
      };
      await adminApi.updateEntity(editingEntity.entity_type, updatePayload);
      showToast(`Entity ${editingEntity.entity_type} updated successfully`, 'success');
      setEditingEntity(null);
      await fetchOverview();
    } catch (err: any) {
      console.error('Save entity error', err);
      showToast(err?.response?.data?.detail || 'Failed to update entity', 'error');
    } finally {
      setActionLoading(false);
    }
  };

  // --- Rollback ---
  const handleExecuteRollback = async () => {
    if (!rollbackTarget) return;
    try {
      setActionLoading(true);
      await adminApi.rollbackPolicy(
        rollbackTarget.version_id,
        `Reverted policy state to version ${rollbackTarget.version_tag}`
      );
      showToast(`Rolled back policy configuration to ${rollbackTarget.version_tag}`, 'success');
      setRollbackTarget(null);
      await fetchOverview();
    } catch (err: any) {
      console.error('Rollback error', err);
      showToast(err?.response?.data?.detail || 'Failed to perform policy rollback', 'error');
    } finally {
      setActionLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-xl font-bold text-slate-900 tracking-tight">
              Privacy Policy Governance & Purpose Configuration
            </h2>
            <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-brand-50 text-brand-700 border border-brand-200">
              <Sparkles className="w-3 h-3 text-brand-500" />
              Snapshot: {activeVersionTag}
            </span>
          </div>
          <p className="text-xs text-slate-500 mt-1">
            Dynamic administration for the 5 canonical MineArena processing purposes and 16 supported entity recognizers.
          </p>
        </div>

        <button
          onClick={fetchOverview}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition shadow-2xs self-start sm:self-auto"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh Configuration
        </button>
      </div>

      {/* Error Alert Banner */}
      {apiError && (
        <div className="p-4 bg-rose-50 border border-rose-200 rounded-xl flex items-start justify-between gap-3 animate-fade-in">
          <div className="flex items-start gap-3">
            <AlertOctagon className="w-5 h-5 text-rose-600 shrink-0 mt-0.5" />
            <div>
              <h4 className="text-xs font-bold text-rose-900">Unable to Synchronize Privacy Configuration</h4>
              <p className="text-xs text-rose-700 mt-0.5">{apiError}</p>
              {apiError.includes('403') || apiError.includes('401') ? (
                <p className="text-[11px] text-rose-600 mt-1 font-medium">
                  Administrative privileges are required. Please verify your active session token.
                </p>
              ) : null}
            </div>
          </div>
          <button
            onClick={fetchOverview}
            className="px-3 py-1.5 text-xs font-semibold text-rose-800 bg-white border border-rose-300 rounded-lg hover:bg-rose-100 transition shrink-0"
          >
            Retry Connection
          </button>
        </div>
      )}

      {/* KPI Overview Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
        <div className="bg-white p-4 rounded-xl border border-slate-200 shadow-sm">
          <div className="flex items-center justify-between text-slate-500">
            <span className="text-xs font-medium uppercase tracking-wider">Active Version</span>
            <Shield className="w-4 h-4 text-brand-500" />
          </div>
          <div className="text-xl font-bold text-slate-900 mt-2 font-mono">
            {activeVersionTag}
          </div>
          <p className="text-[11px] text-slate-400 mt-1">Hot-reloaded into engine</p>
        </div>

        <div className="bg-white p-4 rounded-xl border border-slate-200 shadow-sm">
          <div className="flex items-center justify-between text-slate-500">
            <span className="text-xs font-medium uppercase tracking-wider">Canonical Purposes</span>
            <FileText className="w-4 h-4 text-emerald-500" />
          </div>
          <div className="text-xl font-bold text-slate-900 mt-2">
            {canonicalPurposes.length || 5}
          </div>
          <p className="text-[11px] text-slate-400 mt-1">
            {canonicalPurposes.filter((p) => p.is_active).length} active in gateway
          </p>
        </div>

        <div className="bg-white p-4 rounded-xl border border-slate-200 shadow-sm">
          <div className="flex items-center justify-between text-slate-500">
            <span className="text-xs font-medium uppercase tracking-wider">Supported Entities</span>
            <Tag className="w-4 h-4 text-indigo-500" />
          </div>
          <div className="text-xl font-bold text-slate-900 mt-2">
            {canonicalEntities.length || 16}
          </div>
          <p className="text-[11px] text-slate-400 mt-1">Presidio, GLiNER & Contextual</p>
        </div>

        <div className="bg-white p-4 rounded-xl border border-slate-200 shadow-sm">
          <div className="flex items-center justify-between text-slate-500">
            <span className="text-xs font-medium uppercase tracking-wider">Privacy Actions</span>
            <Lock className="w-4 h-4 text-amber-500" />
          </div>
          <div className="text-sm font-semibold text-slate-800 mt-2.5 flex items-center gap-1 flex-wrap">
            <span className="px-1.5 py-0.5 rounded bg-blue-50 text-blue-700 text-[10px] font-mono">TOKENIZE</span>
            <span className="px-1.5 py-0.5 rounded bg-amber-50 text-amber-700 text-[10px] font-mono">MASK</span>
            <span className="px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 text-[10px] font-mono">BLOCK</span>
            <span className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px] font-mono">ALLOW</span>
          </div>
          <p className="text-[11px] text-slate-400 mt-1">DPDP zero-trust compliance</p>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-2 border-b border-slate-200">
        <button
          onClick={() => setActiveTab('purposes')}
          className={`flex items-center gap-2 px-4 py-2.5 text-xs font-semibold border-b-2 transition ${
            activeTab === 'purposes'
              ? 'border-brand-600 text-brand-600'
              : 'border-transparent text-slate-500 hover:text-slate-800'
          }`}
        >
          <Sliders className="w-3.5 h-3.5" />
          Canonical Purposes ({canonicalPurposes.length || 5})
        </button>

        <button
          onClick={() => setActiveTab('entities')}
          className={`flex items-center gap-2 px-4 py-2.5 text-xs font-semibold border-b-2 transition ${
            activeTab === 'entities'
              ? 'border-brand-600 text-brand-600'
              : 'border-transparent text-slate-500 hover:text-slate-800'
          }`}
        >
          <Tag className="w-3.5 h-3.5" />
          Supported Entities ({canonicalEntities.length || 16})
        </button>

        <button
          onClick={() => setActiveTab('history')}
          className={`flex items-center gap-2 px-4 py-2.5 text-xs font-semibold border-b-2 transition ${
            activeTab === 'history'
              ? 'border-brand-600 text-brand-600'
              : 'border-transparent text-slate-500 hover:text-slate-800'
          }`}
        >
          <History className="w-3.5 h-3.5" />
          Version Audit & Rollback ({history.length})
        </button>
      </div>

      {/* Loading Skeleton */}
      {loading && !overview && (
        <div className="p-12 bg-white rounded-xl border border-slate-200 shadow-sm text-center">
          <div className="w-8 h-8 border-2 border-brand-600 border-t-transparent rounded-full animate-spin mx-auto mb-3" />
          <p className="text-xs font-semibold text-slate-700">Synchronizing Privacy Policy Engine...</p>
          <p className="text-[11px] text-slate-400 mt-1">
            Loading canonical DPDP processing purposes and native entity catalogs.
          </p>
        </div>
      )}

      {/* TAB 1: EXISTING CANONICAL PURPOSES */}
      {!loading && activeTab === 'purposes' && (
        <div className="space-y-4 animate-fade-in">
          <div className="bg-white rounded-xl border border-slate-200 overflow-hidden shadow-sm">
            <div className="p-4 border-b border-slate-100 flex items-center justify-between">
              <div>
                <h3 className="font-semibold text-slate-900 text-sm">Processing Purpose Governance</h3>
                <p className="text-xs text-slate-500">
                  Manage the five canonical DPDP processing purposes. Administrators can edit purpose parameters, manage entity rules, or deactivate purposes.
                </p>
              </div>
            </div>

            <div className="divide-y divide-slate-100">
              {canonicalPurposes.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-400">
                  No canonical purposes found. Please verify backend policy initialization.
                </div>
              ) : (
                canonicalPurposes.map((p) => {
                  const ruleCount = Object.keys(p.rules || {}).length;
                  return (
                    <div key={p.purpose_code} className="p-5 hover:bg-slate-50/50 transition space-y-4">
                      <div className="flex flex-col md:flex-row md:items-start justify-between gap-4">
                        <div>
                          <div className="flex items-center gap-2.5 flex-wrap">
                            <span className="font-bold text-slate-900 text-sm">{p.display_name}</span>
                            <span className="px-2 py-0.5 rounded font-mono text-[11px] font-semibold bg-slate-100 text-slate-700 border border-slate-200">
                              {p.purpose_code}
                            </span>
                            <span
                              className={`px-2 py-0.5 rounded-full text-[10px] font-semibold border ${
                                p.is_active
                                  ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                                  : 'bg-slate-100 text-slate-500 border-slate-200'
                              }`}
                            >
                              {p.is_active ? 'Active' : 'Deactivated'}
                            </span>
                          </div>
                          <p className="text-xs text-slate-600 mt-1 max-w-2xl">{p.description || 'No description provided.'}</p>
                          <div className="flex items-center gap-4 text-[11px] text-slate-400 mt-2 font-mono">
                            <span>Token Mapping TTL: {p.mapping_ttl_seconds}s</span>
                            <span>•</span>
                            <span>Configured Entity Rules: {ruleCount}</span>
                            <span>•</span>
                            <span>Updated: {p.updated_at ? new Date(p.updated_at).toLocaleString() : 'System Baseline'}</span>
                          </div>
                        </div>

                        {/* Working Action Controls */}
                        <div className="flex items-center gap-2 self-start flex-wrap">
                          <button
                            type="button"
                            onClick={() => handleOpenEditPurpose(p)}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg transition shadow-2xs"
                          >
                            <Edit2 className="w-3.5 h-3.5 text-slate-500" />
                            EDIT PURPOSE
                          </button>

                          <button
                            type="button"
                            onClick={() => handleOpenManageRules(p)}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-brand-700 bg-brand-50 hover:bg-brand-100 border border-brand-200 rounded-lg transition"
                          >
                            <Sliders className="w-3.5 h-3.5 text-brand-600" />
                            MANAGE ENTITY RULES
                          </button>

                          {p.is_active ? (
                            <button
                              type="button"
                              onClick={() => setDeactivatingPurpose(p)}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-rose-700 bg-rose-50 hover:bg-rose-100 border border-rose-200 rounded-lg transition"
                            >
                              <PowerOff className="w-3.5 h-3.5 text-rose-600" />
                              DEACTIVATE
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={async () => {
                                try {
                                  setActionLoading(true);
                                  await adminApi.updatePurpose(p.purpose_code, {
                                    is_active: true,
                                    change_summary: `Re-activated purpose ${p.purpose_code}`,
                                  });
                                  showToast(`Re-activated purpose ${p.purpose_code}`, 'success');
                                  await fetchOverview();
                                } catch (err: any) {
                                  showToast(err?.response?.data?.detail || 'Failed to activate purpose', 'error');
                                } finally {
                                  setActionLoading(false);
                                }
                              }}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-emerald-700 bg-emerald-50 hover:bg-emerald-100 border border-emerald-200 rounded-lg transition"
                            >
                              <Power className="w-3.5 h-3.5 text-emerald-600" />
                              ACTIVATE
                            </button>
                          )}
                        </div>
                      </div>

                      {/* Configured Entity Action Matrix */}
                      <div className="pt-2 border-t border-slate-100">
                        <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-2 flex items-center justify-between">
                          <span>Configured Entity Actions ({ruleCount})</span>
                          <span className="text-[10px] text-slate-400 italic font-normal">
                            Unlisted entities automatically default to BLOCK
                          </span>
                        </div>
                        <div className="flex flex-wrap gap-2">
                          {ruleCount === 0 ? (
                            <span className="text-xs text-slate-400 italic">No entities configured. All entities will be blocked.</span>
                          ) : (
                            Object.entries(p.rules || {}).map(([ent, action]) => {
                              const actionColors: Record<PolicyActionType, string> = {
                                TOKENIZE: 'bg-blue-50 text-blue-700 border-blue-200',
                                MASK: 'bg-amber-50 text-amber-700 border-amber-200',
                                BLOCK: 'bg-rose-50 text-rose-700 border-rose-200',
                                ALLOW: 'bg-emerald-50 text-emerald-700 border-emerald-200',
                              };
                              return (
                                <div
                                  key={ent}
                                  className={`flex items-center gap-1.5 px-2.5 py-1 rounded text-xs border font-mono ${
                                    actionColors[action] || 'bg-slate-50 text-slate-700 border-slate-200'
                                  }`}
                                >
                                  <span className="font-semibold">{ent}:</span>
                                  <span className="text-[10px] font-bold">{action}</span>
                                </div>
                              );
                            })
                          )}
                        </div>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: EXISTING SUPPORTED ENTITIES */}
      {!loading && activeTab === 'entities' && (
        <div className="space-y-4 animate-fade-in">
          <div className="bg-white rounded-xl border border-slate-200 overflow-hidden shadow-sm">
            <div className="p-4 border-b border-slate-100 flex items-center justify-between">
              <div>
                <h3 className="font-semibold text-slate-900 text-sm">Supported Entity Recognizer Registry</h3>
                <p className="text-xs text-slate-500">
                  Inspect and manage the 16 native entities detected across Presidio, GLiNER, and contextual business recognizers.
                </p>
              </div>
            </div>

            <div className="divide-y divide-slate-100">
              {canonicalEntities.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-400">
                  No supported entities found. Please verify backend entity registry.
                </div>
              ) : (
                canonicalEntities.map((ent) => {
                  const badge = getDetectionEngineBadge(ent);
                  return (
                    <div key={ent.entity_type} className="p-5 hover:bg-slate-50/50 transition">
                      <div className="flex flex-col md:flex-row md:items-start justify-between gap-4">
                        <div className="space-y-1.5">
                          <div className="flex items-center gap-2.5 flex-wrap">
                            <span className="font-bold text-slate-900 text-sm">{ent.display_name}</span>
                            <span className="px-2 py-0.5 rounded font-mono text-[11px] font-semibold bg-slate-100 text-slate-700 border border-slate-200">
                              {ent.entity_type}
                            </span>
                            <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-slate-50 text-slate-600 border border-slate-200">
                              {ent.category || 'General PII'}
                            </span>
                            <span
                              className={`px-2 py-0.5 rounded-full text-[10px] font-semibold border ${
                                ent.is_active
                                  ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                                  : 'bg-slate-100 text-slate-500 border-slate-200'
                              }`}
                            >
                              {ent.is_active ? 'Active' : 'Disabled'}
                            </span>
                          </div>

                          <div className="flex items-center gap-2 pt-0.5">
                            <span className="text-[11px] text-slate-400 font-medium">Detection Engine:</span>
                            <span className={`px-2 py-0.5 rounded text-[11px] font-semibold border ${badge.className}`}>
                              {badge.label}
                            </span>
                          </div>

                          <p className="text-xs text-slate-600 max-w-2xl">{ent.description || 'Native recognition model.'}</p>

                          <div className="flex items-center gap-4 text-[11px] text-slate-400 font-mono pt-1">
                            <span>Base Confidence: {ent.confidence_score ?? ent.min_confidence ?? 0.85}</span>
                            <span>•</span>
                            <span>Registered: {ent.created_at ? new Date(ent.created_at).toLocaleDateString() : 'System Baseline'}</span>
                          </div>
                        </div>

                        {/* Working Edit Button */}
                        <button
                          type="button"
                          onClick={() => handleOpenEditEntity(ent)}
                          className="self-start inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg transition shadow-2xs"
                        >
                          <Edit2 className="w-3.5 h-3.5 text-slate-500" />
                          EDIT ENTITY
                        </button>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: VERSION HISTORY & ROLLBACK */}
      {!loading && activeTab === 'history' && (
        <div className="space-y-4 animate-fade-in">
          <div className="bg-white rounded-xl border border-slate-200 overflow-hidden shadow-sm">
            <div className="p-4 border-b border-slate-100">
              <h3 className="font-semibold text-slate-900 text-sm">Policy Configuration Audit & Rollback</h3>
              <p className="text-xs text-slate-500">
                Every modification creates an immutable snapshot. Platform admins can revert configuration to any prior stable version.
              </p>
            </div>

            <div className="divide-y divide-slate-100">
              {history.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-400">No version history records found.</div>
              ) : (
                history.map((ver) => {
                  const isCurrent = ver.version_tag === activeVersionTag;
                  return (
                    <div key={ver.version_id} className="p-4 flex items-center justify-between hover:bg-slate-50/50 transition">
                      <div className="flex items-start gap-3">
                        <div
                          className={`w-8 h-8 rounded-full flex items-center justify-center shrink-0 mt-0.5 ${
                            isCurrent ? 'bg-emerald-100 text-emerald-700' : 'bg-slate-100 text-slate-500'
                          }`}
                        >
                          {isCurrent ? <Check className="w-4 h-4" /> : <History className="w-4 h-4" />}
                        </div>
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-xs font-bold text-slate-900">{ver.version_tag}</span>
                            {isCurrent && (
                              <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
                                Current Active
                              </span>
                            )}
                          </div>
                          <p className="text-xs text-slate-600 mt-0.5">{ver.change_summary}</p>
                          <div className="flex items-center gap-3 text-[11px] text-slate-400 font-mono mt-1">
                            <span>Author: {ver.created_by}</span>
                            <span>•</span>
                            <span>Created: {new Date(ver.created_at).toLocaleString()}</span>
                          </div>
                        </div>
                      </div>

                      {!isCurrent && (
                        <button
                          type="button"
                          onClick={() => setRollbackTarget(ver)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg transition shadow-2xs"
                        >
                          <RotateCcw className="w-3.5 h-3.5 text-slate-500" />
                          Rollback to this
                        </button>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}

      {/* MODAL 1: EDIT PURPOSE DETAILS */}
      {editingPurpose && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 backdrop-blur-sm p-4">
          <div className="bg-white rounded-2xl shadow-xl border border-slate-200 w-full max-w-lg overflow-hidden animate-fade-in">
            <div className="p-5 border-b border-slate-100 flex items-center justify-between">
              <div>
                <h3 className="font-bold text-slate-900 text-base">
                  Edit Purpose: {editingPurpose.display_name}
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Update purpose title, description, token vault TTL, or activation status.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setEditingPurpose(null)}
                className="p-1 rounded-lg text-slate-400 hover:text-slate-600 hover:bg-slate-100"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleSavePurposeDetails} className="p-6 space-y-4">
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Purpose Code (Immutable)
                </label>
                <input
                  type="text"
                  disabled
                  value={editingPurpose.purpose_code}
                  className="w-full px-3 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg font-mono text-slate-500 cursor-not-allowed"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Display Name
                </label>
                <input
                  type="text"
                  required
                  value={purposeForm.display_name}
                  onChange={(e) => setPurposeForm({ ...purposeForm, display_name: e.target.value })}
                  className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-brand-500"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Description
                </label>
                <textarea
                  rows={2}
                  value={purposeForm.description}
                  onChange={(e) => setPurposeForm({ ...purposeForm, description: e.target.value })}
                  className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-brand-500"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">
                    Token Vault TTL (Seconds)
                  </label>
                  <input
                    type="number"
                    min={60}
                    max={86400}
                    required
                    value={purposeForm.mapping_ttl_seconds}
                    onChange={(e) =>
                      setPurposeForm({ ...purposeForm, mapping_ttl_seconds: parseInt(e.target.value) || 900 })
                    }
                    className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-brand-500"
                  />
                  <p className="text-[11px] text-slate-400 mt-1">Default 900s (15 min).</p>
                </div>

                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">
                    Activation Status
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer text-xs font-medium text-slate-700 mt-2.5">
                    <input
                      type="checkbox"
                      checked={purposeForm.is_active}
                      onChange={(e) => setPurposeForm({ ...purposeForm, is_active: e.target.checked })}
                      className="rounded text-brand-600 focus:ring-brand-500"
                    />
                    <span>Active for Gateway Processing</span>
                  </label>
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Change Summary (Audit Log)
                </label>
                <input
                  type="text"
                  required
                  value={purposeForm.change_summary}
                  onChange={(e) => setPurposeForm({ ...purposeForm, change_summary: e.target.value })}
                  placeholder="Reason for change..."
                  className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-brand-500"
                />
              </div>

              <div className="pt-3 border-t border-slate-100 flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setEditingPurpose(null)}
                  className="px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 rounded-lg transition"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={actionLoading}
                  className="px-4 py-2 text-xs font-semibold text-white bg-brand-600 hover:bg-brand-700 rounded-lg transition disabled:opacity-50"
                >
                  {actionLoading ? 'Saving...' : 'Save Changes'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODAL 2: MANAGE ENTITY RULES */}
      {rulesPurpose && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 backdrop-blur-sm p-4 overflow-y-auto">
          <div className="bg-white rounded-2xl shadow-xl border border-slate-200 w-full max-w-2xl my-8 overflow-hidden animate-fade-in">
            <div className="p-5 border-b border-slate-100 flex items-center justify-between">
              <div>
                <div className="flex items-center gap-2">
                  <h3 className="font-bold text-slate-900 text-base">
                    Manage Entity Rules: {rulesPurpose.display_name}
                  </h3>
                  <span className="px-2 py-0.5 rounded font-mono text-[11px] font-semibold bg-slate-100 text-slate-700 border border-slate-200">
                    {rulesPurpose.purpose_code}
                  </span>
                </div>
                <p className="text-xs text-slate-500 mt-0.5">
                  Configure privacy actions per entity. Add existing supported entities or remove them to default to BLOCK.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setRulesPurpose(null)}
                className="p-1 rounded-lg text-slate-400 hover:text-slate-600 hover:bg-slate-100"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleSaveEntityRules} className="p-6 space-y-4 max-h-[75vh] overflow-y-auto">
              {/* Add Existing Entity to Purpose */}
              <div className="p-3.5 bg-slate-50 rounded-xl border border-slate-200 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
                <div className="flex-1 w-full sm:w-auto">
                  <label className="block text-[11px] font-semibold text-slate-600 uppercase tracking-wider mb-1">
                    Add Existing Supported Entity to Purpose
                  </label>
                  <select
                    value={selectedEntityToAdd}
                    onChange={(e) => setSelectedEntityToAdd(e.target.value)}
                    className="w-full px-3 py-1.5 text-xs border border-slate-200 rounded-lg bg-white focus:outline-none focus:ring-2 focus:ring-brand-500 font-medium"
                  >
                    <option value="">Select an entity to add...</option>
                    {availableEntitiesToAdd.map((ent) => (
                      <option key={ent.entity_type} value={ent.entity_type}>
                        {ent.display_name} ({ent.entity_type})
                      </option>
                    ))}
                  </select>
                </div>

                <button
                  type="button"
                  disabled={!selectedEntityToAdd}
                  onClick={handleAddEntityToPurpose}
                  className="sm:self-end inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-white bg-brand-600 hover:bg-brand-700 rounded-lg transition disabled:opacity-40 disabled:cursor-not-allowed shrink-0"
                >
                  <PlusCircle className="w-3.5 h-3.5" />
                  Add Entity
                </button>
              </div>

              {/* Entity Rules Matrix */}
              <div>
                <div className="flex items-center justify-between mb-2">
                  <label className="text-xs font-semibold text-slate-700">
                    Configured Entities ({Object.keys(workingRules).length})
                  </label>
                  <span className="text-[11px] text-slate-400 italic">
                    Unlisted entities automatically default to BLOCK
                  </span>
                </div>

                <div className="border border-slate-200 rounded-xl overflow-hidden divide-y divide-slate-100 max-h-72 overflow-y-auto">
                  {Object.keys(workingRules).length === 0 ? (
                    <div className="p-8 text-center text-xs text-slate-400 italic">
                      No entities configured for this purpose. All entities will default to BLOCK.
                    </div>
                  ) : (
                    Object.entries(workingRules).map(([entType, action]) => {
                      const entityMeta = canonicalEntities.find((e) => e.entity_type === entType);
                      return (
                        <div key={entType} className="p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 bg-white">
                          <div>
                            <span className="font-semibold text-xs text-slate-900">
                              {entityMeta?.display_name || entType}
                            </span>
                            <span className="ml-2 font-mono text-[11px] text-slate-400">({entType})</span>
                          </div>

                          <div className="flex items-center gap-2 self-end sm:self-center">
                            <div className="flex items-center gap-1">
                              {SUPPORTED_ACTIONS.map((act) => (
                                <button
                                  key={act}
                                  type="button"
                                  onClick={() => handleSetEntityAction(entType, act)}
                                  className={`px-2 py-1 rounded text-[10px] font-bold font-mono transition ${
                                    action === act
                                      ? act === 'TOKENIZE'
                                        ? 'bg-blue-600 text-white shadow-2xs'
                                        : act === 'MASK'
                                        ? 'bg-amber-600 text-white shadow-2xs'
                                        : act === 'BLOCK'
                                        ? 'bg-rose-600 text-white shadow-2xs'
                                        : 'bg-emerald-600 text-white shadow-2xs'
                                      : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                                  }`}
                                >
                                  {act}
                                </button>
                              ))}
                            </div>

                            <button
                              type="button"
                              onClick={() => handleRemoveEntityFromPurpose(entType)}
                              title="Remove entity from purpose (defaults to BLOCK)"
                              className="p-1 rounded text-slate-400 hover:text-rose-600 hover:bg-rose-50 transition"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </div>
                      );
                    })
                  )}
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Change Summary (Audit Log)
                </label>
                <input
                  type="text"
                  required
                  value={rulesChangeSummary}
                  onChange={(e) => setRulesChangeSummary(e.target.value)}
                  placeholder="Reason for rule update..."
                  className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-brand-500"
                />
              </div>

              <div className="pt-3 border-t border-slate-100 flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setRulesPurpose(null)}
                  className="px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 rounded-lg transition"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={actionLoading}
                  className="px-4 py-2 text-xs font-semibold text-white bg-brand-600 hover:bg-brand-700 rounded-lg transition disabled:opacity-50"
                >
                  {actionLoading ? 'Saving Rules...' : 'Save Rules'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODAL 3: EDIT ENTITY DETAILS */}
      {editingEntity && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 backdrop-blur-sm p-4">
          <div className="bg-white rounded-2xl shadow-xl border border-slate-200 w-full max-w-lg overflow-hidden animate-fade-in">
            <div className="p-5 border-b border-slate-100 flex items-center justify-between">
              <div>
                <h3 className="font-bold text-slate-900 text-base">
                  Edit Supported Entity: {editingEntity.entity_type}
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Update display metadata, classification category, or toggle global active status.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setEditingEntity(null)}
                className="p-1 rounded-lg text-slate-400 hover:text-slate-600 hover:bg-slate-100"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleSaveEntity} className="p-6 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">
                    Display Name
                  </label>
                  <input
                    type="text"
                    required
                    value={entityForm.display_name}
                    onChange={(e) => setEntityForm({ ...entityForm, display_name: e.target.value })}
                    className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-brand-500"
                  />
                </div>

                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">
                    Classification Category
                  </label>
                  <input
                    type="text"
                    required
                    value={entityForm.category}
                    onChange={(e) => setEntityForm({ ...entityForm, category: e.target.value })}
                    className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-brand-500"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Description
                </label>
                <textarea
                  rows={2}
                  value={entityForm.description}
                  onChange={(e) => setEntityForm({ ...entityForm, description: e.target.value })}
                  className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-brand-500"
                />
              </div>

              <div className="p-3 bg-slate-50 rounded-lg border border-slate-200 text-xs text-slate-600">
                <span className="font-semibold block text-slate-800 mb-1">Detection Mechanism:</span>
                <span className="font-mono text-[11px] text-slate-700 bg-white px-2 py-0.5 rounded border border-slate-200">
                  {editingEntity.detection_method || editingEntity.detection_mechanism || 'Native Engine'}
                </span>
                <p className="text-[11px] text-slate-400 mt-1.5">
                  Native recognizers are preserved. Disabling this entity deactivates it without removing the underlying recognition engine.
                </p>
              </div>

              <div>
                <label className="flex items-center gap-2 cursor-pointer text-xs font-medium text-slate-700">
                  <input
                    type="checkbox"
                    checked={entityForm.is_active}
                    onChange={(e) => setEntityForm({ ...entityForm, is_active: e.target.checked })}
                    className="rounded text-brand-600 focus:ring-brand-500"
                  />
                  <span>Active Entity (Enabled for Recognition)</span>
                </label>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Change Summary (Audit Log)
                </label>
                <input
                  type="text"
                  required
                  value={entityForm.change_summary}
                  onChange={(e) => setEntityForm({ ...entityForm, change_summary: e.target.value })}
                  placeholder="Reason for change..."
                  className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-brand-500"
                />
              </div>

              <div className="pt-3 border-t border-slate-100 flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setEditingEntity(null)}
                  className="px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 rounded-lg transition"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={actionLoading}
                  className="px-4 py-2 text-xs font-semibold text-white bg-brand-600 hover:bg-brand-700 rounded-lg transition disabled:opacity-50"
                >
                  {actionLoading ? 'Saving...' : 'Save Entity'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODAL 4: DEACTIVATE PURPOSE CONFIRMATION */}
      {deactivatingPurpose && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 backdrop-blur-sm p-4">
          <div className="bg-white rounded-2xl shadow-xl border border-slate-200 w-full max-w-md overflow-hidden animate-fade-in">
            <div className="p-5 border-b border-slate-100 flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-rose-50 border border-rose-200 flex items-center justify-center text-rose-600 shrink-0">
                <AlertOctagon className="w-5 h-5" />
              </div>
              <div>
                <h3 className="font-bold text-slate-900 text-sm">
                  Deactivate Purpose: {deactivatingPurpose.purpose_code}?
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Zero-trust processing impact warning
                </p>
              </div>
            </div>

            <div className="p-6 space-y-3">
              <p className="text-xs text-slate-600 leading-relaxed">
                Deactivating <span className="font-semibold text-slate-900">{deactivatingPurpose.display_name}</span> will remove it from active enterprise processing purposes.
              </p>
              <div className="p-3 bg-amber-50 rounded-lg border border-amber-200 text-xs text-amber-800">
                <p className="font-semibold flex items-center gap-1.5">
                  <ShieldAlert className="w-4 h-4 text-amber-600" />
                  Preserved Audit Trail
                </p>
                <p className="text-[11px] text-amber-700 mt-1">
                  Historical processing logs and audit snapshots are preserved. You can re-activate this purpose at any time.
                </p>
              </div>
            </div>

            <div className="p-4 bg-slate-50 border-t border-slate-100 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setDeactivatingPurpose(null)}
                className="px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-200 rounded-lg transition"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={actionLoading}
                onClick={handleConfirmDeactivatePurpose}
                className="px-4 py-2 text-xs font-semibold text-white bg-rose-600 hover:bg-rose-700 rounded-lg transition disabled:opacity-50"
              >
                {actionLoading ? 'Deactivating...' : 'Confirm Deactivation'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL 5: ROLLBACK CONFIRMATION */}
      {rollbackTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 backdrop-blur-sm p-4">
          <div className="bg-white rounded-2xl shadow-xl border border-slate-200 w-full max-w-md overflow-hidden animate-fade-in">
            <div className="p-5 border-b border-slate-100 flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-amber-50 border border-amber-200 flex items-center justify-center text-amber-600 shrink-0">
                <RotateCcw className="w-5 h-5" />
              </div>
              <div>
                <h3 className="font-bold text-slate-900 text-sm">
                  Rollback to Version: {rollbackTarget.version_tag}?
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Restore previous policy configuration snapshot
                </p>
              </div>
            </div>

            <div className="p-6 space-y-3">
              <p className="text-xs text-slate-600 leading-relaxed">
                This will revert all processing purposes and entity actions to match snapshot{' '}
                <span className="font-mono font-semibold text-slate-900">{rollbackTarget.version_tag}</span>.
              </p>
              <div className="p-3 bg-slate-50 rounded-lg border border-slate-200 text-[11px] text-slate-600 font-mono">
                <div>Snapshot Summary: {rollbackTarget.change_summary}</div>
                <div className="mt-1 text-slate-400">Created: {new Date(rollbackTarget.created_at).toLocaleString()}</div>
              </div>
            </div>

            <div className="p-4 bg-slate-50 border-t border-slate-100 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setRollbackTarget(null)}
                className="px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-200 rounded-lg transition"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={actionLoading}
                onClick={handleExecuteRollback}
                className="px-4 py-2 text-xs font-semibold text-white bg-amber-600 hover:bg-amber-700 rounded-lg transition disabled:opacity-50"
              >
                {actionLoading ? 'Rolling back...' : 'Confirm Rollback'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export const AdminPrivacyConfigPage: React.FC = () => {
  return (
    <ErrorBoundary fallbackTitle="Admin Privacy Configuration Rendering Error">
      <AdminPrivacyConfigContent />
    </ErrorBoundary>
  );
};

export default AdminPrivacyConfigPage;
