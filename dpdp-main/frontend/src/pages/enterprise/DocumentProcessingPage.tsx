import React, { useState, useEffect, useCallback } from 'react';
import {
  FileText,
  RefreshCw,
  AlertCircle,
  FileCheck2,
  FileSpreadsheet,
  FileCode2,
  Table as TableIcon,
  CheckCircle2,
  Eye,
  Clock,
  Sparkles,
  Cpu,
  Layers,
} from 'lucide-react';
import { documentApi } from '../../services/api';
import {
  DocumentSummary,
  DocumentExtractionResponse,
  DocumentEntityResponse,
  DocumentAnalysisResponse,
  PolicyPurpose,
  AvailablePurposeSummary,
} from '../../types/api';
import { useToast } from '../../context/ToastContext';
import { StatusBadge } from '../../components/StatusBadge';
import { DocumentDropzone } from '../../components/documents/DocumentDropzone';
import { ExtractedTextViewer } from '../../components/documents/ExtractedTextViewer';
import { TablePreviewModal } from '../../components/documents/TablePreviewModal';
import { TrustScoreWidget } from '../../components/documents/TrustScoreWidget';
import { AnalysisResultsView } from '../../components/documents/AnalysisResultsView';
import { EnterpriseReviewDrawer } from '../../components/documents/EnterpriseReviewDrawer';
import { ErrorBoundary } from '../../components/ErrorBoundary';

const getFormatIcon = (format: string) => {
  switch (format) {
    case 'XLSX':
    case 'CSV':
      return <FileSpreadsheet className="w-4 h-4 text-emerald-600" />;
    case 'JSON':
      return <FileCode2 className="w-4 h-4 text-amber-600" />;
    default:
      return <FileText className="w-4 h-4 text-blue-600" />;
  }
};

export const DocumentProcessingPage: React.FC = () => {
  const { showToast } = useToast();

  const [documents, setDocuments] = useState<DocumentSummary[]>([]);
  const [selectedDocId, setSelectedDocId] = useState<string | null>(null);
  const [extraction, setExtraction] = useState<DocumentExtractionResponse | null>(null);
  const [entities, setEntities] = useState<DocumentEntityResponse | null>(null);
  const [analysis, setAnalysis] = useState<DocumentAnalysisResponse | null>(null);

  const [isLoadingDocs, setIsLoadingDocs] = useState<boolean>(true);
  const [isLoadingDetails, setIsLoadingDetails] = useState<boolean>(false);
  const [isUploading, setIsUploading] = useState<boolean>(false);
  const [uploadProgress, setUploadProgress] = useState<number>(0);
  const [isTableModalOpen, setIsTableModalOpen] = useState<boolean>(false);

  // M11 Processing State
  const [activeTab, setActiveTab] = useState<'preview' | 'analysis'>('preview');
  const [availablePurposes, setAvailablePurposes] = useState<AvailablePurposeSummary[]>([]);
  const [procPurpose, setProcPurpose] = useState<string>('GENERAL');
  const [procProvider, setProcProvider] = useState<'gemini' | 'ollama'>('ollama');
  const [availableModels, setAvailableModels] = useState<string[]>([]);
  const [selectedModel, setSelectedModel] = useState<string>('qwen2.5:1.5b');
  const [isLoadingModels, setIsLoadingModels] = useState<boolean>(false);
  const [isProcessing, setIsProcessing] = useState<boolean>(false);
  const [isReviewDrawerOpen, setIsReviewDrawerOpen] = useState<boolean>(false);

  // Load available dynamic purposes (defaulting to canonical GENERAL)
  useEffect(() => {
    const fetchPurposes = async () => {
      try {
        const purposes = await documentApi.getAvailablePurposes();
        if (purposes && purposes.length > 0) {
          setAvailablePurposes(purposes);
          const hasGeneral = purposes.some((p) => p.purpose_code === 'GENERAL');
          setProcPurpose(hasGeneral ? 'GENERAL' : purposes[0].purpose_code);
        }
      } catch (err) {
        console.error('Failed to load dynamic purposes', err);
      }
    };
    fetchPurposes();
  }, []);

  // Dynamically load installed models for selected provider
  useEffect(() => {
    const fetchModels = async () => {
      setIsLoadingModels(true);
      try {
        const res = await documentApi.getLLMModels(procProvider);
        if (res && res.models && res.models.length > 0) {
          setAvailableModels(res.models);
          setSelectedModel(res.default_model || res.models[0]);
        } else {
          setAvailableModels([]);
          setSelectedModel('');
        }
      } catch (err) {
        console.warn(`Failed to dynamically load models for ${procProvider}:`, err);
        setAvailableModels([]);
        setSelectedModel('');
      } finally {
        setIsLoadingModels(false);
      }
    };
    fetchModels();
  }, [procProvider]);

  // Load document list
  const loadDocuments = useCallback(async () => {
    setIsLoadingDocs(true);
    try {
      const res = await documentApi.listDocuments();
      setDocuments(res.documents);
      if (res.documents.length > 0) {
        setSelectedDocId((prev) => prev || res.documents[0].document_id);
      }
    } catch (err: any) {
      showToast(err.response?.data?.detail || 'Failed to load document records.', 'error');
    } finally {
      setIsLoadingDocs(false);
    }
  }, [showToast]);

  useEffect(() => {
    loadDocuments();
  }, [loadDocuments]);

  // Load selected document details (extraction preview, detected entities, and existing analysis)
  const fetchDetails = useCallback(async (docId: string) => {
    setIsLoadingDetails(true);
    try {
      const [extData, entData] = await Promise.all([
        documentApi.getDocumentExtraction(docId),
        documentApi.getDocumentEntities(docId),
      ]);
      setExtraction(extData);
      setEntities(entData);

      // Attempt to load existing analysis if available
      try {
        const anaData = await documentApi.getDocumentAnalysis(docId);
        setAnalysis(anaData);
        if (anaData && anaData.status === 'COMPLETED') {
          setActiveTab('analysis');
        }
      } catch {
        setAnalysis(null);
        setActiveTab('preview');
      }
    } catch (err: any) {
      showToast(err.response?.data?.detail || 'Failed to fetch document extraction details.', 'error');
    } finally {
      setIsLoadingDetails(false);
    }
  }, [showToast]);

  useEffect(() => {
    if (!selectedDocId) {
      setExtraction(null);
      setEntities(null);
      setAnalysis(null);
      return;
    }
    fetchDetails(selectedDocId);
  }, [selectedDocId, fetchDetails]);

  // Handle upload
  const handleUpload = async (file: File, purpose: string) => {
    setIsUploading(true);
    setUploadProgress(10);
    try {
      const res = await documentApi.uploadDocument(file, purpose, (progressEvent) => {
        if (progressEvent.total) {
          const percent = Math.round((progressEvent.loaded * 100) / progressEvent.total);
          setUploadProgress(percent);
        }
      });

      showToast(
        `Document processed: ${res.total_entities_detected} entities detected (Decision: ${res.policy_decision}).`,
        res.status === 'POLICY_VIOLATION' ? 'info' : 'success'
      );

      // Refresh list and select the newly uploaded doc
      await loadDocuments();
      setSelectedDocId(res.document_id);
      setActiveTab('preview');
    } catch (err: any) {
      const detail = err.response?.data?.detail || err.message || 'Upload failed.';
      showToast(detail, 'error');
    } finally {
      setIsUploading(false);
      setUploadProgress(0);
    }
  };

  // Handle intelligent processing
  const handleProcessWithLLM = async () => {
    if (!selectedDocId || isProcessing) return;
    setIsProcessing(true);
    setActiveTab('analysis');
    try {
      const res = await documentApi.processDocument(selectedDocId, {
        purpose: procPurpose,
        provider: procProvider,
        model: selectedModel || undefined,
      });
      setAnalysis(res);
      if (res.status === 'COMPLETED') {
        showToast(
          `Analysis completed with trust score: ${res.trust_score?.overall_score?.toFixed(1) || '0.0'}/100.`,
          'success'
        );
      } else {
        showToast(
          `Processing returned status ${res.status}. Diagnostic details available.`,
          'info'
        );
      }
    } catch (err: any) {
      console.warn('Document processing encountered an error:', err);
      setActiveTab('analysis');

      // Check if response contains a saved DocumentAnalysisResponse
      if (err.response?.data && err.response.data.analysis_id) {
        setAnalysis(err.response.data);
      } else {
        // Try fetching persisted analysis record from server (poll up to 3 times in case of late completion)
        let foundRecord = false;
        for (let i = 0; i < 3; i++) {
          try {
            await new Promise((r) => setTimeout(r, 1500));
            const persisted = await documentApi.getDocumentAnalysis(selectedDocId);
            if (persisted && persisted.analysis_id) {
              setAnalysis(persisted);
              foundRecord = true;
              break;
            }
          } catch {
            // continue polling
          }
        }

        if (!foundRecord) {
          // Construct fallback diagnostic response
          const detailMsg = err.response?.data?.detail || err.message || 'Processing failed';
          const errorCode = typeof detailMsg === 'string' && detailMsg.includes('[') && detailMsg.includes(']')
            ? detailMsg.split('[')[1].split(']')[0].trim()
            : 'LLM_PROCESSING_ERROR';

          setAnalysis({
            success: false,
            analysis_id: `err-${Date.now()}`,
            document_id: selectedDocId,
            status: 'FAILED',
            purpose: procPurpose,
            provider: procProvider,
            applied_actions: {},
            sanitized_prompt_preview: '',
            diagnostic: {
              error_code: errorCode,
              pipeline_stage: 'LLM_INVOCATION',
              reason: 'Analysis Pipeline Error',
              detail: typeof detailMsg === 'string' ? detailMsg : JSON.stringify(detailMsg),
              remediation: 'Check enterprise purpose permissions, API keys, and LLM service availability.',
            },
            created_at: new Date().toISOString(),
          });
          const rawDetail = err.response?.data?.detail || err.message || 'Intelligent processing failed.';
          showToast(typeof rawDetail === 'string' ? rawDetail : 'Analysis failed', 'error');
        } else {
          showToast('Analysis completed with diagnostic notes. Review findings below.', 'info');
        }
      }
    } finally {
      setIsProcessing(false);
    }
  };

  const selectedDocSummary = documents.find((d) => d.document_id === selectedDocId);

  return (
    <div className="space-y-8 animate-fade-in">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900">
            Intelligent Privacy Gateway & LLM Segregation
          </h1>
          <p className="text-xs text-slate-500 mt-1">
            Zero-trust multi-layer PII sanitization, structured LLM risk evaluation, and explainable trust scoring.
          </p>
        </div>

        <button
          onClick={loadDocuments}
          disabled={isLoadingDocs}
          className="flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors shadow-xs"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isLoadingDocs ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Upload Dropzone */}
      <DocumentDropzone
        onUpload={handleUpload}
        isUploading={isUploading}
        uploadProgress={uploadProgress}
        availablePurposes={availablePurposes}
      />

      {/* Main Grid: Document History & Inspection View */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8">
        {/* Left: Document History List */}
        <div className="lg:col-span-5 bg-white rounded-xl border border-slate-200/80 shadow-sm overflow-hidden flex flex-col">
          <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between bg-slate-50/70">
            <h2 className="text-sm font-semibold text-slate-900">Processed Documents</h2>
            <span className="text-xs font-medium text-slate-400">{(documents || []).length} record(s)</span>
          </div>

          <div className="divide-y divide-slate-100 overflow-y-auto max-h-[600px]">
            {isLoadingDocs && (!documents || documents.length === 0) ? (
              <div className="p-8 text-center text-slate-400 text-xs">
                <div className="w-6 h-6 border-2 border-brand-600 border-t-transparent rounded-full animate-spin mx-auto mb-2" />
                Loading documents...
              </div>
            ) : (!documents || documents.length === 0) ? (
              <div className="p-8 text-center text-slate-400 text-xs italic">
                No documents uploaded yet. Use the dropzone above to process a file.
              </div>
            ) : (
              (documents || []).map((doc) => {
                if (!doc) return null;
                const isSelected = doc.document_id === selectedDocId;
                const fileSize = doc.file_size_bytes != null ? (doc.file_size_bytes / 1024).toFixed(0) : '0';
                const createdDate = doc.created_at ? new Date(doc.created_at).toLocaleDateString() : 'N/A';
                return (
                  <div
                    key={doc.document_id}
                    onClick={() => setSelectedDocId(doc.document_id)}
                    className={`p-4 cursor-pointer transition-colors ${
                      isSelected ? 'bg-brand-50/70 border-l-4 border-brand-600' : 'hover:bg-slate-50'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2 mb-1.5">
                      <div className="flex items-center gap-2 overflow-hidden">
                        {getFormatIcon(doc.file_format || 'pdf')}
                        <span className="font-medium text-xs text-slate-900 truncate">
                          {doc.original_filename || 'Untitled Document'}
                        </span>
                      </div>
                      <StatusBadge status={doc.status || 'PROCESSED'} />
                    </div>

                    <div className="flex items-center justify-between text-[11px] text-slate-500">
                      <span>Purpose: <span className="font-semibold text-slate-700">{doc.purpose || 'N/A'}</span></span>
                      <span>Decision: <span className="font-mono font-semibold">{doc.policy_decision || 'ALLOW'}</span></span>
                    </div>

                    <div className="flex items-center justify-between text-[10px] text-slate-400 mt-2">
                      <span>{fileSize} KB • {doc.total_entities_detected ?? 0} entity(ies)</span>
                      <span>{createdDate}</span>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Right: Detailed Inspection, LLM Action Bar & Analysis */}
        <div className="lg:col-span-7 space-y-6">
          {/* M11 Action Bar */}
          {selectedDocId && (
            <div className="bg-white rounded-xl border border-slate-200/80 shadow-sm p-4 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <Sparkles className="w-4 h-4 text-brand-600" />
                  <span className="font-bold text-xs text-slate-900 uppercase tracking-wider">
                    Analyze with Privacy Gateway
                  </span>
                </div>

                {/* View Tabs */}
                <div className="flex items-center bg-slate-100 p-0.5 rounded-lg text-xs font-medium">
                  <button
                    onClick={() => setActiveTab('preview')}
                    className={`px-3 py-1 rounded-md transition-all ${
                      activeTab === 'preview'
                        ? 'bg-white text-slate-900 shadow-2xs font-semibold'
                        : 'text-slate-500 hover:text-slate-700'
                    }`}
                  >
                    Extraction Preview
                  </button>
                  <button
                    onClick={() => setActiveTab('analysis')}
                    className={`px-3 py-1 rounded-md transition-all ${
                      activeTab === 'analysis'
                        ? 'bg-white text-brand-700 shadow-2xs font-semibold'
                        : 'text-slate-500 hover:text-slate-700'
                    }`}
                  >
                    LLM Analysis {analysis ? '• Active' : ''}
                  </button>
                </div>
              </div>

              {/* Action Controls */}
              <div className="flex flex-wrap items-center gap-3 pt-2 border-t border-slate-100 text-xs">
                <div className="flex items-center gap-2">
                  <label className="text-slate-500 text-[11px] font-medium">Purpose:</label>
                  <select
                    value={procPurpose}
                    onChange={(e) => setProcPurpose(e.target.value)}
                    className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white text-xs text-slate-800 focus:outline-none focus:ring-1 focus:ring-brand-500 font-medium"
                  >
                    {availablePurposes.length > 0 ? (
                      availablePurposes.map((p) => (
                        <option key={p.purpose_code} value={p.purpose_code}>
                          {p.display_name} ({p.purpose_code})
                        </option>
                      ))
                    ) : (
                      <>
                        <option value="GENERAL">General Anonymization (GENERAL)</option>
                        <option value="KYC">KYC Verification (KYC)</option>
                        <option value="LOAN_PROCESSING">Loan Processing (LOAN_PROCESSING)</option>
                        <option value="CUSTOMER_SUPPORT">Customer Support (CUSTOMER_SUPPORT)</option>
                        <option value="INSURANCE">Insurance Underwriting (INSURANCE)</option>
                      </>
                    )}
                  </select>
                </div>

                <div className="flex items-center gap-2">
                  <label className="text-slate-500 text-[11px] font-medium">Provider:</label>
                  <select
                    value={procProvider}
                    onChange={(e) => setProcProvider(e.target.value as 'gemini' | 'ollama')}
                    className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white text-xs text-slate-800 focus:outline-none focus:ring-1 focus:ring-brand-500 font-medium"
                  >
                    <option value="ollama">Local Ollama</option>
                    <option value="gemini">Gemini Cloud AI</option>
                  </select>
                </div>

                <div className="flex items-center gap-2">
                  <label className="text-slate-500 text-[11px] font-medium">Model:</label>
                  <select
                    value={selectedModel}
                    onChange={(e) => setSelectedModel(e.target.value)}
                    disabled={isLoadingModels || availableModels.length === 0}
                    className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white text-xs text-slate-800 focus:outline-none focus:ring-1 focus:ring-brand-500 font-mono"
                  >
                    {isLoadingModels ? (
                      <option value="">Querying models...</option>
                    ) : availableModels.length > 0 ? (
                      availableModels.map((m) => (
                        <option key={m} value={m}>
                          {m}
                        </option>
                      ))
                    ) : (
                      <option value="">No models installed</option>
                    )}
                  </select>
                </div>

                <button
                  onClick={handleProcessWithLLM}
                  disabled={isProcessing}
                  className="ml-auto px-4 py-1.5 bg-brand-600 hover:bg-brand-700 disabled:bg-brand-400 text-white font-semibold rounded-lg flex items-center gap-1.5 transition-colors shadow-xs"
                >
                  <Sparkles className={`w-3.5 h-3.5 ${isProcessing ? 'animate-spin' : ''}`} />
                  <span>{isProcessing ? 'Sanitizing & Analyzing...' : 'Run Analysis'}</span>
                </button>
              </div>
            </div>
          )}

          {/* Active View Display: IDLE, PROCESSING, COMPLETED, or FAILED */}
          {activeTab === 'analysis' ? (
            isProcessing ? (
              /* PROCESSING STATE */
              <div className="bg-white rounded-xl border border-slate-200 p-10 text-center space-y-4 shadow-sm animate-pulse">
                <div className="w-10 h-10 border-3 border-brand-600 border-t-transparent rounded-full animate-spin mx-auto mb-2" />
                <div>
                  <h4 className="text-sm font-bold text-slate-900">
                    Executing Intelligent Privacy Pipeline ({procProvider.toUpperCase()})
                  </h4>
                  <p className="text-xs text-slate-500 mt-1 max-w-md mx-auto leading-relaxed">
                    Applying dynamic tokenization, verifying zero-leakage, and dispatching complete sanitized document to segregated LLM...
                  </p>
                </div>
                <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-slate-100 text-slate-600 text-[11px] font-mono">
                  <span>Target Purpose: {procPurpose}</span>
                  <span>•</span>
                  <span>Provider: {procProvider.toUpperCase()}</span>
                </div>
              </div>
            ) : analysis ? (
              /* COMPLETED or FAILED ANALYSIS STATE */
              <ErrorBoundary fallbackTitle="Analysis Display Advisory">
                <div className="space-y-6">
                  <TrustScoreWidget trustScore={analysis.trust_score} />
                  <AnalysisResultsView
                    analysisResponse={analysis}
                    onOpenReview={() => setIsReviewDrawerOpen(true)}
                  />
                </div>
              </ErrorBoundary>
            ) : (
              /* IDLE STATE */
              <div className="bg-white rounded-xl border border-slate-200 p-10 text-center space-y-4 shadow-sm">
                <div className="w-12 h-12 rounded-2xl bg-brand-50 border border-brand-200 flex items-center justify-center text-brand-600 mx-auto">
                  <Sparkles className="w-6 h-6" />
                </div>
                <div>
                  <h4 className="text-sm font-bold text-slate-900">
                    Ready for Intelligent Document Analysis
                  </h4>
                  <p className="text-xs text-slate-500 mt-1 max-w-md mx-auto leading-relaxed">
                    Select an approved processing purpose and segregated LLM provider above, then click 'Run Analysis' to generate structured financial and risk insights.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleProcessWithLLM}
                  disabled={isProcessing}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-brand-600 hover:bg-brand-700 rounded-lg transition shadow-xs"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>Run Document Analysis Now</span>
                </button>
              </div>
            )
          ) : (
            <ErrorBoundary fallbackTitle="Extraction Preview Advisory">
              <ExtractedTextViewer
                filename={selectedDocSummary?.original_filename}
                extraction={extraction}
                entities={entities}
                onOpenTableModal={() => setIsTableModalOpen(true)}
                isLoading={isLoadingDetails}
              />
            </ErrorBoundary>
          )}
        </div>
      </div>

      {/* Table Preview Modal */}
      {extraction && (
        <TablePreviewModal
          tables={extraction.tables}
          isOpen={isTableModalOpen}
          onClose={() => setIsTableModalOpen(false)}
          filename={selectedDocSummary?.original_filename || 'Document Tables'}
        />
      )}

      {/* Enterprise Review & Restoration Drawer */}
      {analysis && (
        <EnterpriseReviewDrawer
          isOpen={isReviewDrawerOpen}
          onClose={() => setIsReviewDrawerOpen(false)}
          analysisResponse={analysis}
          onReviewSubmitted={() => {
            if (selectedDocId) fetchDetails(selectedDocId);
          }}
        />
      )}
    </div>
  );
};
