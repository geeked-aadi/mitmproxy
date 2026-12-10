import { apiClient } from './apiClient';
import {
  TokenResponse,
  UserPublicResponse,
  AccessRequestCreatePayload,
  AccessRequestListResponse,
  AccessRequestResponse,
  EnterprisePermissionResponse,
  AdminEnterpriseListResponse,
  ApproveAccessRequestBody,
  RejectAccessRequestBody,
  ApprovalDecisionResponse,
  DocumentUploadResponse,
  DocumentExtractionResponse,
  DocumentEntityResponse,
  DocumentListResponse,
  DocumentStatusResponse,
  DocumentProcessRequest,
  DocumentAnalysisResponse,
  DocumentReviewRequest,
  DocumentReviewResponse,
  TokenRestorationRequest,
  TokenRestorationResponse,
  PolicyPurpose,
  DynamicPurpose,
  DynamicPurposeCreateRequest,
  DynamicPurposeUpdateRequest,
  CustomEntity,
  CustomEntityCreateRequest,
  CustomEntityUpdateRequest,
  PolicyVersion,
  PrivacyConfigOverview,
  AvailablePurposeSummary,
  LLMModelListResponse,
  DetectionEvaluationReport,
  ImageScanResponse,
  ImageScanHistoryResponse,
  ImageEvaluationResponse,
} from '../types/api';

export const authApi = {
  login: async (email: string, password: string): Promise<TokenResponse> => {
    const res = await apiClient.post<TokenResponse>('/api/auth/login', { email, password });
    return res.data;
  },

  register: async (email: string, password: string): Promise<UserPublicResponse> => {
    const res = await apiClient.post<UserPublicResponse>('/api/auth/register', { email, password });
    return res.data;
  },

  getMe: async (): Promise<UserPublicResponse> => {
    const res = await apiClient.get<UserPublicResponse>('/api/auth/me');
    return res.data;
  },
};

export const enterpriseApi = {
  submitAccessRequest: async (payload: AccessRequestCreatePayload): Promise<AccessRequestResponse> => {
    const res = await apiClient.post<AccessRequestResponse>('/api/enterprise/access-requests', payload);
    return res.data;
  },

  listAccessRequests: async (): Promise<AccessRequestListResponse> => {
    const res = await apiClient.get<AccessRequestListResponse>('/api/enterprise/access-requests');
    return res.data;
  },

  getAccessRequest: async (requestId: string): Promise<AccessRequestResponse> => {
    const res = await apiClient.get<AccessRequestResponse>(`/api/enterprise/access-requests/${requestId}`);
    return res.data;
  },

  listPermissions: async (): Promise<EnterprisePermissionResponse[]> => {
    const res = await apiClient.get<EnterprisePermissionResponse[]>('/api/enterprise/permissions');
    return res.data;
  },
};

export const adminApi = {
  listEnterprises: async (): Promise<AdminEnterpriseListResponse> => {
    const res = await apiClient.get<AdminEnterpriseListResponse>('/api/admin/enterprises');
    return res.data;
  },

  listAccessRequests: async (statusFilter?: string): Promise<AccessRequestListResponse> => {
    const params = statusFilter ? { status: statusFilter } : undefined;
    const res = await apiClient.get<AccessRequestListResponse>('/api/admin/access-requests', { params });
    return res.data;
  },

  getAccessRequest: async (requestId: string): Promise<AccessRequestResponse> => {
    const res = await apiClient.get<AccessRequestResponse>(`/api/admin/access-requests/${requestId}`);
    return res.data;
  },

  approveAccessRequest: async (
    requestId: string,
    body?: ApproveAccessRequestBody
  ): Promise<ApprovalDecisionResponse> => {
    const res = await apiClient.post<ApprovalDecisionResponse>(
      `/api/admin/access-requests/${requestId}/approve`,
      body || {}
    );
    return res.data;
  },

  rejectAccessRequest: async (
    requestId: string,
    body: RejectAccessRequestBody
  ): Promise<ApprovalDecisionResponse> => {
    const res = await apiClient.post<ApprovalDecisionResponse>(
      `/api/admin/access-requests/${requestId}/reject`,
      body
    );
    return res.data;
  },

  getPrivacyConfig: async (): Promise<PrivacyConfigOverview> => {
    const res = await apiClient.get<PrivacyConfigOverview>('/api/admin/privacy-config');
    return res.data;
  },

  listPurposes: async (activeOnly?: boolean): Promise<DynamicPurpose[]> => {
    const params = activeOnly ? { active_only: true } : undefined;
    const res = await apiClient.get<DynamicPurpose[]>('/api/admin/privacy-config/purposes', { params });
    return res.data;
  },

  createPurpose: async (payload: DynamicPurposeCreateRequest): Promise<DynamicPurpose> => {
    const res = await apiClient.post<DynamicPurpose>('/api/admin/privacy-config/purposes', payload);
    return res.data;
  },

  updatePurpose: async (purposeCode: string, payload: DynamicPurposeUpdateRequest): Promise<DynamicPurpose> => {
    const res = await apiClient.put<DynamicPurpose>(`/api/admin/privacy-config/purposes/${purposeCode}`, payload);
    return res.data;
  },

  deletePurpose: async (purposeCode: string): Promise<{ success: boolean; purpose_code: string; status: string }> => {
    const res = await apiClient.delete<{ success: boolean; purpose_code: string; status: string }>(
      `/api/admin/privacy-config/purposes/${purposeCode}`
    );
    return res.data;
  },

  listEntities: async (activeOnly?: boolean): Promise<CustomEntity[]> => {
    const params = activeOnly ? { active_only: true } : undefined;
    const res = await apiClient.get<CustomEntity[]>('/api/admin/privacy-config/entities', { params });
    return res.data;
  },

  createEntity: async (payload: CustomEntityCreateRequest): Promise<CustomEntity> => {
    const res = await apiClient.post<CustomEntity>('/api/admin/privacy-config/entities', payload);
    return res.data;
  },

  updateEntity: async (entityType: string, payload: CustomEntityUpdateRequest): Promise<CustomEntity> => {
    const res = await apiClient.put<CustomEntity>(`/api/admin/privacy-config/entities/${entityType}`, payload);
    return res.data;
  },

  getPolicyHistory: async (limit?: number): Promise<PolicyVersion[]> => {
    const params = limit ? { limit } : undefined;
    const res = await apiClient.get<PolicyVersion[]>('/api/admin/privacy-config/history', { params });
    return res.data;
  },

  rollbackPolicy: async (targetVersionId: string, changeSummary?: string): Promise<PolicyVersion> => {
    const res = await apiClient.post<PolicyVersion>(
      '/api/admin/privacy-config/rollback',
      {
        target_version_id: targetVersionId,
        version_id: targetVersionId,
        change_summary: changeSummary,
      },
      {
        params: { version_id: targetVersionId },
      }
    );
    return res.data;
  },
};

export const documentApi = {
  getAvailablePurposes: async (): Promise<AvailablePurposeSummary[]> => {
    const res = await apiClient.get<AvailablePurposeSummary[]>('/api/documents/purposes');
    return res.data;
  },
  uploadDocument: async (
    file: File,
    purpose: string = 'GENERAL',
    onUploadProgress?: (progressEvent: any) => void
  ): Promise<DocumentUploadResponse> => {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('purpose', purpose);

    const res = await apiClient.post<DocumentUploadResponse>('/api/documents/upload', formData, {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
      onUploadProgress,
    });
    return res.data;
  },

  listDocuments: async (): Promise<DocumentListResponse> => {
    const res = await apiClient.get<DocumentListResponse>('/api/documents');
    return res.data;
  },

  getDocumentStatus: async (documentId: string): Promise<DocumentStatusResponse> => {
    const res = await apiClient.get<DocumentStatusResponse>(`/api/documents/${documentId}/status`);
    return res.data;
  },

  getDocumentExtraction: async (documentId: string): Promise<DocumentExtractionResponse> => {
    const res = await apiClient.get<DocumentExtractionResponse>(`/api/documents/${documentId}/extraction`);
    return res.data;
  },

  getDocumentEntities: async (documentId: string): Promise<DocumentEntityResponse> => {
    const res = await apiClient.get<DocumentEntityResponse>(`/api/documents/${documentId}/entities`);
    return res.data;
  },

  processDocument: async (
    documentId: string,
    payload: DocumentProcessRequest
  ): Promise<DocumentAnalysisResponse> => {
    const res = await apiClient.post<DocumentAnalysisResponse>(
      `/api/documents/${documentId}/process`,
      payload,
      {
        timeout: 300000,
      }
    );
    return res.data;
  },

  getDocumentAnalysis: async (documentId: string): Promise<DocumentAnalysisResponse> => {
    const res = await apiClient.get<DocumentAnalysisResponse>(
      `/api/documents/${documentId}/analysis`
    );
    return res.data;
  },

  reviewDocumentAnalysis: async (
    documentId: string,
    payload: DocumentReviewRequest
  ): Promise<DocumentReviewResponse> => {
    const res = await apiClient.post<DocumentReviewResponse>(
      `/api/documents/${documentId}/review`,
      payload
    );
    return res.data;
  },

  restoreDocumentTokens: async (
    documentId: string,
    payload: TokenRestorationRequest
  ): Promise<TokenRestorationResponse> => {
    const res = await apiClient.post<TokenRestorationResponse>(
      `/api/documents/${documentId}/restore-tokens`,
      payload
    );
    return res.data;
  },

  getLLMModels: async (provider: 'ollama' | 'gemini' = 'ollama'): Promise<LLMModelListResponse> => {
    const res = await apiClient.get<LLMModelListResponse>(
      `/api/documents/llm-models?provider=${provider}`
    );
    return res.data;
  },

  getModelEvaluation: async (): Promise<DetectionEvaluationReport> => {
    const res = await apiClient.get<DetectionEvaluationReport>(
      '/api/documents/model-evaluation'
    );
    return res.data;
  },

  downloadPdfReport: async (documentId: string): Promise<Blob> => {
    const res = await apiClient.get(`/api/documents/${documentId}/pdf-report`, {
      responseType: 'blob',
    });
    return res.data;
  },
};

export const imageApi = {
  scanImage: async (
    formData: FormData,
    onUploadProgress?: (progressEvent: any) => void
  ): Promise<ImageScanResponse> => {
    const res = await apiClient.post<ImageScanResponse>('/api/images/scan', formData, {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
      timeout: 120000,
      onUploadProgress,
    });
    return res.data;
  },

  getImageDetails: async (imageId: string): Promise<ImageScanResponse> => {
    const res = await apiClient.get<ImageScanResponse>(`/api/images/${imageId}/details`);
    return res.data;
  },

  listImageHistory: async (limit: number = 50): Promise<ImageScanHistoryResponse> => {
    const res = await apiClient.get<ImageScanHistoryResponse>(`/api/images/history?limit=${limit}`);
    return res.data;
  },

  getOriginalImageUrl: (imageId: string): string => {
    return `/api/images/${imageId}/original`;
  },

  getRedactedImageUrl: (imageId: string): string => {
    return `/api/images/${imageId}/redacted`;
  },

  getOriginalImageBlob: async (imageId: string): Promise<Blob> => {
    const res = await apiClient.get(`/api/images/${imageId}/original`, {
      responseType: 'blob',
    });
    return res.data;
  },

  getRedactedImageBlob: async (imageId: string): Promise<Blob> => {
    const res = await apiClient.get(`/api/images/${imageId}/redacted`, {
      responseType: 'blob',
    });
    return res.data;
  },

  downloadRedactedImage: async (imageId: string): Promise<Blob> => {
    const res = await apiClient.get(`/api/images/${imageId}/download`, {
      responseType: 'blob',
    });
    return res.data;
  },

  evaluateImageModel: async (datasetName?: string): Promise<ImageEvaluationResponse> => {
    const res = await apiClient.post<ImageEvaluationResponse>('/api/images/evaluate', {
      dataset_name: datasetName || 'Indian-Identity-Document-Benchmark-v1',
      samples: [],
    });
    return res.data;
  },
};

