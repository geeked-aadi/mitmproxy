export type UserRole = 'ADMIN' | 'ENTERPRISE';

export type AccountStatus = 'PENDING' | 'APPROVED' | 'REJECTED' | 'DISABLED';

export interface UserPublicResponse {
  user_id: string;
  email: string;
  role: UserRole;
  account_status: AccountStatus;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in_seconds: number;
  user: UserPublicResponse;
}

export type PolicyAction = 'ALLOW' | 'MASK' | 'TOKENIZE' | 'BLOCK';

export type PolicyPurpose =
  | 'GENERAL'
  | 'KYC'
  | 'LOAN_PROCESSING'
  | 'CUSTOMER_SUPPORT'
  | 'INSURANCE';

export type AccessRequestStatus = 'PENDING' | 'APPROVED' | 'REJECTED';

export interface AccessRequestCreatePayload {
  purpose: PolicyPurpose;
  requested_entities: string[];
  requested_actions: Record<string, PolicyAction>;
  justification: string;
}

export interface AccessRequestResponse {
  request_id: string;
  enterprise_id: string;
  purpose: PolicyPurpose;
  requested_entities: string[];
  requested_actions: Record<string, PolicyAction>;
  justification: string;
  status: AccessRequestStatus;
  reviewed_by: string | null;
  review_notes: string | null;
  reviewed_at: string | null;
  created_at: string;
}

export interface AccessRequestListResponse {
  success: boolean;
  total: number;
  requests: AccessRequestResponse[];
}

export interface EnterprisePermissionResponse {
  permission_id: string;
  enterprise_id: string;
  purpose: string;
  entity_type: string;
  permitted_action: PolicyAction;
  granted_by: string;
  granted_at: string;
  permission_status: 'ACTIVE' | 'REVOKED';
  source_request_id: string | null;
}

export interface ApproveAccessRequestBody {
  approved_actions?: Record<string, PolicyAction>;
  review_notes?: string;
}

export interface RejectAccessRequestBody {
  reason: string;
}

export interface ApprovalDecisionResponse {
  success: boolean;
  access_request: AccessRequestResponse;
  granted_permissions: EnterprisePermissionResponse[];
}

export interface AdminEnterpriseSummary {
  user_id: string;
  email: string;
  role: UserRole;
  account_status: AccountStatus;
  created_at: string;
  active_permission_count: number;
}

export interface AdminEnterpriseListResponse {
  success: boolean;
  total: number;
  enterprises: AdminEnterpriseSummary[];
}

export interface DocumentUploadResponse {
  success: boolean;
  document_id: string;
  original_filename: string;
  file_format: string;
  file_size_bytes: number;
  status: 'PROCESSED' | 'FAILED' | 'POLICY_VIOLATION';
  purpose: PolicyPurpose;
  total_pages: number;
  total_characters: number;
  total_entities_detected: number;
  policy_decision: string;
  blocked_entity_types: string[];
  created_at: string;
}

export interface TableStructure {
  table_index: number;
  sheet_or_page: string;
  headers: string[];
  rows: string[][];
}

export interface DocumentExtractionResponse {
  success: boolean;
  document_id: string;
  file_format: string;
  page_count: number;
  table_count: number;
  sanitized_preview: string;
  tables: TableStructure[];
}

export interface DetectedDocumentEntity {
  entity_type: string;
  start: number;
  end: number;
  confidence: number;
  source: string;
  policy_action: string;
  masked_preview: string;
}

export interface DocumentEntityResponse {
  success: boolean;
  document_id: string;
  purpose: string;
  policy_decision: string;
  total_entities: number;
  entities: DetectedDocumentEntity[];
  blocked_entity_types: string[];
}

export interface DocumentSummary {
  document_id: string;
  enterprise_id: string;
  original_filename: string;
  file_format: string;
  file_size_bytes: number;
  purpose: string;
  status: string;
  total_pages: number;
  total_characters: number;
  total_entities_detected: number;
  policy_decision: string;
  created_at: string;
}

export interface DocumentListResponse {
  success: boolean;
  total: number;
  documents: DocumentSummary[];
}

export interface DocumentStatusResponse {
  success: boolean;
  document_id: string;
  status: string;
  progress_percent: number;
  error_message: string | null;
  created_at: string;
}

// -----------------------------------------------------------------------------
// Milestone 11: Intelligent Document Processing & Segregated Analysis
// -----------------------------------------------------------------------------

export interface BusinessInformation {
  applicant_reference: string;
  loan_amount_requested: number | null;
  annual_income_stated: number | null;
  debt_to_income_ratio: number | null;
  employment_details?: string | null;
  relevant_financial_info?: string | null;
  additional_extracted_attributes?: Record<string, any>;
}

export interface RiskIndicator {
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  category: string;
  description: string;
}

export interface StructuredDocumentAnalysis {
  analysis_summary: string;
  executive_summary?: string | null;
  business_information: BusinessInformation;
  financial_observations: string[];
  financial_analysis_summary?: string | null;
  affordability_notes?: string | null;
  key_findings?: string[];
  risk_indicators: RiskIndicator[];
  recommendations: string[];
  processing_status: 'COMPLETED' | 'FAILED_SECURITY_VALIDATION' | 'FAILED_SCHEMA_VALIDATION' | 'POLICY_BLOCKED' | 'FAILED';
}

export interface TrustScoreBreakdown {
  detection_confidence: number | null;
  policy_compliance: number;
  sanitization_integrity: number;
  leakage_validation: number;
  schema_validity: number;
  extraction_completeness: number;
}

export interface TrustScoreResponse {
  overall_score: number;
  rating: 'CRITICAL_FAIL' | 'LOW_TRUST' | 'MEDIUM_TRUST' | 'HIGH_TRUST' | 'VERIFIED_TRUST';
  breakdown: TrustScoreBreakdown;
  explanation: string;
}

export interface DiagnosticFailureInfo {
  error_code: string;
  stage?: string;
  pipeline_stage?: string;
  message?: string;
  reason?: string;
  detail?: string;
  recommended_action?: string;
  remediation?: string;
  timestamp?: string;
}

export interface DocumentAnalysisResponse {
  success: boolean;
  analysis_id: string;
  document_id: string;
  status: 'PROCESSING' | 'COMPLETED' | 'FAILED' | 'FAILED_SECURITY_VALIDATION' | 'FAILED_SCHEMA_VALIDATION' | 'POLICY_BLOCKED';
  provider?: string | null;
  model?: string | null;
  purpose: string;
  applied_actions: Record<string, string>;
  sanitized_prompt_preview: string;
  policy_version_id?: number | null;
  policy_version_tag?: string | null;
  diagnostic?: DiagnosticFailureInfo | null;
  analysis?: StructuredDocumentAnalysis | null;
  trust_score?: TrustScoreResponse | null;
  page_analyses?: PageAnalysisItem[];
  review_status?: 'PENDING' | 'APPROVED' | 'REJECTED';
  reviewer_notes?: string | null;
  reviewed_at?: string | null;
  created_at: string;
}

// -----------------------------------------------------------------------------
// Phase 1: Dynamic Privacy Configuration
// -----------------------------------------------------------------------------

export type PolicyActionType = 'TOKENIZE' | 'MASK' | 'BLOCK' | 'ALLOW';
export type DetectionMechanismType = 'REGEX' | 'GLINER_LABEL' | 'CONTEXTUAL' | 'EXISTING_PRESIDIO_RECOGNIZER';

export interface DynamicPurpose {
  purpose_code: string;
  display_name: string;
  description: string;
  mapping_ttl_seconds: number;
  is_active: boolean;
  rules: Record<string, PolicyActionType>;
  created_at: string;
  updated_at: string;
}

export interface DynamicPurposeCreateRequest {
  purpose_code: string;
  display_name: string;
  description?: string;
  mapping_ttl_seconds?: number;
  is_active?: boolean;
  rules: Record<string, PolicyActionType>;
  change_summary?: string;
}

export interface DynamicPurposeUpdateRequest {
  display_name?: string;
  description?: string;
  mapping_ttl_seconds?: number;
  is_active?: boolean;
  rules?: Record<string, PolicyActionType>;
  change_summary?: string;
}

export interface CustomEntity {
  entity_type: string;
  display_name: string;
  category?: string;
  description?: string;
  detection_method?: string;
  detection_mechanism?: string;
  pattern_regex?: string | null;
  regex_pattern?: string | null;
  gliner_label?: string | null;
  context_keywords?: string[] | null;
  confidence_score?: number;
  min_confidence?: number;
  is_active: boolean;
  created_at: string;
  updated_at: string;
}

export interface CustomEntityCreateRequest {
  entity_type: string;
  display_name: string;
  category?: string;
  description?: string;
  detection_mechanism?: string;
  detection_method?: string;
  pattern_regex?: string;
  regex_pattern?: string;
  gliner_label?: string;
  context_keywords?: string[];
  min_confidence?: number;
  confidence_score?: number;
  is_active?: boolean;
  change_summary?: string;
}

export interface CustomEntityUpdateRequest {
  display_name?: string;
  category?: string;
  description?: string;
  detection_mechanism?: string;
  detection_method?: string;
  pattern_regex?: string;
  regex_pattern?: string;
  gliner_label?: string;
  context_keywords?: string[];
  min_confidence?: number;
  confidence_score?: number;
  is_active?: boolean;
  change_summary?: string;
}

export interface PolicyVersion {
  version_id: string;
  version_tag: string;
  description?: string;
  change_summary: string;
  created_by?: string;
  created_at: string;
}

export interface PrivacyConfigOverview {
  active_version: string;
  purposes: DynamicPurpose[];
  custom_entities?: CustomEntity[];
  entities?: CustomEntity[];
  standard_entities?: string[];
  supported_actions?: PolicyActionType[];
  total_purposes: number;
  total_custom_entities?: number;
  total_entities?: number;
}

export interface AvailablePurposeSummary {
  purpose_code: string;
  display_name: string;
  description: string;
  mapping_ttl_seconds: number;
  rules_count: number;
}

export interface PageAnalysisItem {
  page_number: number;
  total_pages?: number;
  page_title?: string;
  extracted_text?: string;
  extracted_text_preview?: string;
  detected_entities?: Array<string | { entity_type: string; confidence?: number; source?: string; action?: string }>;
  tokenized_entities?: Array<{ entity_type: string; token: string; action: string }>;
  tokenized_values?: string[];
  masked_entities?: Array<{ entity_type: string; mask: string; action: string }>;
  masked_values?: string[];
  permitted_values?: Array<string | { entity_type: string; value?: string; action?: string }>;
  business_metrics?: Record<string, any>;
  important_findings?: string[];
  page_findings?: string[];
  page_observations?: string[];
}

export interface LLMModelListResponse {
  success: boolean;
  provider: string;
  default_model: string;
  models: string[];
}

export interface EntityEvaluationMetricItem {
  entity_type: string;
  precision: number;
  recall: number;
  f1_score: number;
  support: number;
  true_positives: number;
  false_positives: number;
  false_negatives: number;
}

export interface EntityEvaluationMetrics {
  entity_type?: string;
  ground_truth_count?: number;
  detected_count?: number;
  support?: number;
  true_positives?: number;
  false_positives?: number;
  false_negatives?: number;
  precision: number;
  recall: number;
  f1_score: number;
}

export interface DetectionEvaluationReport {
  available?: boolean;
  message?: string | null;
  evaluation_date?: string | null;
  sample_count?: number;
  dataset_name?: string | null;
  overall_accuracy?: number;
  overall_precision?: number;
  overall_recall?: number;
  overall_f1?: number;
  entity_metrics?: EntityEvaluationMetricItem[];
  confusion_matrix?: Record<string, any>;
  evaluated_components?: string[];

  // Compatibility fields
  success?: boolean;
  total_samples?: number;
  total_ground_truth_entities?: number;
  total_detected_entities?: number;
  overall_metrics?: {
    accuracy: number;
    precision: number;
    recall: number;
    f1_score: number;
    true_positives?: number;
    false_positives?: number;
    false_negatives?: number;
  };
  per_entity_metrics?: Record<string, EntityEvaluationMetrics>;
  evaluated_at?: string;
  notes?: string;
}

export interface DocumentProcessRequest {
  purpose: string;
  provider: 'gemini' | 'ollama';
  model?: string;
}

export interface DocumentReviewRequest {
  review_status: 'APPROVED' | 'REJECTED';
  reviewer_notes?: string;
  acknowledged_risks?: string[];
}

export interface DocumentReviewResponse {
  success: boolean;
  document_id: string;
  analysis_id: string;
  review_status: string;
  reviewed_by: string;
  reviewed_at: string;
  reviewer_notes?: string | null;
}

export interface TokenRestorationRequest {
  analysis_id: string;
}

export interface TokenRestorationResponse {
  success: boolean;
  analysis_id: string;
  document_id: string;
  restored_count: number;
  restored_summary: string;
  restored_observations: string[];
  reinsertion_status: string;
}

// -----------------------------------------------------------------------------
// Image Privacy Scanner Interfaces
// -----------------------------------------------------------------------------

export interface ImageScanEntityItem {
  entity_type: string;
  text: string;
  confidence: number;
  bbox: [number, number, number, number]; // [x, y, width, height]
  action: string;
}

export type ImagePrivacyMode = 'face_blur' | 'person_blur' | 'complete_privacy';

export interface ImageScanCategorySummary {
  face_count?: number;
  person_body_count?: number;
  person_count: number;
  address_count: number;
  location_count: number;
  email_count: number;
  phone_count: number;
  pan_count: number;
  aadhaar_count: number;
  other_count: number;
  total_entities: number;
}

export interface ImageScanResponse {
  image_id: string;
  enterprise_id: string;
  original_filename: string;
  file_format: string;
  image_width: number;
  image_height: number;
  file_size_bytes: number;
  ocr_engine: string;
  privacy_mode: ImagePrivacyMode;
  faces_count: number;
  people_count: number;
  sensitive_text_count: number;
  total_detected_entities: number;
  category_summary: ImageScanCategorySummary;
  detected_entities: ImageScanEntityItem[];
  requires_manual_review: boolean;
  review_reasons: string[];
  blur_strength: number;
  processing_time_ms: number;
  original_image_url: string;
  redacted_image_url: string;
  download_url: string;
  created_at: string;
}

export interface ImageScanHistoryItem {
  image_id: string;
  original_filename: string;
  file_format: string;
  image_width: number;
  image_height: number;
  file_size_bytes: number;
  privacy_mode?: ImagePrivacyMode;
  faces_count?: number;
  people_count?: number;
  sensitive_text_count?: number;
  total_detected_entities: number;
  requires_manual_review: boolean;
  blur_strength: number;
  created_at: string;
}

export interface ImageScanHistoryResponse {
  scans: ImageScanHistoryItem[];
  total_count: number;
}

export interface CategoryEvaluationMetric {
  precision: number;
  recall: number;
  f1_score: number;
  true_positives: number;
  false_positives: number;
  false_negatives: number;
  support: number;
}

export interface ImageEvaluationResponse {
  dataset_name: string;
  total_samples: number;
  total_ground_truth_entities: number;
  total_detected_entities: number;
  true_positives: number;
  false_positives: number;
  false_negatives: number;
  overall_precision: number;
  overall_recall: number;
  overall_f1: number;
  per_category: Record<string, CategoryEvaluationMetric>;
  evaluation_timestamp: string;
}
