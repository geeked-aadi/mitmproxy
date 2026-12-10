import React, { useState, useRef } from 'react';
import { UploadCloud, File, AlertCircle, CheckCircle2, Lock } from 'lucide-react';
import { PolicyPurpose } from '../../types/api';

interface DocumentDropzoneProps {
  onUpload: (file: File, purpose: string) => Promise<void>;
  isUploading: boolean;
  uploadProgress: number;
  availablePurposes?: { purpose_code: string; display_name: string }[];
}

const ALLOWED_EXTENSIONS = ['pdf', 'docx', 'xlsx', 'csv', 'json', 'txt'];
const MAX_SIZE_BYTES = 10 * 1024 * 1024; // 10 MB

export const DocumentDropzone: React.FC<DocumentDropzoneProps> = ({
  onUpload,
  isUploading,
  uploadProgress,
  availablePurposes,
}) => {
  const [dragActive, setDragActive] = useState<boolean>(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [purpose, setPurpose] = useState<string>('GENERAL');
  const [validationError, setValidationError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const validateAndSetFile = (file: File) => {
    setValidationError(null);
    const ext = file.name.split('.').pop()?.toLowerCase();
    if (!ext || !ALLOWED_EXTENSIONS.includes(ext)) {
      setValidationError(
        `Unsupported file extension '.${ext}'. Allowed: ${ALLOWED_EXTENSIONS.join(', ')}`
      );
      setSelectedFile(null);
      return;
    }
    if (file.size > MAX_SIZE_BYTES) {
      setValidationError(
        `File size (${(file.size / (1024 * 1024)).toFixed(1)} MB) exceeds 10 MB maximum upload limit.`
      );
      setSelectedFile(null);
      return;
    }
    setSelectedFile(file);
  };

  const handleDrag = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === 'dragenter' || e.type === 'dragover') {
      setDragActive(true);
    } else if (e.type === 'dragleave') {
      setDragActive(false);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      validateAndSetFile(e.dataTransfer.files[0]);
    }
  };

  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    e.preventDefault();
    if (e.target.files && e.target.files[0]) {
      validateAndSetFile(e.target.files[0]);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile || isUploading) return;
    await onUpload(selectedFile, purpose);
    setSelectedFile(null);
    if (inputRef.current) inputRef.current.value = '';
  };

  return (
    <div className="bg-white rounded-xl border border-slate-200/80 shadow-sm p-6 mb-8">
      <div className="flex items-center justify-between mb-4">
        <div>
          <h2 className="text-base font-semibold text-slate-900">Secure Document Upload</h2>
          <p className="text-xs text-slate-500">
            Multi-format extraction with local PII & business field detection (100% on-premise, no external LLM data transfer).
          </p>
        </div>
        <div className="flex items-center gap-1.5 px-3 py-1 bg-emerald-50 border border-emerald-200 text-emerald-700 text-xs font-medium rounded-full">
          <Lock className="w-3.5 h-3.5" />
          <span>Local Privacy Boundary</span>
        </div>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        {/* Purpose selector */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">
              Processing Purpose (Policy Context)
            </label>
            <select
              value={purpose}
              onChange={(e) => setPurpose(e.target.value)}
              disabled={isUploading}
              className="w-full text-sm rounded-lg border-slate-300 shadow-sm focus:border-brand-500 focus:ring-brand-500 bg-white"
            >
              {availablePurposes && availablePurposes.length > 0 ? (
                availablePurposes.map((p) => (
                  <option key={p.purpose_code} value={p.purpose_code}>
                    {p.display_name} ({p.purpose_code})
                  </option>
                ))
              ) : (
                <>
                  <option value="GENERAL">GENERAL (Standard Zero-Trust Tokenization)</option>
                  <option value="KYC">KYC (Identity & Aadhaar / PAN Verification)</option>
                  <option value="LOAN_PROCESSING">LOAN_PROCESSING (Evaluates Loan Amount & Income)</option>
                  <option value="CUSTOMER_SUPPORT">CUSTOMER_SUPPORT (Masks Phone & Protects PII)</option>
                  <option value="INSURANCE">INSURANCE (Claims & Financial Verification)</option>
                </>
              )}
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">
              Supported File Types
            </label>
            <div className="flex flex-wrap gap-1.5 pt-1">
              {ALLOWED_EXTENSIONS.map((ext) => (
                <span
                  key={ext}
                  className="px-2 py-0.5 bg-slate-100 text-slate-600 text-[11px] font-semibold uppercase rounded tracking-wider"
                >
                  .{ext}
                </span>
              ))}
              <span className="text-[11px] text-slate-400 self-center ml-1">Max 10 MB</span>
            </div>
          </div>
        </div>

        {/* Dropzone Area */}
        <div
          onDragEnter={handleDrag}
          onDragLeave={handleDrag}
          onDragOver={handleDrag}
          onDrop={handleDrop}
          onClick={() => inputRef.current?.click()}
          className={`relative border-2 border-dashed rounded-xl p-8 text-center cursor-pointer transition-colors ${
            dragActive
              ? 'border-brand-500 bg-brand-50/50'
              : 'border-slate-300 hover:border-slate-400 bg-slate-50/50'
          }`}
        >
          <input
            ref={inputRef}
            type="file"
            className="hidden"
            accept=".pdf,.docx,.xlsx,.csv,.json,.txt"
            onChange={handleChange}
            disabled={isUploading}
          />

          <div className="flex flex-col items-center justify-center space-y-2">
            <div className="w-12 h-12 rounded-full bg-brand-100 text-brand-600 flex items-center justify-center">
              <UploadCloud className="w-6 h-6" />
            </div>
            {selectedFile ? (
              <div className="flex items-center gap-2 text-sm font-medium text-slate-900">
                <File className="w-4 h-4 text-brand-600" />
                <span>{selectedFile.name}</span>
                <span className="text-xs text-slate-500">
                  ({(selectedFile.size / 1024).toFixed(0)} KB)
                </span>
              </div>
            ) : (
              <>
                <p className="text-sm font-medium text-slate-700">
                  Drag & drop your document here, or <span className="text-brand-600 underline">browse</span>
                </p>
                <p className="text-xs text-slate-400">
                  PDF, DOCX, XLSX, CSV, JSON, TXT files up to 10 MB
                </p>
              </>
            )}
          </div>
        </div>

        {validationError && (
          <div className="flex items-center gap-2 p-3 bg-rose-50 border border-rose-200 text-rose-700 text-xs rounded-lg">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{validationError}</span>
          </div>
        )}

        {/* Progress bar */}
        {isUploading && (
          <div className="space-y-1">
            <div className="flex justify-between text-xs font-medium text-slate-600">
              <span>Uploading and extracting document...</span>
              <span>{uploadProgress}%</span>
            </div>
            <div className="w-full bg-slate-200 rounded-full h-2 overflow-hidden">
              <div
                className="bg-brand-600 h-2 rounded-full transition-all duration-300"
                style={{ width: `${uploadProgress}%` }}
              />
            </div>
          </div>
        )}

        {/* Submit button */}
        <div className="flex justify-end">
          <button
            type="submit"
            disabled={!selectedFile || isUploading}
            className={`px-5 py-2.5 rounded-lg text-sm font-medium shadow-sm transition-colors ${
              !selectedFile || isUploading
                ? 'bg-slate-100 text-slate-400 cursor-not-allowed'
                : 'bg-brand-600 text-white hover:bg-brand-700'
            }`}
          >
            {isUploading ? 'Processing Document...' : 'Upload & Scan for PII'}
          </button>
        </div>
      </form>
    </div>
  );
};
