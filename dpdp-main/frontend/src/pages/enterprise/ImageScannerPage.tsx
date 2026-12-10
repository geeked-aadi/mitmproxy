import React, { useState, useEffect, useRef } from 'react';
import {
  UploadCloud,
  FileImage,
  ScanEye,
  ShieldCheck,
  Download,
  AlertTriangle,
  CheckCircle2,
  Sliders,
  RefreshCw,
  Eye,
  Columns,
  Layers,
  History,
  Info,
  Clock,
  Sparkles,
  Lock,
  ArrowRight,
  BarChart3,
  Check,
  Smile,
  Users,
  FileText,
  User,
  ShieldAlert,
  Loader2,
} from 'lucide-react';
import { imageApi } from '../../services/api';
import {
  ImageScanResponse,
  ImageScanHistoryItem,
  ImageScanEntityItem,
  ImageEvaluationResponse,
  ImagePrivacyMode,
} from '../../types/api';
import { useToast } from '../../context/ToastContext';

export const ImageScannerPage: React.FC = () => {
  const { showToast } = useToast();

  // Upload & processing state
  const [file, setFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [blurStrength, setBlurStrength] = useState<number>(25);
  const [privacyMode, setPrivacyMode] = useState<ImagePrivacyMode>('complete_privacy');
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [uploadProgress, setUploadProgress] = useState<number>(0);
  const [scanResult, setScanResult] = useState<ImageScanResponse | null>(null);

  // Authenticated image preview blob URLs
  const [originalBlobUrl, setOriginalBlobUrl] = useState<string | null>(null);
  const [redactedBlobUrl, setRedactedBlobUrl] = useState<string | null>(null);
  const [isLoadingImages, setIsLoadingImages] = useState<boolean>(false);

  // View & inspection state
  const [viewMode, setViewMode] = useState<'side-by-side' | 'redacted-only' | 'original-only'>('side-by-side');
  const [showBoundingBoxes, setShowBoundingBoxes] = useState<boolean>(true);
  const [selectedEntity, setSelectedEntity] = useState<ImageScanEntityItem | null>(null);
  const [isDownloading, setIsDownloading] = useState<boolean>(false);

  // History & evaluation state
  const [history, setHistory] = useState<ImageScanHistoryItem[]>([]);
  const [isLoadingHistory, setIsLoadingHistory] = useState<boolean>(false);
  const [isEvaluating, setIsEvaluating] = useState<boolean>(false);
  const [evalResult, setEvalResult] = useState<ImageEvaluationResponse | null>(null);
  const [showEvaluationWidget, setShowEvaluationWidget] = useState<boolean>(false);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const originalUrlRef = useRef<string | null>(null);
  const redactedUrlRef = useRef<string | null>(null);
  const previewUrlRef = useRef<string | null>(null);

  // Load history on mount
  useEffect(() => {
    loadHistory();
  }, []);

  // Fetch authenticated image blobs when scanResult changes
  useEffect(() => {
    let isCancelled = false;

    if (!scanResult?.image_id) {
      if (originalUrlRef.current) {
        URL.revokeObjectURL(originalUrlRef.current);
        originalUrlRef.current = null;
        setOriginalBlobUrl(null);
      }
      if (redactedUrlRef.current) {
        URL.revokeObjectURL(redactedUrlRef.current);
        redactedUrlRef.current = null;
        setRedactedBlobUrl(null);
      }
      return;
    }

    const loadPreviewImages = async () => {
      setIsLoadingImages(true);
      try {
        const [origBlob, redactBlob] = await Promise.all([
          imageApi.getOriginalImageBlob(scanResult.image_id),
          imageApi.getRedactedImageBlob(scanResult.image_id),
        ]);

        if (isCancelled) return;

        // Clean up previous blob URLs before allocating new ones
        if (originalUrlRef.current) {
          URL.revokeObjectURL(originalUrlRef.current);
        }
        if (redactedUrlRef.current) {
          URL.revokeObjectURL(redactedUrlRef.current);
        }

        const newOrigUrl = URL.createObjectURL(origBlob);
        const newRedactUrl = URL.createObjectURL(redactBlob);

        originalUrlRef.current = newOrigUrl;
        redactedUrlRef.current = newRedactUrl;

        setOriginalBlobUrl(newOrigUrl);
        setRedactedBlobUrl(newRedactUrl);
      } catch (err: any) {
        console.error('Failed to load image preview blobs:', err);
      } finally {
        if (!isCancelled) {
          setIsLoadingImages(false);
        }
      }
    };

    loadPreviewImages();

    return () => {
      isCancelled = true;
    };
  }, [scanResult?.image_id]);

  // Clean up all object URLs on component unmount
  useEffect(() => {
    return () => {
      if (originalUrlRef.current) {
        URL.revokeObjectURL(originalUrlRef.current);
        originalUrlRef.current = null;
      }
      if (redactedUrlRef.current) {
        URL.revokeObjectURL(redactedUrlRef.current);
        redactedUrlRef.current = null;
      }
      if (previewUrlRef.current) {
        URL.revokeObjectURL(previewUrlRef.current);
        previewUrlRef.current = null;
      }
    };
  }, []);

  const loadHistory = async () => {
    setIsLoadingHistory(true);
    try {
      const res = await imageApi.listImageHistory(20);
      setHistory(res.scans || []);
    } catch (err: any) {
      // non-critical error
    } finally {
      setIsLoadingHistory(false);
    }
  };

  const handleFileChange = (selectedFile: File) => {
    const validExtensions = ['jpg', 'jpeg', 'png', 'webp'];
    const ext = selectedFile.name.split('.').pop()?.toLowerCase();

    if (!ext || !validExtensions.includes(ext)) {
      showToast('Unsupported format. Please upload JPG, JPEG, PNG, or WEBP.', 'error');
      return;
    }

    if (selectedFile.size > 15 * 1024 * 1024) {
      showToast('File size exceeds the 15 MB limit.', 'error');
      return;
    }

    if (previewUrlRef.current) {
      URL.revokeObjectURL(previewUrlRef.current);
    }

    setFile(selectedFile);
    setScanResult(null);
    setSelectedEntity(null);

    const objectUrl = URL.createObjectURL(selectedFile);
    previewUrlRef.current = objectUrl;
    setPreviewUrl(objectUrl);
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      handleFileChange(e.dataTransfer.files[0]);
    }
  };

  const handleScanImage = async () => {
    if (!file) {
      showToast('Please select an image file to scan.', 'error');
      return;
    }

    setIsScanning(true);
    setUploadProgress(10);

    const formData = new FormData();
    formData.append('file', file);
    formData.append('blur_strength', blurStrength.toString());
    formData.append('privacy_mode', privacyMode);

    try {
      const result = await imageApi.scanImage(formData, (progressEvent) => {
        if (progressEvent.total) {
          const percent = Math.round((progressEvent.loaded * 90) / progressEvent.total);
          setUploadProgress(percent);
        }
      });

      setScanResult(result);
      setUploadProgress(100);
      showToast('Image privacy scan completed successfully.', 'success');
      loadHistory();
    } catch (err: any) {
      showToast(
        err.response?.data?.detail || 'Failed to scan image. Please try again.',
        'error'
      );
    } finally {
      setIsScanning(false);
    }
  };

  const handleDownloadProtectedImage = async () => {
    if (!scanResult) return;

    setIsDownloading(true);
    try {
      const blob = await imageApi.downloadRedactedImage(scanResult.image_id);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `privacy_protected_${scanResult.original_filename}`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
      showToast('Privacy-protected image downloaded.', 'success');
    } catch (err: any) {
      showToast(err.response?.data?.detail || 'Failed to download image.', 'error');
    } finally {
      setIsDownloading(false);
    }
  };

  const handleSelectHistoryItem = async (imageId: string) => {
    try {
      const details = await imageApi.getImageDetails(imageId);
      if (previewUrlRef.current) {
        URL.revokeObjectURL(previewUrlRef.current);
        previewUrlRef.current = null;
      }
      setScanResult(details);
      setFile(null);
      setPreviewUrl(null);
      setSelectedEntity(null);
      showToast(`Loaded scan details for ${details.original_filename}`, 'success');
    } catch (err: any) {
      showToast('Failed to load past scan details.', 'error');
    }
  };

  const handleRunEvaluation = async () => {
    setIsEvaluating(true);
    try {
      const res = await imageApi.evaluateImageModel();
      setEvalResult(res);
      showToast('Ground-truth benchmark evaluation completed.', 'success');
    } catch (err: any) {
      showToast('Failed to run model evaluation.', 'error');
    } finally {
      setIsEvaluating(false);
    }
  };

  const getEntityBadgeColor = (type: string) => {
    switch (type.toUpperCase()) {
      case 'FACE':
        return 'bg-purple-50 text-purple-700 border-purple-200';
      case 'PERSON_BODY':
        return 'bg-indigo-50 text-indigo-700 border-indigo-200';
      case 'PERSON':
        return 'bg-blue-50 text-blue-700 border-blue-200';
      case 'ADDRESS':
        return 'bg-amber-50 text-amber-700 border-amber-200';
      case 'LOCATION':
        return 'bg-emerald-50 text-emerald-700 border-emerald-200';
      case 'EMAIL':
        return 'bg-violet-50 text-violet-700 border-violet-200';
      case 'PHONE':
        return 'bg-teal-50 text-teal-700 border-teal-200';
      case 'PAN':
      case 'AADHAAR':
      case 'PASSPORT':
      case 'CREDIT_CARD':
        return 'bg-rose-50 text-rose-700 border-rose-200';
      default:
        return 'bg-slate-100 text-slate-700 border-slate-200';
    }
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto pb-12">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-200/80">
        <div>
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-brand-600 mb-1">
            <ScanEye className="w-4 h-4" />
            <span>DPDP Enterprise Privacy Suite</span>
          </div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 sm:text-2xl">
            Image Privacy Scanner
          </h1>
          <p className="text-xs text-slate-500 mt-1 max-w-2xl leading-relaxed">
            Local OCR text detection and OpenCV Gaussian blurring for identity cards, invoices, receipts, and credential images.
          </p>
        </div>

        {/* Status badges */}
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-700 font-medium">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
            <span>Local Offline OCR: EasyOCR</span>
          </div>
          <div className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-50 border border-slate-200 text-slate-700 font-medium">
            <Lock className="w-3.5 h-3.5 text-slate-500" />
            <span>Tenant Segregated</span>
          </div>
        </div>
      </div>

      {/* Main Grid: Upload & Controls Left / Preview & Results Right */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8">
        {/* Left Column: Upload, Settings & History */}
        <div className="lg:col-span-5 space-y-6">
          {/* 1. Upload Card */}
          <div className="bg-white rounded-xl border border-slate-200/80 shadow-sm p-5 space-y-4">
            <h2 className="text-xs font-bold text-slate-900 uppercase tracking-wider flex items-center gap-2">
              <UploadCloud className="w-4 h-4 text-brand-600" />
              <span>1. Image Upload & OCR Target</span>
            </h2>

            {/* Dropzone */}
            <div
              onDrop={handleDrop}
              onDragOver={(e) => e.preventDefault()}
              onClick={() => fileInputRef.current?.click()}
              className="border-2 border-dashed border-slate-200 hover:border-brand-400 bg-slate-50/60 hover:bg-brand-50/20 rounded-xl p-6 text-center cursor-pointer transition-colors space-y-3"
            >
              <input
                ref={fileInputRef}
                type="file"
                accept=".jpg,.jpeg,.png,.webp"
                onChange={(e) => {
                  if (e.target.files && e.target.files[0]) {
                    handleFileChange(e.target.files[0]);
                  }
                }}
                className="hidden"
              />
              <div className="w-12 h-12 rounded-full bg-brand-50 text-brand-600 flex items-center justify-center mx-auto shadow-2xs">
                <FileImage className="w-6 h-6" />
              </div>
              <div>
                <p className="text-xs font-semibold text-slate-800">
                  Click to browse or drag and drop an image
                </p>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  Supported formats: JPG, JPEG, PNG, WEBP (Max 15MB)
                </p>
              </div>
            </div>

            {/* Selected File Details */}
            {file && (
              <div className="p-3 bg-brand-50/50 border border-brand-200/70 rounded-lg flex items-center justify-between text-xs">
                <div className="flex items-center gap-2.5 overflow-hidden">
                  <FileImage className="w-4 h-4 text-brand-600 shrink-0" />
                  <div className="truncate">
                    <p className="font-semibold text-slate-800 truncate">{file.name}</p>
                    <p className="text-[10px] text-slate-400">
                      {(file.size / 1024).toFixed(0)} KB • {file.type || 'Image'}
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    if (previewUrlRef.current) {
                      URL.revokeObjectURL(previewUrlRef.current);
                      previewUrlRef.current = null;
                    }
                    setFile(null);
                    setPreviewUrl(null);
                    setScanResult(null);
                  }}
                  className="text-xs font-semibold text-slate-500 hover:text-rose-600 px-2 py-1 rounded"
                >
                  Clear
                </button>
              </div>
            )}

            {/* Privacy Mode Selector */}
            <div className="pt-2 border-t border-slate-100 space-y-2">
              <label className="text-xs font-semibold text-slate-700 flex items-center gap-1.5">
                <ShieldCheck className="w-3.5 h-3.5 text-brand-600" />
                <span>Privacy Protection Mode:</span>
              </label>

              <div className="grid grid-cols-3 gap-2">
                <button
                  type="button"
                  onClick={() => setPrivacyMode('face_blur')}
                  className={`p-2.5 rounded-lg border text-left transition flex flex-col justify-between ${
                    privacyMode === 'face_blur'
                      ? 'bg-purple-50/80 border-purple-300 ring-1 ring-purple-400 text-purple-900 shadow-2xs'
                      : 'bg-white hover:bg-slate-50 border-slate-200 text-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between w-full mb-1">
                    <Smile className={`w-4 h-4 ${privacyMode === 'face_blur' ? 'text-purple-600' : 'text-slate-400'}`} />
                    {privacyMode === 'face_blur' && <Check className="w-3 h-3 text-purple-600 font-bold" />}
                  </div>
                  <div>
                    <span className="font-bold text-xs block leading-tight">Face Blur</span>
                    <span className="text-[10px] text-slate-500 block leading-tight mt-0.5">Faces only</span>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => setPrivacyMode('person_blur')}
                  className={`p-2.5 rounded-lg border text-left transition flex flex-col justify-between ${
                    privacyMode === 'person_blur'
                      ? 'bg-indigo-50/80 border-indigo-300 ring-1 ring-indigo-400 text-indigo-900 shadow-2xs'
                      : 'bg-white hover:bg-slate-50 border-slate-200 text-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between w-full mb-1">
                    <Users className={`w-4 h-4 ${privacyMode === 'person_blur' ? 'text-indigo-600' : 'text-slate-400'}`} />
                    {privacyMode === 'person_blur' && <Check className="w-3 h-3 text-indigo-600 font-bold" />}
                  </div>
                  <div>
                    <span className="font-bold text-xs block leading-tight">Full Person</span>
                    <span className="text-[10px] text-slate-500 block leading-tight mt-0.5">Visible bodies</span>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => setPrivacyMode('complete_privacy')}
                  className={`p-2.5 rounded-lg border text-left transition flex flex-col justify-between ${
                    privacyMode === 'complete_privacy'
                      ? 'bg-emerald-50/80 border-emerald-300 ring-1 ring-emerald-400 text-emerald-900 shadow-2xs'
                      : 'bg-white hover:bg-slate-50 border-slate-200 text-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between w-full mb-1">
                    <ShieldAlert className={`w-4 h-4 ${privacyMode === 'complete_privacy' ? 'text-emerald-600' : 'text-slate-400'}`} />
                    {privacyMode === 'complete_privacy' && <Check className="w-3 h-3 text-emerald-600 font-bold" />}
                  </div>
                  <div>
                    <span className="font-bold text-xs block leading-tight">Complete</span>
                    <span className="text-[10px] text-slate-500 block leading-tight mt-0.5">Faces, people & text</span>
                  </div>
                </button>
              </div>
            </div>

            {/* Redaction Blur Strength Configuration */}
            <div className="pt-2 border-t border-slate-100 space-y-2">
              <div className="flex items-center justify-between text-xs">
                <label className="font-semibold text-slate-700 flex items-center gap-1.5">
                  <Sliders className="w-3.5 h-3.5 text-slate-500" />
                  <span>Gaussian Blur Intensity:</span>
                </label>
                <span className="font-mono font-bold text-brand-700 bg-brand-50 px-2 py-0.5 rounded border border-brand-200">
                  {blurStrength}px
                </span>
              </div>

              <input
                type="range"
                min="10"
                max="50"
                step="5"
                value={blurStrength}
                onChange={(e) => setBlurStrength(parseInt(e.target.value, 10))}
                className="w-full accent-brand-600 cursor-pointer"
              />

              <div className="flex justify-between text-[10px] text-slate-400 font-mono">
                <button
                  type="button"
                  onClick={() => setBlurStrength(15)}
                  className={`hover:text-slate-800 ${blurStrength === 15 ? 'font-bold text-brand-700' : ''}`}
                >
                  Light (15)
                </button>
                <button
                  type="button"
                  onClick={() => setBlurStrength(25)}
                  className={`hover:text-slate-800 ${blurStrength === 25 ? 'font-bold text-brand-700' : ''}`}
                >
                  Standard (25)
                </button>
                <button
                  type="button"
                  onClick={() => setBlurStrength(40)}
                  className={`hover:text-slate-800 ${blurStrength === 40 ? 'font-bold text-brand-700' : ''}`}
                >
                  High (40)
                </button>
                <button
                  type="button"
                  onClick={() => setBlurStrength(50)}
                  className={`hover:text-slate-800 ${blurStrength === 50 ? 'font-bold text-brand-700' : ''}`}
                >
                  Max (50)
                </button>
              </div>
            </div>

            {/* Scan Image Button */}
            <button
              type="button"
              onClick={handleScanImage}
              disabled={!file || isScanning}
              className="w-full py-2.5 px-4 bg-brand-600 hover:bg-brand-700 disabled:bg-slate-200 disabled:text-slate-400 text-white font-semibold rounded-lg text-xs flex items-center justify-center gap-2 shadow-xs transition-colors cursor-pointer"
            >
              {isScanning ? (
                <>
                  <div className="w-3.5 h-3.5 border-2 border-white border-t-transparent rounded-full animate-spin" />
                  <span>Processing OCR & Redaction ({uploadProgress}%)...</span>
                </>
              ) : (
                <>
                  <ScanEye className="w-4 h-4" />
                  <span>Scan & Redact Image</span>
                </>
              )}
            </button>
          </div>

          {/* 2. Model Training & Ground Truth Benchmark */}
          <div className="bg-white rounded-xl border border-slate-200/80 shadow-sm p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-bold text-slate-900 uppercase tracking-wider flex items-center gap-1.5">
                <BarChart3 className="w-4 h-4 text-purple-600" />
                <span>Model Evaluation & Accuracy Benchmark</span>
              </h3>
              <button
                type="button"
                onClick={() => setShowEvaluationWidget(!showEvaluationWidget)}
                className="text-xs font-semibold text-brand-600 hover:text-brand-800"
              >
                {showEvaluationWidget ? 'Hide' : 'Inspect'}
              </button>
            </div>

            <p className="text-[11px] text-slate-500 leading-relaxed">
              Detection models evaluate against annotated ground-truth test datasets to compute genuine Precision, Recall, and F1 metrics. User uploaded images are isolated and never used for training.
            </p>

            {showEvaluationWidget && (
              <div className="space-y-3 pt-2 border-t border-slate-100">
                <button
                  type="button"
                  onClick={handleRunEvaluation}
                  disabled={isEvaluating}
                  className="px-3 py-1.5 text-xs font-semibold text-purple-700 bg-purple-50 hover:bg-purple-100 border border-purple-200 rounded-lg flex items-center gap-1.5 transition"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${isEvaluating ? 'animate-spin' : ''}`} />
                  <span>{isEvaluating ? 'Evaluating Benchmark...' : 'Run Benchmark Evaluation'}</span>
                </button>

                {evalResult && (
                  <div className="space-y-2.5 text-xs">
                    <div className="grid grid-cols-3 gap-2 text-center font-mono">
                      <div className="p-2 bg-purple-50 rounded-lg border border-purple-200">
                        <span className="text-[10px] text-purple-600 block">Precision</span>
                        <span className="font-bold text-purple-900 text-sm">
                          {(evalResult.overall_precision * 100).toFixed(1)}%
                        </span>
                      </div>
                      <div className="p-2 bg-emerald-50 rounded-lg border border-emerald-200">
                        <span className="text-[10px] text-emerald-600 block">Recall</span>
                        <span className="font-bold text-emerald-900 text-sm">
                          {(evalResult.overall_recall * 100).toFixed(1)}%
                        </span>
                      </div>
                      <div className="p-2 bg-blue-50 rounded-lg border border-blue-200">
                        <span className="text-[10px] text-blue-600 block">F1 Score</span>
                        <span className="font-bold text-blue-900 text-sm">
                          {(evalResult.overall_f1 * 100).toFixed(1)}%
                        </span>
                      </div>
                    </div>

                    <div className="text-[10px] text-slate-500 font-mono">
                      Evaluated against {evalResult.total_samples} samples ({evalResult.total_ground_truth_entities} ground-truth entities).
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* 3. Scan History */}
          <div className="bg-white rounded-xl border border-slate-200/80 shadow-sm overflow-hidden flex flex-col">
            <div className="px-5 py-3 border-b border-slate-100 flex items-center justify-between bg-slate-50/70">
              <h3 className="text-xs font-bold text-slate-900 uppercase tracking-wider flex items-center gap-1.5">
                <History className="w-3.5 h-3.5 text-slate-500" />
                <span>Recent Scans</span>
              </h3>
              <span className="text-[11px] font-mono text-slate-400">{history.length} record(s)</span>
            </div>

            <div className="divide-y divide-slate-100 overflow-y-auto max-h-56">
              {isLoadingHistory ? (
                <div className="p-4 text-center text-xs text-slate-400">Loading history...</div>
              ) : history.length === 0 ? (
                <div className="p-4 text-center text-xs text-slate-400 italic">No past scans recorded.</div>
              ) : (
                history.map((item) => (
                  <div
                    key={item.image_id}
                    onClick={() => handleSelectHistoryItem(item.image_id)}
                    className="p-3 hover:bg-slate-50 cursor-pointer transition text-xs flex items-center justify-between gap-2"
                  >
                    <div className="truncate">
                      <p className="font-semibold text-slate-800 truncate">{item.original_filename}</p>
                      <p className="text-[10px] text-slate-400">
                        {item.total_detected_entities} entities • {new Date(item.created_at).toLocaleDateString()}
                      </p>
                    </div>
                    {item.requires_manual_review && (
                      <span className="text-[10px] font-bold text-amber-700 bg-amber-50 px-1.5 py-0.5 rounded border border-amber-200 shrink-0">
                        Review
                      </span>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>

        {/* Right Column: Comparison Preview & Sensitive Findings */}
        <div className="lg:col-span-7 space-y-6">
          {scanResult ? (
            <>
              {/* Scan Summary Banner */}
              <div className="bg-white rounded-xl border border-slate-200/80 shadow-sm p-4 space-y-3">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2 mb-1">
                      <span className="px-2 py-0.5 bg-brand-50 text-brand-700 border border-brand-200 rounded text-[11px] font-bold font-mono">
                        {scanResult.file_format} • {scanResult.image_width}x{scanResult.image_height}
                      </span>
                      <span className="text-xs text-slate-400">•</span>
                      <span className="text-xs font-semibold text-slate-700">
                        OCR Processed in {scanResult.processing_time_ms}ms
                      </span>
                    </div>
                    <h3 className="text-sm font-bold text-slate-900 truncate">
                      {scanResult.original_filename}
                    </h3>
                  </div>

                  {/* Download Action */}
                  <button
                    type="button"
                    onClick={handleDownloadProtectedImage}
                    disabled={isDownloading}
                    className="px-4 py-2 bg-emerald-600 hover:bg-emerald-700 text-white font-semibold rounded-lg text-xs flex items-center gap-2 transition shadow-xs cursor-pointer shrink-0"
                  >
                    {isDownloading ? (
                      <div className="w-3.5 h-3.5 border-2 border-white border-t-transparent rounded-full animate-spin" />
                    ) : (
                      <Download className="w-3.5 h-3.5" />
                    )}
                    <span>Download Protected Image</span>
                  </button>
                </div>

                {/* Manual Review Alert or Success Banner */}
                {scanResult.requires_manual_review ? (
                  <div className="p-3 bg-amber-50 border border-amber-200 rounded-lg text-xs text-amber-900 flex items-start gap-2.5">
                    <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
                    <div>
                      <span className="font-bold block">Advisory: Manual Review Recommended</span>
                      <p className="text-[11px] text-amber-800 leading-snug">
                        {scanResult.review_reasons.join(' ') ||
                          'Certain recognized entities exhibited low OCR confidence or ambiguous bounding boxes.'}
                      </p>
                    </div>
                  </div>
                ) : (
                  <div className="p-3 bg-emerald-50 border border-emerald-200 rounded-lg text-xs text-emerald-900 flex items-center gap-2.5">
                    <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                    <span className="font-medium text-[11px]">
                      All sensitive entities securely localized and redacted with Gaussian blur.
                    </span>
                  </div>
                )}

                {/* Primary Multi-Modal Detection Counts Banner */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 pt-1 text-xs">
                  <div className="p-3 bg-purple-50/80 rounded-xl border border-purple-200/80 flex items-center justify-between">
                    <div>
                      <span className="text-[10px] font-bold text-purple-700 block uppercase tracking-wider">
                        Faces Detected
                      </span>
                      <span className="font-mono font-bold text-purple-950 text-lg mt-0.5 block">
                        {scanResult.faces_count ?? 0}
                      </span>
                      <span className="text-[10px] text-purple-600 font-medium">OpenCV YuNet</span>
                    </div>
                    <div className="w-9 h-9 rounded-lg bg-purple-100/80 text-purple-700 flex items-center justify-center">
                      <Smile className="w-5 h-5" />
                    </div>
                  </div>

                  <div className="p-3 bg-indigo-50/80 rounded-xl border border-indigo-200/80 flex items-center justify-between">
                    <div>
                      <span className="text-[10px] font-bold text-indigo-700 block uppercase tracking-wider">
                        People Detected
                      </span>
                      <span className="font-mono font-bold text-indigo-950 text-lg mt-0.5 block">
                        {scanResult.people_count ?? 0}
                      </span>
                      <span className="text-[10px] text-indigo-600 font-medium">YOLOv8 Bodies</span>
                    </div>
                    <div className="w-9 h-9 rounded-lg bg-indigo-100/80 text-indigo-700 flex items-center justify-center">
                      <Users className="w-5 h-5" />
                    </div>
                  </div>

                  <div className="p-3 bg-rose-50/80 rounded-xl border border-rose-200/80 flex items-center justify-between">
                    <div>
                      <span className="text-[10px] font-bold text-rose-700 block uppercase tracking-wider">
                        Sensitive Text
                      </span>
                      <span className="font-mono font-bold text-rose-950 text-lg mt-0.5 block">
                        {scanResult.sensitive_text_count ?? scanResult.total_detected_entities}
                      </span>
                      <span className="text-[10px] text-rose-600 font-medium">EasyOCR / PII</span>
                    </div>
                    <div className="w-9 h-9 rounded-lg bg-rose-100/80 text-rose-700 flex items-center justify-center">
                      <FileText className="w-5 h-5" />
                    </div>
                  </div>

                  <div className="p-3 bg-emerald-50/80 rounded-xl border border-emerald-200/80 flex items-center justify-between">
                    <div>
                      <span className="text-[10px] font-bold text-emerald-700 block uppercase tracking-wider">
                        Active Mode
                      </span>
                      <span className="font-semibold text-emerald-950 text-xs mt-1 block truncate">
                        {scanResult.privacy_mode === 'face_blur'
                          ? 'Face Blur'
                          : scanResult.privacy_mode === 'person_blur'
                          ? 'Full Person'
                          : 'Complete Privacy'}
                      </span>
                      <span className="text-[10px] text-emerald-600 font-medium">Gaussian Redaction</span>
                    </div>
                    <div className="w-9 h-9 rounded-lg bg-emerald-100/80 text-emerald-700 flex items-center justify-center">
                      <ShieldCheck className="w-5 h-5" />
                    </div>
                  </div>
                </div>

                {/* Sub-Categorical Text Breakdown */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1 text-xs">
                  <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200/80 text-center">
                    <span className="text-[10px] text-slate-400 block uppercase">Person Names</span>
                    <span className="font-mono font-bold text-slate-800 text-sm mt-0.5 block">
                      {scanResult.category_summary.person_count}
                    </span>
                  </div>
                  <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200/80 text-center">
                    <span className="text-[10px] text-slate-400 block uppercase">Addresses</span>
                    <span className="font-mono font-bold text-slate-800 text-sm mt-0.5 block">
                      {scanResult.category_summary.address_count}
                    </span>
                  </div>
                  <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200/80 text-center">
                    <span className="text-[10px] text-slate-400 block uppercase">Locations</span>
                    <span className="font-mono font-bold text-slate-800 text-sm mt-0.5 block">
                      {scanResult.category_summary.location_count}
                    </span>
                  </div>
                  <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200/80 text-center">
                    <span className="text-[10px] text-slate-400 block uppercase">Identity & Contact</span>
                    <span className="font-mono font-bold text-slate-800 text-sm mt-0.5 block">
                      {scanResult.category_summary.email_count +
                        scanResult.category_summary.phone_count +
                        scanResult.category_summary.pan_count +
                        scanResult.category_summary.aadhaar_count}
                    </span>
                  </div>
                </div>
              </div>

              {/* Before and After Image Comparison View */}
              <div className="bg-white rounded-xl border border-slate-200/80 shadow-sm p-4 space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-2 border-b border-slate-100">
                  <div className="flex items-center gap-2">
                    <Columns className="w-4 h-4 text-brand-600" />
                    <span className="text-xs font-bold text-slate-900 uppercase tracking-wider">
                      Comparison Interface
                    </span>
                  </div>

                  {/* View Mode Controls */}
                  <div className="flex items-center gap-2">
                    <div className="flex items-center bg-slate-100 p-0.5 rounded-lg text-xs font-medium">
                      <button
                        type="button"
                        onClick={() => setViewMode('side-by-side')}
                        className={`px-2.5 py-1 rounded transition ${
                          viewMode === 'side-by-side' ? 'bg-white text-slate-900 shadow-2xs font-semibold' : 'text-slate-600'
                        }`}
                      >
                        Side-by-Side
                      </button>
                      <button
                        type="button"
                        onClick={() => setViewMode('redacted-only')}
                        className={`px-2.5 py-1 rounded transition ${
                          viewMode === 'redacted-only' ? 'bg-white text-slate-900 shadow-2xs font-semibold' : 'text-slate-600'
                        }`}
                      >
                        Protected Output
                      </button>
                      <button
                        type="button"
                        onClick={() => setViewMode('original-only')}
                        className={`px-2.5 py-1 rounded transition ${
                          viewMode === 'original-only' ? 'bg-white text-slate-900 shadow-2xs font-semibold' : 'text-slate-600'
                        }`}
                      >
                        Original
                      </button>
                    </div>

                    <button
                      type="button"
                      onClick={() => setShowBoundingBoxes(!showBoundingBoxes)}
                      className={`px-2.5 py-1 text-xs font-medium rounded-lg border flex items-center gap-1 transition ${
                        showBoundingBoxes
                          ? 'bg-brand-50 text-brand-700 border-brand-200'
                          : 'bg-white text-slate-600 border-slate-200'
                      }`}
                    >
                      <Layers className="w-3.5 h-3.5" />
                      <span>{showBoundingBoxes ? 'Hide BBoxes' : 'Show BBoxes'}</span>
                    </button>
                  </div>
                </div>

                {/* Display Area */}
                <div
                  className={`grid gap-4 ${
                    viewMode === 'side-by-side' ? 'grid-cols-1 md:grid-cols-2' : 'grid-cols-1'
                  }`}
                >
                  {/* LEFT: Original Image */}
                  {(viewMode === 'side-by-side' || viewMode === 'original-only') && (
                    <div className="space-y-2">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-bold text-slate-700 uppercase tracking-wider text-[11px]">
                          Original Image
                        </span>
                        <span className="text-[10px] text-slate-400 font-mono">Unmodified Source</span>
                      </div>
                      <div className="relative rounded-lg border border-slate-200 overflow-hidden bg-slate-950 flex items-center justify-center min-h-[300px]">
                        {isLoadingImages ? (
                          <div className="flex flex-col items-center justify-center gap-2 py-12 text-slate-400">
                            <Loader2 className="w-8 h-8 animate-spin text-brand-500" />
                            <span className="text-xs">Loading original image...</span>
                          </div>
                        ) : (
                          <div className="relative inline-block max-w-full max-h-[500px]">
                            <img
                              src={originalBlobUrl || scanResult.original_image_url}
                              alt="Original Input"
                              className="w-full h-auto max-h-[500px] object-contain block"
                            />
                            {showBoundingBoxes && (
                              <svg
                                viewBox={`0 0 ${scanResult.image_width} ${scanResult.image_height}`}
                                className="absolute inset-0 w-full h-full pointer-events-none"
                                preserveAspectRatio="xMidYMid meet"
                              >
                                {scanResult.detected_entities.map((ent, idx) => {
                                  const [bx, by, bw, bh] = ent.bbox;
                                  const isFace = ent.entity_type === 'FACE';
                                  const isPerson = ent.entity_type === 'PERSON_BODY';
                                  const strokeColor = isFace ? '#c084fc' : isPerson ? '#818cf8' : '#fb7185';
                                  const fillColor = isFace
                                    ? 'rgba(192, 132, 252, 0.2)'
                                    : isPerson
                                    ? 'rgba(129, 140, 248, 0.15)'
                                    : 'rgba(251, 113, 133, 0.2)';
                                  return (
                                    <g key={idx}>
                                      <rect
                                        x={bx}
                                        y={by}
                                        width={bw}
                                        height={bh}
                                        fill={fillColor}
                                        stroke={strokeColor}
                                        strokeWidth={Math.max(2, Math.round(scanResult.image_width / 400))}
                                        strokeDasharray={ent.action === 'DETECTED' ? '5,5' : undefined}
                                      />
                                      <text
                                        x={bx}
                                        y={Math.max(14, by - 4)}
                                        fill={strokeColor}
                                        fontSize={Math.max(12, Math.round(scanResult.image_width / 50))}
                                        fontWeight="bold"
                                        fontFamily="sans-serif"
                                      >
                                        {ent.entity_type} ({Math.round(ent.confidence * 100)}%)
                                      </text>
                                    </g>
                                  );
                                })}
                              </svg>
                            )}
                          </div>
                        )}
                      </div>
                    </div>
                  )}

                  {/* RIGHT: Privacy-Protected Redacted Image */}
                  {(viewMode === 'side-by-side' || viewMode === 'redacted-only') && (
                    <div className="space-y-2">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-bold text-emerald-800 uppercase tracking-wider text-[11px] flex items-center gap-1.5">
                          <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
                          <span>Privacy-Protected Image</span>
                        </span>
                        <span className="text-[10px] text-emerald-700 font-mono font-semibold bg-emerald-50 px-1.5 py-0.5 rounded border border-emerald-200">
                          OpenCV Redacted ({scanResult.blur_strength}px)
                        </span>
                      </div>
                      <div className="relative rounded-lg border border-emerald-200 overflow-hidden bg-slate-950 flex items-center justify-center min-h-[300px]">
                        {isLoadingImages ? (
                          <div className="flex flex-col items-center justify-center gap-2 py-12 text-slate-400">
                            <Loader2 className="w-8 h-8 animate-spin text-emerald-500" />
                            <span className="text-xs">Loading protected image...</span>
                          </div>
                        ) : (
                          <div className="relative inline-block max-w-full max-h-[500px]">
                            <img
                              src={redactedBlobUrl || scanResult.redacted_image_url}
                              alt="Privacy-Protected Redacted Output"
                              className="w-full h-auto max-h-[500px] object-contain block"
                            />
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              </div>

              {/* Detected Entities Table / Inspector */}
              <div className="bg-white rounded-xl border border-slate-200/80 shadow-sm p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-bold text-slate-900 uppercase tracking-wider flex items-center gap-1.5">
                    <Sparkles className="w-4 h-4 text-brand-600" />
                    <span>Detected Sensitive Regions ({scanResult.detected_entities.length})</span>
                  </h4>
                  <span className="text-[11px] text-slate-400">Targeted Gaussian blur applied</span>
                </div>

                {scanResult.detected_entities.length === 0 ? (
                  <p className="text-xs text-slate-400 italic p-3 bg-slate-50 rounded-lg">
                    Zero sensitive personal identifiers detected in image text.
                  </p>
                ) : (
                  <div className="overflow-x-auto rounded-lg border border-slate-200 text-xs">
                    <table className="min-w-full divide-y divide-slate-200">
                      <thead className="bg-slate-50 font-bold text-slate-700 text-[11px] uppercase tracking-wider">
                        <tr>
                          <th className="px-3 py-2 text-left">Entity Category</th>
                          <th className="px-3 py-2 text-left">Detected Text</th>
                          <th className="px-3 py-2 text-center font-mono">Confidence</th>
                          <th className="px-3 py-2 text-center font-mono">Bounding Box [X, Y, W, H]</th>
                          <th className="px-3 py-2 text-right">Action</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100 bg-white font-mono text-xs text-slate-700">
                        {scanResult.detected_entities.map((item, idx) => (
                          <tr
                            key={idx}
                            onClick={() => setSelectedEntity(item)}
                            className="hover:bg-slate-50/80 cursor-pointer transition"
                          >
                            <td className="px-3 py-2 font-sans font-bold">
                              <span
                                className={`px-2 py-0.5 rounded border text-[10px] font-bold ${getEntityBadgeColor(
                                  item.entity_type
                                )}`}
                              >
                                {item.entity_type}
                              </span>
                            </td>
                            <td className="px-3 py-2 font-sans text-slate-900 font-medium">
                              {item.text}
                            </td>
                            <td className="px-3 py-2 text-center text-slate-600">
                              {(item.confidence * 100).toFixed(0)}%
                            </td>
                            <td className="px-3 py-2 text-center text-slate-500 text-[11px]">
                              [{item.bbox.join(', ')}]
                            </td>
                            <td className="px-3 py-2 text-right">
                              <span className="px-1.5 py-0.5 bg-emerald-50 text-emerald-800 border border-emerald-200 rounded text-[10px] font-bold">
                                {item.action}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </>
          ) : (
            /* Empty State when no image has been processed yet */
            <div className="bg-white rounded-xl border border-slate-200/80 shadow-sm p-12 text-center space-y-4">
              <div className="w-16 h-16 rounded-2xl bg-brand-50 border border-brand-200 flex items-center justify-center text-brand-600 mx-auto shadow-2xs">
                <ScanEye className="w-8 h-8" />
              </div>
              <div className="max-w-md mx-auto">
                <h3 className="text-base font-bold text-slate-900">
                  Ready to Scan & Obfuscate Sensitive Images
                </h3>
                <p className="text-xs text-slate-500 mt-1 leading-relaxed">
                  Upload an identity card, invoice, receipt, or document image on the left. The gateway will run local OCR, identify personal entities (Person, Address, Location, Phone, Email, PAN, Aadhaar), and apply precise Gaussian blurring to protected regions.
                </p>
              </div>

              {previewUrl && (
                <div className="pt-4 max-w-sm mx-auto">
                  <p className="text-[11px] font-semibold text-slate-400 mb-2 uppercase tracking-wider">
                    Selected Image Staged for Scan:
                  </p>
                  <img
                    src={previewUrl}
                    alt="Staged Preview"
                    className="w-full max-h-48 object-contain rounded-lg border border-slate-200 shadow-sm"
                  />
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default ImageScannerPage;
