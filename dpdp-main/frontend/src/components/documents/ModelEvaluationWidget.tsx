import React, { useState, useEffect } from 'react';
import { DetectionEvaluationReport } from '../../types/api';
import { documentApi } from '../../services/api';
import { BarChart3, ChevronDown, ChevronUp, AlertCircle, Database, CheckCircle2 } from 'lucide-react';

interface NormalizedEntityRow {
  entityType: string;
  groundTruth: number;
  detected: number;
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  precision: number;
  recall: number;
  f1Score: number;
}

export const ModelEvaluationWidget: React.FC = () => {
  const [report, setReport] = useState<DetectionEvaluationReport | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [isExpanded, setIsExpanded] = useState<boolean>(false);

  useEffect(() => {
    let isMounted = true;
    const fetchEvaluation = async () => {
      setIsLoading(true);
      setError(null);
      try {
        const data = await documentApi.getModelEvaluation();
        if (isMounted) {
          setReport(data);
        }
      } catch (err: any) {
        if (isMounted) {
          setError(
            err.response?.data?.detail ||
            'Ground truth annotated dataset is unavailable. Model evaluation metrics require labeled benchmark data.'
          );
        }
      } finally {
        if (isMounted) {
          setIsLoading(false);
        }
      }
    };

    fetchEvaluation();
    return () => {
      isMounted = false;
    };
  }, []);

  // Safe extraction of metrics (supports both backend canonical properties and overall_metrics wrapper)
  const getMetricValue = (
    nestedVal: number | undefined,
    flatVal: number | undefined
  ): number | null => {
    if (typeof nestedVal === 'number' && !isNaN(nestedVal)) {
      return nestedVal <= 1.0 ? nestedVal * 100 : nestedVal;
    }
    if (typeof flatVal === 'number' && !isNaN(flatVal)) {
      return flatVal <= 1.0 ? flatVal * 100 : flatVal;
    }
    return null;
  };

  const accuracy = report
    ? getMetricValue(report.overall_metrics?.accuracy, report.overall_accuracy)
    : null;
  const precision = report
    ? getMetricValue(report.overall_metrics?.precision, report.overall_precision)
    : null;
  const recall = report
    ? getMetricValue(report.overall_metrics?.recall, report.overall_recall)
    : null;
  const f1Score = report
    ? getMetricValue(report.overall_metrics?.f1_score, report.overall_f1)
    : null;

  // Normalize entity metrics rows
  const entityRows: NormalizedEntityRow[] = [];
  if (report) {
    if (Array.isArray(report.entity_metrics)) {
      for (const em of report.entity_metrics) {
        const prec = typeof em.precision === 'number' ? (em.precision <= 1.0 ? em.precision * 100 : em.precision) : 0;
        const rec = typeof em.recall === 'number' ? (em.recall <= 1.0 ? em.recall * 100 : em.recall) : 0;
        const f1 = typeof em.f1_score === 'number' ? (em.f1_score <= 1.0 ? em.f1_score * 100 : em.f1_score) : 0;
        const tp = em.true_positives ?? 0;
        const fp = em.false_positives ?? 0;
        const fn = em.false_negatives ?? 0;
        entityRows.push({
          entityType: em.entity_type,
          groundTruth: em.support ?? tp + fn,
          detected: tp + fp,
          truePositives: tp,
          falsePositives: fp,
          falseNegatives: fn,
          precision: prec,
          recall: rec,
          f1Score: f1,
        });
      }
    } else if (report.per_entity_metrics && typeof report.per_entity_metrics === 'object') {
      for (const [ent, m] of Object.entries(report.per_entity_metrics)) {
        const anyM = m as any;
        const prec = typeof anyM.precision === 'number' ? (anyM.precision <= 1.0 ? anyM.precision * 100 : anyM.precision) : 0;
        const rec = typeof anyM.recall === 'number' ? (anyM.recall <= 1.0 ? anyM.recall * 100 : anyM.recall) : 0;
        const f1 = typeof anyM.f1_score === 'number' ? (anyM.f1_score <= 1.0 ? anyM.f1_score * 100 : anyM.f1_score) : 0;
        const tp = anyM.true_positives ?? 0;
        const fp = anyM.false_positives ?? 0;
        const fn = anyM.false_negatives ?? 0;
        entityRows.push({
          entityType: ent,
          groundTruth: anyM.ground_truth_count ?? anyM.support ?? tp + fn,
          detected: anyM.detected_count ?? tp + fp,
          truePositives: tp,
          falsePositives: fp,
          falseNegatives: fn,
          precision: prec,
          recall: rec,
          f1Score: f1,
        });
      }
    }
  }

  // Calculate aggregated counts
  let totalTP = 0;
  let totalFP = 0;
  let totalFN = 0;
  let totalGT = 0;

  if (entityRows.length > 0) {
    for (const r of entityRows) {
      totalTP += r.truePositives;
      totalFP += r.falsePositives;
      totalFN += r.falseNegatives;
      totalGT += r.groundTruth;
    }
  } else if (report?.confusion_matrix) {
    const cm = report.confusion_matrix as any;
    if (typeof cm.true_positives === 'number') totalTP = cm.true_positives;
    if (typeof cm.false_positives === 'number') totalFP = cm.false_positives;
    if (typeof cm.false_negatives === 'number') totalFN = cm.false_negatives;
    totalGT = report.total_ground_truth_entities ?? totalTP + totalFN;
  }

  const sampleCount = report?.sample_count ?? report?.total_samples ?? 0;
  const datasetName = report?.dataset_name || 'MineArena Ground-Truth Benchmark';
  const isAvailable = report ? (report.available !== false && report.success !== false) : false;

  return (
    <div className="bg-white rounded-xl border border-slate-200/90 shadow-sm overflow-hidden p-5 space-y-4">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-100">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-purple-50 border border-purple-200 flex items-center justify-center text-purple-700 shadow-2xs">
            <BarChart3 className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h4 className="text-xs font-bold text-slate-900 uppercase tracking-wider">
                Ground-Truth Model Evaluation Benchmark
              </h4>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-purple-50 text-purple-700 border border-purple-200">
                NER Model Metrics
              </span>
            </div>
            <p className="text-[11px] text-slate-500 mt-0.5">
              Standard validation metrics (Precision, Recall, F1, Confusion Matrix) evaluated against annotated ground-truth datasets.
            </p>
          </div>
        </div>

        {report && isAvailable && entityRows.length > 0 && (
          <button
            type="button"
            onClick={() => setIsExpanded(!isExpanded)}
            className="text-xs font-semibold text-slate-600 hover:text-slate-900 flex items-center gap-1 self-start sm:self-auto cursor-pointer"
          >
            <span>{isExpanded ? 'Hide Per-Entity Matrix' : 'View Per-Entity Matrix'}</span>
            {isExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
          </button>
        )}
      </div>

      {isLoading ? (
        <div className="p-6 text-center text-slate-400 text-xs">
          <div className="w-6 h-6 border-2 border-purple-600 border-t-transparent rounded-full animate-spin mx-auto mb-2" />
          Evaluating detection models against ground-truth dataset...
        </div>
      ) : error ? (
        <div className="p-4 bg-amber-50 border border-amber-200 rounded-xl flex items-start gap-3 text-xs text-amber-800">
          <AlertCircle className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
          <div>
            <span className="font-bold block">Benchmark Dataset Notice:</span>
            <span>{error}</span>
          </div>
        </div>
      ) : report && !isAvailable ? (
        <div className="p-4 bg-amber-50 border border-amber-200 rounded-xl flex items-start gap-3 text-xs text-amber-800">
          <AlertCircle className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
          <div>
            <span className="font-bold block">Benchmark Dataset Notice:</span>
            <span>{report.message || 'Ground truth annotated dataset is unavailable. Model evaluation metrics require labeled benchmark data.'}</span>
          </div>
        </div>
      ) : report ? (
        <div className="space-y-4">
          {/* Top Level Summary Cards */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            {/* Accuracy */}
            <div className="p-3 bg-purple-50/60 rounded-xl border border-purple-200/80 text-center">
              <span className="text-[10px] font-bold text-purple-600 uppercase tracking-wider block">
                Accuracy
              </span>
              <span className="text-lg font-bold font-mono text-purple-900 mt-0.5 block">
                {accuracy !== null ? `${accuracy.toFixed(1)}%` : 'N/A'}
              </span>
              <span className="text-[10px] text-purple-500 block mt-0.5">TP / (TP + FP + FN)</span>
            </div>

            {/* Precision */}
            <div className="p-3 bg-blue-50/60 rounded-xl border border-blue-200/80 text-center">
              <span className="text-[10px] font-bold text-blue-600 uppercase tracking-wider block">
                Precision
              </span>
              <span className="text-lg font-bold font-mono text-blue-900 mt-0.5 block">
                {precision !== null ? `${precision.toFixed(1)}%` : 'N/A'}
              </span>
              <span className="text-[10px] text-blue-500 block mt-0.5">TP / (TP + FP)</span>
            </div>

            {/* Recall */}
            <div className="p-3 bg-emerald-50/60 rounded-xl border border-emerald-200/80 text-center">
              <span className="text-[10px] font-bold text-emerald-600 uppercase tracking-wider block">
                Recall
              </span>
              <span className="text-lg font-bold font-mono text-emerald-900 mt-0.5 block">
                {recall !== null ? `${recall.toFixed(1)}%` : 'N/A'}
              </span>
              <span className="text-[10px] text-emerald-500 block mt-0.5">TP / (TP + FN)</span>
            </div>

            {/* F1 Score */}
            <div className="p-3 bg-indigo-50/60 rounded-xl border border-indigo-200/80 text-center">
              <span className="text-[10px] font-bold text-indigo-600 uppercase tracking-wider block">
                F1 Score
              </span>
              <span className="text-lg font-bold font-mono text-indigo-900 mt-0.5 block">
                {f1Score !== null ? `${f1Score.toFixed(1)}%` : 'N/A'}
              </span>
              <span className="text-[10px] text-indigo-500 block mt-0.5">Harmonic Mean</span>
            </div>
          </div>

          {/* Confusion Matrix Summary Row */}
          <div className="p-3 bg-slate-50 rounded-xl border border-slate-200/80 flex flex-wrap items-center justify-between text-xs gap-3">
            <div className="flex items-center gap-2">
              <Database className="w-3.5 h-3.5 text-slate-500" />
              <span className="font-semibold text-slate-700">Benchmark Dataset:</span>
              <span className="font-mono text-slate-600">
                {datasetName} • {sampleCount} samples ({totalGT} annotated entities)
              </span>
            </div>

            <div className="flex items-center gap-4 font-mono text-[11px]">
              <span className="text-emerald-700 font-semibold">
                TP: {totalTP}
              </span>
              <span className="text-amber-700 font-semibold">
                FP: {totalFP}
              </span>
              <span className="text-rose-700 font-semibold">
                FN: {totalFN}
              </span>
            </div>
          </div>

          {/* Evaluated Components */}
          {Array.isArray(report.evaluated_components) && report.evaluated_components.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 pt-1">
              <span className="text-[10px] font-semibold text-slate-500 uppercase tracking-wider mr-1">
                Pipelines:
              </span>
              {report.evaluated_components.map((comp, idx) => (
                <span
                  key={idx}
                  className="inline-flex items-center gap-1 text-[10px] px-2 py-0.5 rounded-full bg-slate-100 text-slate-700 border border-slate-200 font-medium"
                >
                  <CheckCircle2 className="w-3 h-3 text-emerald-600" />
                  <span>{comp}</span>
                </span>
              ))}
            </div>
          )}

          {/* Expandable Per-Entity Metrics Table */}
          {isExpanded && entityRows.length > 0 && (
            <div className="overflow-x-auto rounded-lg border border-slate-200 text-xs">
              <table className="min-w-full divide-y divide-slate-200">
                <thead className="bg-slate-50 font-bold text-slate-700 text-[11px] uppercase tracking-wider">
                  <tr>
                    <th className="px-3 py-2 text-left">Entity Type</th>
                    <th className="px-3 py-2 text-center font-mono">Ground Truth</th>
                    <th className="px-3 py-2 text-center font-mono">Detected</th>
                    <th className="px-3 py-2 text-center font-mono">TP</th>
                    <th className="px-3 py-2 text-center font-mono">FP</th>
                    <th className="px-3 py-2 text-center font-mono">FN</th>
                    <th className="px-3 py-2 text-right font-mono">Precision</th>
                    <th className="px-3 py-2 text-right font-mono">Recall</th>
                    <th className="px-3 py-2 text-right font-mono">F1</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 bg-white font-mono text-xs text-slate-700">
                  {entityRows.map((r) => (
                    <tr key={r.entityType} className="hover:bg-slate-50/70">
                      <td className="px-3 py-1.5 font-bold font-sans text-slate-900">{r.entityType}</td>
                      <td className="px-3 py-1.5 text-center text-slate-600">{r.groundTruth}</td>
                      <td className="px-3 py-1.5 text-center text-slate-600">{r.detected}</td>
                      <td className="px-3 py-1.5 text-center text-emerald-700 font-semibold">{r.truePositives}</td>
                      <td className="px-3 py-1.5 text-center text-amber-700">{r.falsePositives}</td>
                      <td className="px-3 py-1.5 text-center text-rose-700">{r.falseNegatives}</td>
                      <td className="px-3 py-1.5 text-right font-semibold">
                        {r.precision.toFixed(1)}%
                      </td>
                      <td className="px-3 py-1.5 text-right font-semibold">
                        {r.recall.toFixed(1)}%
                      </td>
                      <td className="px-3 py-1.5 text-right font-bold text-brand-700">
                        {r.f1Score.toFixed(1)}%
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="text-[10px] text-slate-400 italic">
            * Model evaluation metrics reflect detection accuracy against labeled test datasets and are distinct from individual document Trust Scores.
          </div>
        </div>
      ) : null}
    </div>
  );
};
