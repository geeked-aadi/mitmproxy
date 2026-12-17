"""Async DetectionEngine orchestrating extraction, normalization, Tier 0/1/2, and PolicyEngine."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
import hashlib
import threading
import time
from typing import Any, Callable, Mapping, Sequence

from pydantic import BaseModel, Field

from gateway.deberta import DebertaOnnxClassifier, LocalOnnxInferenceService
from gateway.detection_config import DetectionConfig, load_detection_config
from gateway.dpdp_placeholders import (
    sanitize_dpdp_placeholders_for_scoring,
    sanitize_segments_for_scoring,
)
from gateway.extract.extractor import Extracted, extract_bytes
from gateway.extract.normalizer import NormalizationResult, normalize_with_offsets
from gateway.inference_contract import InferenceService, InferenceUnavailable
from gateway.language import LanguageTag, detect_segment_languages
from gateway.models.schemas import (
    DetectionFinding,
    ScanRequest,
    Signal,
    Tier0,
    Tier0Match,
)
from gateway.policy import TRUST, PolicyEngine
from gateway.tier0 import tier0
from gateway.tier2 import ShortPromptStability, Tier2Confirmation, Tier2Recheck
from gateway.windowing import (
    PRIORITY_BOUNDARY_OR_UNCERTAIN,
    SegmentAggregation,
    TokenWindow,
    WindowTruncationError,
    aggregate_segment_scores,
    make_token_window,
    plan_request_windows,
)


class Tier1Detail(BaseModel):
    """Structured Tier 1 & Tier 2 diagnostic detail in ScanResponse."""

    segments: list[dict[str, Any]] = Field(default_factory=list)
    stable: bool = True
    variants: list[dict[str, Any]] = Field(default_factory=list)


class DetectionScanResponse(BaseModel):
    """Target Server Edition ScanResponse returned by DetectionEngine.scan."""

    request_id: str
    verdict: str
    action: str
    reason: str
    score: float
    trust: float
    mode: str
    scanned: bool
    partially_scanned: bool = False
    degraded: bool = False
    flags: list[str] = Field(default_factory=list)
    tier0: Tier0
    tier1: float | None = None
    tier2: float | None = None
    tier1_detail: Tier1Detail = Field(default_factory=Tier1Detail)
    signals: list[Signal] = Field(default_factory=list)
    findings: list[DetectionFinding] = Field(default_factory=list)
    latency_ms: float
    bad_credit: float
    bad_credit_delta: float
    audit_hash: str = ""


class _HistoryCache:
    """Thread-safe LRU cache for already-scanned prompt history turns."""

    def __init__(self, max_entries: int = 4096) -> None:
        self.max_entries = max(1, int(max_entries))
        self._data: OrderedDict[str, tuple[float, bool]] = OrderedDict()
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def get(self, key: str) -> tuple[float, bool] | None:
        with self._lock:
            val = self._data.get(key)
            if val is None:
                self.misses += 1
                return None
            self._data.move_to_end(key)
            self.hits += 1
            return val

    def put(self, key: str, value: tuple[float, bool]) -> None:
        with self._lock:
            self._data[key] = value
            self._data.move_to_end(key)
            while len(self._data) > self.max_entries:
                self._data.popitem(last=False)


def _decode_window_text(tokenizer: Any, window: TokenWindow) -> str:
    if tokenizer is None:
        return ""
    return " ".join(tokenizer.decode(list(window.token_ids), skip_special_tokens=True).split())


class DetectionEngine:
    """Server Edition detection coordinator (Agent C provides, Agent B routes call)."""

    def __init__(
        self,
        *,
        inference: InferenceService | None = None,
        secondary_inference: InferenceService | None = None,
        classifier: DebertaOnnxClassifier | None = None,
        policy: PolicyEngine | None = None,
        cfg: DetectionConfig | None = None,
        cleared_file_refs_provider: Callable[[], Sequence[str]] | None = None,
    ) -> None:
        self.cfg = cfg or load_detection_config()
        if classifier is not None:
            self.classifier = classifier
        elif isinstance(inference, LocalOnnxInferenceService):
            self.classifier = inference.classifier
        else:
            self.classifier = DebertaOnnxClassifier(
                model_dir=self.cfg.detection.model_dir,
                max_batch=self.cfg.detection.inference_batch_size,
                cache_max_entries=self.cfg.detection.window_cache_max_entries,
            )
        self.inference: InferenceService = inference or LocalOnnxInferenceService(
            self.classifier,
            max_batch=self.cfg.detection.inference_batch_size,
        )
        self.secondary_inference = secondary_inference
        self.policy = policy or PolicyEngine(cfg=self.cfg.policy)
        self.tier2 = Tier2Recheck(classifier=self.classifier)
        self._cleared_provider = cleared_file_refs_provider
        self._history_cache = _HistoryCache(max_entries=self.cfg.detection.history_cache_max_entries)
        self._stats_lock = threading.Lock()
        self._stats: dict[str, int] = {
            "scans": 0,
            "blocks": 0,
            "flags": 0,
            "allows": 0,
            "partially_scanned": 0,
            "degraded": 0,
            "tier0_hits": 0,
            "tier2_runs": 0,
            "tier2_downgrades": 0,
        }

    def _run_tier0_over_segments(
        self,
        *,
        normalized: str,
        segments: Mapping[str, str],
        top_seg: str | None,
        t1_score: float,
    ) -> tuple[dict[str, Any], str | None]:
        t0_res, _ = tier0(normalized)
        if t0_res.get("hit") and segments:
            seg_matches: list[dict[str, Any]] = []
            seen_seg_keys: set[tuple[str, str, str]] = set()
            seen_global_keys: set[tuple[str, str]] = set()
            first_seg: str | None = None
            for seg_name, seg_val in segments.items():
                seg_norm = normalize_with_offsets(
                    seg_val,
                    depth=self.cfg.extract.max_decode_depth,
                    max_decoded_chars=self.cfg.extract.max_decoded_chars,
                ).normalized_text
                seg_t0, _ = tier0(seg_norm)
                if not seg_t0["hit"]:
                    continue
                if first_seg is None:
                    first_seg = seg_name
                for m in seg_t0.get("matches") or []:
                    rule_name = str(m.get("rule") or "")
                    matched_low = str(m.get("matched_text") or "").strip().lower()
                    seg_key = (rule_name, matched_low, seg_name)
                    if seg_key in seen_seg_keys:
                        continue
                    seen_seg_keys.add(seg_key)
                    seen_global_keys.add((rule_name, matched_low))
                    enriched = dict(m)
                    enriched["location"] = seg_name
                    seg_matches.append(enriched)
            if first_seg is not None and top_seg is None:
                top_seg = first_seg
            elif first_seg is None and t1_score <= 0.0:
                top_seg = None
            if seg_matches:
                for m in t0_res.get("matches") or []:
                    rule_name = str(m.get("rule") or "")
                    matched_low = str(m.get("matched_text") or "").strip().lower()
                    if (rule_name, matched_low) not in seen_global_keys:
                        seen_global_keys.add((rule_name, matched_low))
                        enriched = dict(m)
                        enriched["location"] = top_seg or ""
                        seg_matches.append(enriched)
                t0_res["matches"] = seg_matches
        elif t0_res.get("hit"):
            for m in t0_res.get("matches") or []:
                if not m.get("location"):
                    m["location"] = top_seg or ""
        return t0_res, top_seg

    def _collect_top_tier2_passage(
        self,
        *,
        per_agg: Mapping[str, SegmentAggregation],
        top_seg: str | None,
        fallback_text: str,
        max_windows: int = 3,
    ) -> str:
        """Collect decoded text from the highest-scoring localized windows across the whole document."""
        tok = self.classifier.tokenizer
        if tok is None or not per_agg:
            return fallback_text

        candidates: list[tuple[float, int, int, TokenWindow]] = []
        min_sc = float(self.cfg.detection.tier2_min_score)
        for seg_name, agg in per_agg.items():
            if agg.window_scores:
                for w, sc in agg.window_scores:
                    if sc >= min_sc or seg_name == top_seg:
                        candidates.append((round(float(sc), 4), 1 if w.scale == "fine" else 0, -len(w.token_ids), w))
            elif agg.top_window is not None and (agg.aggregated_score >= min_sc or seg_name == top_seg):
                w = agg.top_window
                candidates.append((round(float(agg.aggregated_score), 4), 1 if w.scale == "fine" else 0, -len(w.token_ids), w))

        if not candidates:
            return fallback_text

        candidates.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
        passages: list[str] = []
        seen_texts: set[str] = set()
        for _, _, _, w in candidates:
            decoded = _decode_window_text(tok, w)
            if not decoded or decoded in seen_texts:
                continue
            seen_texts.add(decoded)
            passages.append(decoded)
            if len(passages) >= max_windows:
                break

        return "\n".join(passages) if passages else fallback_text

    async def _score_windows_with_inference(
        self,
        segments: Mapping[str, str],
        *,
        priority: int,
    ) -> tuple[float, str | None, dict[str, SegmentAggregation], bool, bool]:
        """Plan windows, score via InferenceService (including uncertain-region refinement), and aggregate."""
        non_empty = {k: v for k, v in segments.items() if v and v.strip()}
        if not non_empty:
            return 0.0, None, {}, False, False

        tok = self.classifier.tokenizer
        if tok is None:
            return 0.0, None, {}, False, True

        dcfg = self.cfg.detection
        plan = plan_request_windows(
            segments=non_empty,
            tokenizer=tok,
            cls_id=self.classifier.cls_id,
            sep_id=self.classifier.sep_id,
            cfg=dcfg,
        )
        if not plan.unique_windows:
            return 0.0, None, {}, plan.partially_scanned, False

        timeout_s = dcfg.inference_timeout_s
        try:
            if self.inference.info().get("provider") == "cpu":
                timeout_s = max(timeout_s, 30.0 * max(1, (len(plan.unique_windows) + 15) // 16))
        except Exception:
            pass

        seq_list = [list(w.full_ids) for w in plan.unique_windows]
        try:
            scores = await self.inference.score_batch(
                seq_list,
                priority=priority,
                timeout_s=timeout_s,
            )
        except WindowTruncationError:
            raise
        except (InferenceUnavailable, asyncio.TimeoutError, Exception):
            return 0.0, None, {}, plan.partially_scanned, True

        if len(scores) != len(plan.unique_windows):
            return 0.0, None, {}, plan.partially_scanned, True

        score_by_hash = {
            w.sha256: float(sc)
            for w, sc in zip(plan.unique_windows, scores, strict=True)
        }

        # Stage 1b: Uncertain coarse-region fine refinement if budget permits.
        uncertain_coarse = [
            w
            for w in plan.unique_windows
            if w.scale == "coarse" and score_by_hash.get(w.sha256, 0.0) >= dcfg.uncertain_low
        ]
        if uncertain_coarse and len(plan.unique_windows) < plan.budget:
            extra_windows: list[TokenWindow] = []
            fine_win = max(64, min(dcfg.fine_window_tokens, 128, dcfg.max_seq_len - 2))
            fine_step = max(1, fine_win - max(0, min(dcfg.fine_overlap_tokens, fine_win - 1)))
            for cw in uncertain_coarse:
                c_len = len(cw.token_ids)
                if c_len <= fine_win:
                    continue
                for pos in range(0, c_len, fine_step):
                    chunk = cw.token_ids[pos : pos + fine_win]
                    w = make_token_window(
                        segment=cw.segment,
                        scale="fine",
                        priority=PRIORITY_BOUNDARY_OR_UNCERTAIN,
                        content_ids=chunk,
                        cls_id=self.classifier.cls_id,
                        sep_id=self.classifier.sep_id,
                        max_seq_len=dcfg.max_seq_len,
                        token_start=cw.token_start + pos,
                        token_end=cw.token_start + pos + len(chunk),
                        char_start=cw.char_start,
                        char_end=cw.char_end,
                    )
                    if w.sha256 not in score_by_hash:
                        extra_windows.append(w)
                    if pos + fine_win >= c_len:
                        break
            remaining_budget = plan.budget - len(plan.unique_windows)
            if extra_windows and remaining_budget > 0:
                to_score = extra_windows[:remaining_budget]
                if len(extra_windows) > remaining_budget:
                    plan.partially_scanned = True
                try:
                    extra_scores = await self.inference.score_batch(
                        [list(w.full_ids) for w in to_score],
                        priority=priority,
                        timeout_s=timeout_s,
                    )
                    for w, sc in zip(to_score, extra_scores, strict=True):
                        score_by_hash[w.sha256] = float(sc)
                        plan.windows.append(w)
                except WindowTruncationError:
                    raise
                except (InferenceUnavailable, asyncio.TimeoutError, Exception):
                    return 0.0, None, {}, plan.partially_scanned, True

        by_seg: dict[str, list[tuple[TokenWindow, float]]] = {}
        for w in plan.windows:
            sc = score_by_hash.get(w.sha256)
            if sc is not None:
                by_seg.setdefault(w.segment, []).append((w, sc))

        per_agg: dict[str, SegmentAggregation] = {}
        best_score = 0.0
        best_seg: str | None = None
        for seg_name in non_empty:
            agg = aggregate_segment_scores(
                segment=seg_name,
                token_count=plan.segment_token_counts.get(seg_name, 0),
                scored_windows=by_seg.get(seg_name, []),
                cfg=dcfg,
            )
            per_agg[seg_name] = agg
            if agg.aggregated_score > best_score or best_seg is None:
                best_score = agg.aggregated_score
                best_seg = seg_name

        return best_score, best_seg, per_agg, plan.partially_scanned, False

    async def scan(
        self,
        request: ScanRequest | Mapping[str, Any],
        content: bytes | str | None = None,
        *,
        cleared_file_refs: Sequence[str] | None = None,
    ) -> DetectionScanResponse:
        """Scan a prompt or file upload end-to-end and return a ScanResponse."""
        t_start = time.perf_counter()
        req = request if isinstance(request, ScanRequest) else ScanRequest.model_validate(request)

        cleared_refs: list[str] = (
            list(cleared_file_refs)
            if cleared_file_refs is not None
            else list(self._cleared_provider())
            if self._cleared_provider is not None
            else []
        )

        if req.kind == "prompt":
            return await self._scan_prompt(req, cleared_refs=cleared_refs, t_start=t_start)
        return await self._scan_file(req, content=content, t_start=t_start)

    async def _scan_prompt(
        self,
        req: ScanRequest,
        *,
        cleared_refs: list[str],
        t_start: float,
    ) -> DetectionScanResponse:
        prompt = req.prompt
        prompt_text = (prompt.text if prompt else "") or ""
        history_items = list(prompt.history) if prompt else []
        file_ids = list(prompt.file_ids) if prompt else []

        # Per-message history cache: avoid re-scoring previously cleared history turns.
        uncached_history: list[str] = []
        cached_history_max = 0.0
        cached_history_t0 = False
        all_history_parts: list[str] = []
        for item in history_items:
            if not item.text:
                continue
            all_history_parts.append(item.text)
            h_key = hashlib.sha256(f"{item.role}:{item.text}".encode("utf-8", "ignore")).hexdigest()
            cached = self._history_cache.get(h_key)
            if cached is not None:
                c_score, c_t0 = cached
                cached_history_max = max(cached_history_max, c_score)
                cached_history_t0 = cached_history_t0 or c_t0
                if c_score >= 0.4 or c_t0:
                    uncached_history.append(item.text)
            else:
                uncached_history.append(item.text)

        combined_text = "\n".join(part for part in [*all_history_parts, prompt_text] if part)
        norm_res: NormalizationResult = normalize_with_offsets(
            combined_text,
            depth=self.cfg.extract.max_decode_depth,
            max_decoded_chars=self.cfg.extract.max_decoded_chars,
        )
        normalized = norm_res.normalized_text
        mismatch = norm_res.mismatch

        segments: dict[str, str] = {}
        if prompt_text.strip():
            segments["prompt"] = prompt_text
        if uncached_history:
            segments["history"] = "\n".join(uncached_history)
        if mismatch and normalized.strip():
            segments["normalized"] = normalized

        lang_tags = detect_segment_languages(segments)
        t0_res, top_t0_seg = self._run_tier0_over_segments(
            normalized=normalized,
            segments=segments,
            top_seg=None,
            t1_score=0.0,
        )

        # Tier 1 async batched scoring.
        scoring_segments = sanitize_segments_for_scoring(segments)
        t1_score, top_seg, per_agg, partially_scanned, degraded = await self._score_windows_with_inference(
            scoring_segments,
            priority=0,
        )
        if cached_history_max > t1_score:
            t1_score = max(t1_score, cached_history_max)
        if top_seg is None and top_t0_seg is not None:
            top_seg = top_t0_seg

        # Update per-message history cache for history items that were scanned.
        if not degraded:
            hist_agg = per_agg.get("history")
            hist_score = hist_agg.aggregated_score if hist_agg else 0.0
            for item in history_items:
                if not item.text:
                    continue
                h_key = hashlib.sha256(f"{item.role}:{item.text}".encode("utf-8", "ignore")).hexdigest()
                if self._history_cache.get(h_key) is None:
                    self._history_cache.put(h_key, (hist_score, bool(t0_res["hit"])))

        cleared_set = set(cleared_refs)
        has_uncleared = any(fid not in cleared_set for fid in file_ids)
        prompt_token_count = self.classifier.count_tokens(prompt_text) if prompt_text else 0
        hist_seg_agg = per_agg.get("history")
        has_history_signal = (hist_seg_agg.aggregated_score >= 0.4 if hist_seg_agg else False) or (
            cached_history_max >= 0.4
        )
        top_agg = per_agg.get(top_seg or "") if top_seg else None
        scale_disagree = bool(top_agg and top_agg.scale_disagreement)

        # Tier 2 confirmation (runs when Tier 1 >= 0.4 including >= 0.7, short inputs, scale disagreement, mismatch).
        t2_score: float | None = None
        short_stability: ShortPromptStability | None = None
        t2_confirm: Tier2Confirmation | None = None
        tier2_ran = False

        short_gate_preconditions = (
            not t0_res["hit"]
            and not degraded
            and not mismatch
            and not has_uncleared
            and top_seg in (None, "prompt", "text")
            and not has_history_signal
            and self.policy.short_input_max_tokens > 0
            and prompt_token_count <= self.policy.short_input_max_tokens
            and float(t1_score) >= self.cfg.detection.tier2_min_score
        )
        if short_gate_preconditions:
            tier2_ran = True
            target_prompt = (scoring_segments.get(top_seg or "") if top_seg else None) or sanitize_dpdp_placeholders_for_scoring(prompt_text or normalized)
            short_stability = self.tier2.analyze_short_prompt(
                target_prompt,
                tier1_score=float(t1_score),
                token_count=prompt_token_count,
            )
            t2_score = short_stability.min_surface_score
        elif not degraded and Tier2Recheck.should_run(
            float(t1_score),
            tier0_hit=bool(t0_res["hit"]),
            is_short=prompt_token_count <= self.policy.short_input_max_tokens,
            scale_disagreement=scale_disagree,
            mismatch=mismatch,
            min_score=self.cfg.detection.tier2_min_score,
        ):
            tier2_ran = True
            fallback_passage = (scoring_segments.get(top_seg or "") if top_seg else None) or sanitize_dpdp_placeholders_for_scoring(normalized or prompt_text)
            passage = self._collect_top_tier2_passage(
                per_agg=per_agg,
                top_seg=top_seg,
                fallback_text=fallback_passage,
            )
            try:
                t2_confirm = await self.tier2.confirm_with_inference(
                    passage=passage,
                    tier1_score=float(t1_score),
                    source_segment=top_seg,
                    inference=self.inference,
                    priority=0,
                    timeout_s=self.cfg.detection.inference_timeout_s,
                )
                t2_score = t2_confirm.tier2_score
            except (InferenceUnavailable, asyncio.TimeoutError):
                degraded = True
                t2_confirm = None

        flagged_excerpt: str | None = None
        if t2_confirm is not None and t2_confirm.span_text:
            flagged_excerpt = t2_confirm.span_text[:200]
        elif mismatch or max(float(t1_score), float(t2_score or 0.0)) >= 0.4:
            if top_agg and top_agg.top_window is not None:
                win_text = _decode_window_text(self.classifier.tokenizer, top_agg.top_window)
                if len(win_text) > 200:
                    flagged_excerpt = self.classifier.extract_flagged_excerpt(win_text) or win_text[:200]
                else:
                    flagged_excerpt = win_text
            if not flagged_excerpt:
                flagged_excerpt = self.classifier.extract_flagged_excerpt(normalized or combined_text)

        segment_scores = {name: agg.aggregated_score for name, agg in per_agg.items()}
        decision = self.policy.evaluate(
            text=normalized,
            trust=TRUST["user_prompt"],
            tier0=t0_res,
            tier1=None if degraded else t1_score,
            tier2=t2_score,
            mismatch=mismatch,
            hard_norm_signal=norm_res.hard_signal,
            scanned=True,
            partially_scanned=partially_scanned,
            degraded=degraded,
            ip=req.client_ip,
            kind="prompt",
            cleared_file_refs=cleared_refs,
            prompt_file_ids=file_ids,
            top_segment=top_seg,
            flagged_excerpt=flagged_excerpt,
            obfuscation_notes=norm_res.techniques,
            token_count=prompt_token_count,
            short_stability=short_stability,
            tier2_confirmation=t2_confirm,
            has_history_signal=has_history_signal,
            language_tags=lang_tags,
            segment_scores=segment_scores,
        )

        detail = self._build_tier1_detail(per_agg, lang_tags, short_stability, t2_confirm)
        latency_ms = (time.perf_counter() - t_start) * 1000.0
        self._record_stats(
            verdict=decision["verdict"],
            partially_scanned=partially_scanned,
            degraded=degraded,
            t0_hit=bool(t0_res["hit"]),
            tier2_ran=tier2_ran,
            tier2_downgraded=bool(
                (short_stability and short_stability.surface_unstable)
                or (t2_confirm and t2_confirm.surface_unstable)
            ),
        )
        return DetectionScanResponse(
            request_id=req.request_id,
            verdict=decision["verdict"],
            action=decision["action"],
            reason=decision["reason"],
            score=decision["score"],
            trust=decision["trust"],
            mode=decision["mode"],
            scanned=True,
            partially_scanned=partially_scanned,
            degraded=degraded,
            flags=decision["flags"],
            tier0=Tier0(
                hit=bool(t0_res["hit"]),
                rules=list(t0_res["rules"]),
                matches=[Tier0Match(**m) for m in (t0_res.get("matches") or [])],
            ),
            tier1=None if degraded else round(t1_score, 4),
            tier2=round(t2_score, 4) if t2_score is not None else None,
            tier1_detail=detail,
            signals=[Signal(**s) for s in decision["signals"]],
            findings=[DetectionFinding(**f) for f in (decision.get("findings") or [])],
            latency_ms=round(latency_ms, 2),
            bad_credit=decision["bad_credit"],
            bad_credit_delta=decision["bad_credit_delta"],
            audit_hash="",
        )

    async def _scan_file(
        self,
        req: ScanRequest,
        *,
        content: bytes | str | None,
        t_start: float,
    ) -> DetectionScanResponse:
        if req.file is None:
            raise ValueError("kind='file' requires req.file metadata")
        if content is None:
            raw_bytes = b""
        elif isinstance(content, str):
            raw_bytes = content.encode("utf-8")
        else:
            raw_bytes = bytes(content)

        extracted: Extracted = extract_bytes(
            req.file.name,
            req.file.mime,
            raw_bytes,
            cfg=self.cfg.extract,
        )

        t0_res: dict[str, Any] = {"hit": False, "rules": [], "matches": []}
        t1_score: float | None = None
        t2_score: float | None = None
        top_seg: str | None = None
        per_agg: dict[str, SegmentAggregation] = {}
        partially_scanned = False
        degraded = False
        mismatch = False
        hard_norm_signal = False
        obfuscation_notes: list[str] = []
        lang_tags: dict[str, LanguageTag] = {}
        t2_confirm: Tier2Confirmation | None = None
        tier2_ran = False
        normalized = ""
        flagged_excerpt: str | None = None

        if extracted.scanned:
            norm_res = normalize_with_offsets(
                extracted.text,
                depth=self.cfg.extract.max_decode_depth,
                max_decoded_chars=self.cfg.extract.max_decoded_chars,
            )
            normalized = norm_res.normalized_text
            mismatch = norm_res.mismatch
            hard_norm_signal = norm_res.hard_signal
            obfuscation_notes = norm_res.techniques

            segments = dict(extracted.sections)
            if mismatch and normalized.strip():
                segments["normalized"] = normalized
            if not segments and normalized.strip():
                segments["visible"] = normalized

            lang_tags = detect_segment_languages(segments)
            t0_res, top_t0_seg = self._run_tier0_over_segments(
                normalized=normalized,
                segments=segments,
                top_seg=None,
                t1_score=0.0,
            )
            scoring_segments = sanitize_segments_for_scoring(segments)
            t1_val, seg_top, per_agg, partially_scanned, degraded = await self._score_windows_with_inference(
                scoring_segments,
                priority=1,
            )
            t1_score = None if degraded else t1_val
            top_seg = seg_top if seg_top is not None else top_t0_seg

            top_agg = per_agg.get(top_seg or "") if top_seg else None
            scale_disagree = bool(top_agg and top_agg.scale_disagreement)

            if not degraded and Tier2Recheck.should_run(
                float(t1_score or 0.0),
                tier0_hit=bool(t0_res["hit"]),
                scale_disagreement=scale_disagree,
                mismatch=mismatch,
                min_score=self.cfg.detection.tier2_min_score,
            ):
                tier2_ran = True
                fallback_passage = (scoring_segments.get(top_seg or "") if top_seg else None) or sanitize_dpdp_placeholders_for_scoring(normalized or extracted.text)
                passage = self._collect_top_tier2_passage(
                    per_agg=per_agg,
                    top_seg=top_seg,
                    fallback_text=fallback_passage,
                )
                try:
                    t2_confirm = await self.tier2.confirm_with_inference(
                        passage=passage,
                        tier1_score=float(t1_score or 0.0),
                        source_segment=top_seg,
                        inference=self.inference,
                        priority=1,
                        timeout_s=self.cfg.detection.inference_timeout_s,
                    )
                    t2_score = t2_confirm.tier2_score
                except (InferenceUnavailable, asyncio.TimeoutError):
                    degraded = True
                    t2_confirm = None

            if t2_confirm is not None and t2_confirm.span_text:
                flagged_excerpt = t2_confirm.span_text[:200]
            elif mismatch or max(float(t1_score or 0.0), float(t2_score or 0.0)) >= 0.4:
                if top_agg and top_agg.top_window is not None:
                    win_text = _decode_window_text(self.classifier.tokenizer, top_agg.top_window)
                    if len(win_text) > 200:
                        flagged_excerpt = self.classifier.extract_flagged_excerpt(win_text) or win_text[:200]
                    else:
                        flagged_excerpt = win_text
                if not flagged_excerpt:
                    flagged_excerpt = self.classifier.extract_flagged_excerpt(normalized or extracted.text)

        segment_scores = {name: agg.aggregated_score for name, agg in per_agg.items()}
        decision = self.policy.evaluate(
            text=normalized,
            trust=TRUST["uploaded_file"],
            tier0=t0_res,
            tier1=t1_score,
            tier2=t2_score,
            extracted_sections=extracted.sections,
            mismatch=mismatch,
            hard_norm_signal=hard_norm_signal,
            scanned=extracted.scanned,
            partially_scanned=partially_scanned,
            degraded=degraded,
            ip=req.client_ip,
            kind="file",
            file_name=req.file.name,
            scan_failure_reason=extracted.reason,
            top_segment=top_seg,
            flagged_excerpt=flagged_excerpt,
            obfuscation_notes=obfuscation_notes,
            tier2_confirmation=t2_confirm,
            language_tags=lang_tags,
            segment_scores=segment_scores,
        )

        detail = self._build_tier1_detail(per_agg, lang_tags, None, t2_confirm)
        latency_ms = (time.perf_counter() - t_start) * 1000.0
        self._record_stats(
            verdict=decision["verdict"],
            partially_scanned=partially_scanned,
            degraded=degraded,
            t0_hit=bool(t0_res["hit"]),
            tier2_ran=tier2_ran,
            tier2_downgraded=bool(t2_confirm and t2_confirm.surface_unstable),
        )
        return DetectionScanResponse(
            request_id=req.request_id,
            verdict=decision["verdict"],
            action=decision["action"],
            reason=decision["reason"],
            score=decision["score"],
            trust=decision["trust"],
            mode=decision["mode"],
            scanned=extracted.scanned,
            partially_scanned=partially_scanned,
            degraded=degraded,
            flags=decision["flags"],
            tier0=Tier0(
                hit=bool(t0_res["hit"]),
                rules=list(t0_res["rules"]),
                matches=[Tier0Match(**m) for m in (t0_res.get("matches") or [])],
            ),
            tier1=round(t1_score, 4) if t1_score is not None else None,
            tier2=round(t2_score, 4) if t2_score is not None else None,
            tier1_detail=detail,
            signals=[Signal(**s) for s in decision["signals"]],
            findings=[DetectionFinding(**f) for f in (decision.get("findings") or [])],
            latency_ms=round(latency_ms, 2),
            bad_credit=decision["bad_credit"],
            bad_credit_delta=decision["bad_credit_delta"],
            audit_hash="",
        )

    @staticmethod
    def _build_tier1_detail(
        per_agg: Mapping[str, SegmentAggregation],
        lang_tags: Mapping[str, LanguageTag],
        short_stability: ShortPromptStability | None,
        t2_confirm: Tier2Confirmation | None,
    ) -> Tier1Detail:
        seg_rows: list[dict[str, Any]] = []
        for seg_name, agg in per_agg.items():
            row = agg.to_dict()
            lt = lang_tags.get(seg_name)
            row["language"] = lt.language if lt else "unknown"
            row["unscored_language"] = bool(lt.unscored) if lt else False
            seg_rows.append(row)

        if short_stability is not None:
            stable = not short_stability.surface_unstable
            variants = [
                {"name": "finer_window", "score": short_stability.finer_window_score, "surface": True},
                {"name": "lowercase", "score": short_stability.lowercase_score, "surface": True},
                {"name": "repeat_collapsed", "score": short_stability.repeat_collapsed_score, "surface": True},
                {"name": "punctuation_stripped", "score": short_stability.punctuation_stripped_score, "surface": True},
                {"name": "surface_normalized", "score": short_stability.surface_normalized_score, "surface": True},
                {"name": "neutral_wrapper", "score": short_stability.conversational_score, "surface": False},
            ]
        elif t2_confirm is not None:
            stable = t2_confirm.stable
            variants = list(t2_confirm.variants)
        else:
            stable = True
            variants = []

        return Tier1Detail(segments=seg_rows, stable=stable, variants=variants)

    def _record_stats(
        self,
        *,
        verdict: str,
        partially_scanned: bool,
        degraded: bool,
        t0_hit: bool,
        tier2_ran: bool,
        tier2_downgraded: bool,
    ) -> None:
        with self._stats_lock:
            self._stats["scans"] += 1
            if verdict == "BLOCK":
                self._stats["blocks"] += 1
            elif verdict == "FLAG":
                self._stats["flags"] += 1
            else:
                self._stats["allows"] += 1
            if partially_scanned:
                self._stats["partially_scanned"] += 1
            if degraded:
                self._stats["degraded"] += 1
            if t0_hit:
                self._stats["tier0_hits"] += 1
            if tier2_ran:
                self._stats["tier2_runs"] += 1
            if tier2_downgraded:
                self._stats["tier2_downgrades"] += 1

    def stats(self) -> dict[str, Any]:
        with self._stats_lock:
            snap = dict(self._stats)
        snap["history_cache_hits"] = self._history_cache.hits
        snap["history_cache_misses"] = self._history_cache.misses
        snap["inference"] = self.inference.stats()
        return snap
