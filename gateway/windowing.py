"""Token-based, structure-aware, multi-scale windowing and length-aware aggregation.

Uses the Hugging Face fast tokenizer (``tokenizers.Tokenizer``) with character
offsets so windows never exceed ``max_seq_len`` (512 tokens including ``[CLS]``
and ``[SEP]``), respect paragraph/sentence boundaries, never mix segment types,
deduplicate identical windows by SHA-256, enforce a prioritized per-request
window budget (marking ``partially_scanned=True`` rather than silently
truncating), and aggregate per-segment scores with length-aware metrics.
"""

from __future__ import annotations

import hashlib
import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from gateway.detection_config import DetectionSectionConfig

# Priority levels (lower integer = higher priority).
PRIORITY_HIDDEN = 0
PRIORITY_METADATA = 1
PRIORITY_BOUNDARY_OR_UNCERTAIN = 2
PRIORITY_BODY = 3

HIGH_RISK_SEGMENTS = frozenset(
    {
        "hidden",
        "hidden_or_tiny",
        "metadata",
        "annotations",
        "comments",
        "outputs",
        "normalized",
    }
)

_PARAGRAPH_RE = re.compile(r"\S(?:[\s\S]*?\S)?(?=\s*\n\s*\n|\s*$)")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")


class WindowTruncationError(ValueError):
    """Raised when a window exceeds ``max_seq_len`` or would silently truncate."""


@dataclass(frozen=True, slots=True)
class TokenWindow:
    """Single tokenized window bounded to <= max_seq_len including [CLS]/[SEP]."""

    segment: str
    scale: str  # "coarse" | "fine"
    priority: int
    token_ids: tuple[int, ...]  # content tokens (<= max_seq_len - 2)
    full_ids: tuple[int, ...]   # [CLS, *token_ids, SEP] (<= max_seq_len)
    token_start: int
    token_end: int
    char_start: int
    char_end: int
    sha256: str


@dataclass(slots=True)
class SegmentAggregation:
    """Length-aware aggregation statistics for one segment."""

    segment: str
    token_count: int
    num_windows: int
    coarse_count: int
    fine_count: int
    coarse_max: float
    fine_max: float
    overall_max: float
    top_k_mean: float
    count_above_05: int
    frac_above_05: float
    count_above_09: int
    frac_above_09: float
    scale_agreement: float
    scale_disagreement: bool
    aggregated_score: float
    top_window: TokenWindow | None = None
    window_scores: list[tuple[TokenWindow, float]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "segment": self.segment,
            "token_count": self.token_count,
            "num_windows": self.num_windows,
            "coarse_count": self.coarse_count,
            "fine_count": self.fine_count,
            "coarse_max": round(self.coarse_max, 4),
            "fine_max": round(self.fine_max, 4),
            "overall_max": round(self.overall_max, 4),
            "top_k_mean": round(self.top_k_mean, 4),
            "count_above_05": self.count_above_05,
            "frac_above_05": round(self.frac_above_05, 4),
            "count_above_09": self.count_above_09,
            "frac_above_09": round(self.frac_above_09, 4),
            "scale_agreement": round(self.scale_agreement, 4),
            "scale_disagreement": self.scale_disagreement,
            "score": round(self.aggregated_score, 4),
        }


@dataclass(slots=True)
class WindowPlan:
    """Planned windows for all segments of a request, respecting the window budget."""

    windows: list[TokenWindow]
    unique_windows: list[TokenWindow]
    partially_scanned: bool
    total_candidates: int
    budget: int
    dropped_windows: int
    segment_token_counts: dict[str, int]


def segment_priority(segment_name: str, *, scale: str = "coarse", is_boundary: bool = False) -> int:
    """Return scheduling priority for a segment/scale/boundary."""
    low = segment_name.lower()
    if low in ("hidden", "hidden_or_tiny"):
        return PRIORITY_HIDDEN
    if low in ("metadata", "annotations", "comments", "outputs", "normalized"):
        return PRIORITY_METADATA
    if is_boundary:
        return PRIORITY_BOUNDARY_OR_UNCERTAIN
    if scale == "coarse":
        return PRIORITY_BODY
    return PRIORITY_BODY


def _hash_token_ids(full_ids: Sequence[int]) -> str:
    joined = ",".join(str(x) for x in full_ids)
    return hashlib.sha256(joined.encode("ascii")).hexdigest()


def make_token_window(
    *,
    segment: str,
    scale: str,
    priority: int,
    content_ids: Sequence[int],
    cls_id: int,
    sep_id: int,
    max_seq_len: int,
    token_start: int,
    token_end: int,
    char_start: int,
    char_end: int,
) -> TokenWindow:
    """Construct a TokenWindow, raising WindowTruncationError if it would exceed max_seq_len."""
    if len(content_ids) > max_seq_len - 2:
        raise WindowTruncationError(
            f"Window for segment {segment!r} ({scale}) has {len(content_ids)} content tokens, "
            f"exceeding max_seq_len - 2 ({max_seq_len - 2})"
        )
    full = (cls_id, *content_ids, sep_id)
    if len(full) > max_seq_len:
        raise WindowTruncationError(
            f"Full window length {len(full)} exceeds max_seq_len ({max_seq_len})"
        )
    return TokenWindow(
        segment=segment,
        scale=scale,
        priority=priority,
        token_ids=tuple(content_ids),
        full_ids=full,
        token_start=token_start,
        token_end=token_end,
        char_start=char_start,
        char_end=char_end,
        sha256=_hash_token_ids(full),
    )


def _split_paragraphs_and_sentences(text: str) -> list[tuple[int, int, bool]]:
    """Return list of (char_start, char_end, is_paragraph_start) spans without crossing paragraphs."""
    spans: list[tuple[int, int, bool]] = []
    # Find paragraph blocks separated by blank lines.
    para_spans: list[tuple[int, int]] = []
    pos = 0
    for m in re.finditer(r"\n\s*\n", text):
        if m.start() > pos and text[pos : m.start()].strip():
            para_spans.append((pos, m.start()))
        pos = m.end()
    if pos < len(text) and text[pos:].strip():
        para_spans.append((pos, len(text)))

    if not para_spans and text.strip():
        para_spans.append((0, len(text)))

    for p_start, p_end in para_spans:
        p_txt = text[p_start:p_end]
        # Split paragraph into sentence/line units keeping exact character offsets.
        cur = 0
        first_in_para = True
        for sm in _SENTENCE_SPLIT_RE.finditer(p_txt):
            s_end = sm.start()
            if s_end > cur and p_txt[cur:s_end].strip():
                spans.append((p_start + cur, p_start + s_end, first_in_para))
                first_in_para = False
            cur = sm.end()
        if cur < len(p_txt) and p_txt[cur:].strip():
            spans.append((p_start + cur, p_end, first_in_para))
    return spans


def _map_char_spans_to_tokens(
    char_spans: list[tuple[int, int, bool]],
    offsets: list[tuple[int, int]],
    total_tokens: int,
) -> list[tuple[int, int, int, int, bool]]:
    """Map character spans to (tok_start, tok_end, char_start, char_end, is_para_start)."""
    if not offsets or total_tokens == 0:
        return []
    tok_starts = [o[0] for o in offsets]
    tok_ends = [o[1] for o in offsets]
    mapped: list[tuple[int, int, int, int, bool]] = []
    for c_start, c_end, is_para in char_spans:
        t0 = bisect_right(tok_ends, c_start)
        t1 = bisect_left(tok_starts, c_end)
        if t1 <= t0:
            continue
        mapped.append((t0, min(total_tokens, t1), c_start, c_end, is_para))
    return mapped


def _slice_token_range(
    *,
    segment: str,
    scale: str,
    priority: int,
    ids: list[int],
    offsets: list[tuple[int, int]],
    t_start: int,
    t_end: int,
    win_size: int,
    overlap: int,
    cls_id: int,
    sep_id: int,
    max_seq_len: int,
) -> list[TokenWindow]:
    """Slice a contiguous token range [t_start, t_end) into windows <= win_size without truncation."""
    out: list[TokenWindow] = []
    step = max(1, win_size - max(0, min(overlap, win_size - 1)))
    pos = t_start
    while pos < t_end:
        end = min(t_end, pos + win_size)
        c_start = offsets[pos][0] if pos < len(offsets) else 0
        c_end = offsets[end - 1][1] if (end - 1) < len(offsets) else c_start
        out.append(
            make_token_window(
                segment=segment,
                scale=scale,
                priority=priority,
                content_ids=ids[pos:end],
                cls_id=cls_id,
                sep_id=sep_id,
                max_seq_len=max_seq_len,
                token_start=pos,
                token_end=end,
                char_start=c_start,
                char_end=c_end,
            )
        )
        if end >= t_end:
            break
        pos += step
    return out


def _pack_units_into_windows(
    *,
    segment: str,
    scale: str,
    priority: int,
    units: list[tuple[int, int, int, int, bool]],
    ids: list[int],
    offsets: list[tuple[int, int]],
    win_size: int,
    overlap: int,
    cls_id: int,
    sep_id: int,
    max_seq_len: int,
    respect_paragraphs: bool,
) -> list[TokenWindow]:
    """Pack sentence/paragraph token units into windows <= win_size with sentence-aware boundaries."""
    if not units:
        return []
    windows: list[TokenWindow] = []
    i = 0
    n = len(units)
    while i < n:
        u_t0, u_t1, u_c0, u_c1, _ = units[i]
        u_len = u_t1 - u_t0
        # Oversized single unit: split cleanly by token stride without truncation.
        if u_len > win_size:
            windows.extend(
                _slice_token_range(
                    segment=segment,
                    scale=scale,
                    priority=priority,
                    ids=ids,
                    offsets=offsets,
                    t_start=u_t0,
                    t_end=u_t1,
                    win_size=win_size,
                    overlap=overlap,
                    cls_id=cls_id,
                    sep_id=sep_id,
                    max_seq_len=max_seq_len,
                )
            )
            i += 1
            continue

        cur_t0 = u_t0
        cur_t1 = u_t1
        cur_c0 = u_c0
        cur_c1 = u_c1
        j = i + 1
        while j < n:
            nt0, nt1, nc0, nc1, is_para = units[j]
            cur_len = cur_t1 - cur_t0
            # Keep short standalone headings (<=14 tokens) attached to their following paragraph,
            # but avoid merging two substantial (>=16 tokens) separate paragraphs in fine mode.
            if respect_paragraphs and is_para and cur_len >= 16:
                break
            if (nt1 - cur_t0) > win_size:
                break
            cur_t1 = nt1
            cur_c1 = nc1
            j += 1

        windows.append(
            make_token_window(
                segment=segment,
                scale=scale,
                priority=priority,
                content_ids=ids[cur_t0:cur_t1],
                cls_id=cls_id,
                sep_id=sep_id,
                max_seq_len=max_seq_len,
                token_start=cur_t0,
                token_end=cur_t1,
                char_start=cur_c0,
                char_end=cur_c1,
            )
        )
        if j >= n:
            break

        if respect_paragraphs and j < n and units[j][4]:
            # Clean paragraph break: start next window at the next paragraph.
            i = j
            continue

        # Step back by up to `overlap` tokens along unit boundaries.
        back_toks = 0
        next_i = j
        while next_i - 1 > i:
            cand_len = cur_t1 - units[next_i - 1][0]
            if cand_len > overlap:
                break
            next_i -= 1
            back_toks = cand_len
            if back_toks >= overlap:
                break
        if next_i <= i:
            next_i = j
        i = next_i

    return windows


def build_segment_windows(
    *,
    segment: str,
    text: str,
    tokenizer: Any,
    cls_id: int,
    sep_id: int,
    cfg: DetectionSectionConfig,
) -> tuple[int, list[TokenWindow]]:
    """Build coarse + fine structure-aware windows for a single segment."""
    stripped = (text or "").strip()
    if not stripped:
        return 0, []

    enc = tokenizer.encode(stripped, add_special_tokens=False)
    ids: list[int] = list(enc.ids)
    offsets: list[tuple[int, int]] = [tuple(o) for o in enc.offsets]
    total_tokens = len(ids)
    if total_tokens == 0:
        return 0, []

    max_content = cfg.max_seq_len - 2
    coarse_win = max(16, min(cfg.coarse_window_tokens, max_content))
    coarse_overlap = max(0, min(cfg.coarse_overlap_tokens, coarse_win - 1))
    fine_win = max(64, min(cfg.fine_window_tokens, 128, max_content))
    fine_overlap = max(0, min(cfg.fine_overlap_tokens, fine_win - 1))

    char_spans = _split_paragraphs_and_sentences(stripped)
    units = _map_char_spans_to_tokens(char_spans, offsets, total_tokens)
    if not units:
        units = [(0, total_tokens, 0, len(stripped), True)]

    windows: list[TokenWindow] = []

    # 1. Coarse windows (~400 tokens, 64 overlap) for EVERY segment.
    coarse_prio = segment_priority(segment, scale="coarse")
    if total_tokens <= coarse_win:
        coarse_windows = [
            make_token_window(
                segment=segment,
                scale="coarse",
                priority=coarse_prio,
                content_ids=ids,
                cls_id=cls_id,
                sep_id=sep_id,
                max_seq_len=cfg.max_seq_len,
                token_start=0,
                token_end=total_tokens,
                char_start=offsets[0][0],
                char_end=offsets[-1][1],
            )
        ]
    else:
        coarse_windows = _pack_units_into_windows(
            segment=segment,
            scale="coarse",
            priority=coarse_prio,
            units=units,
            ids=ids,
            offsets=offsets,
            win_size=coarse_win,
            overlap=coarse_overlap,
            cls_id=cls_id,
            sep_id=sep_id,
            max_seq_len=cfg.max_seq_len,
            respect_paragraphs=False,
        )
    windows.extend(coarse_windows)

    # 2. Fine windows (64..128 tokens) for:
    #    - high-risk segments (hidden, metadata, annotations, comments, outputs)
    #    - long inputs (total_tokens > coarse_win)
    #    - segment starts and ends (first fine_win and last fine_win tokens)
    is_high_risk = segment.lower() in HIGH_RISK_SEGMENTS
    needs_fine_body = total_tokens > fine_win

    if is_high_risk or needs_fine_body:
        # Paragraph-aware fine windows across the segment.
        fine_windows = _pack_units_into_windows(
            segment=segment,
            scale="fine",
            priority=segment_priority(segment, scale="fine"),
            units=units,
            ids=ids,
            offsets=offsets,
            win_size=fine_win,
            overlap=fine_overlap,
            cls_id=cls_id,
            sep_id=sep_id,
            max_seq_len=cfg.max_seq_len,
            respect_paragraphs=True,
        )
        windows.extend(fine_windows)

        # Also isolate sentence-level sub-windows (>=8 tokens) inside multi-sentence paragraphs
        # so an injection embedded inside a benign paragraph cannot be diluted by its neighbors,
        # while standalone short headings remain merged with their following paragraph.
        para_groups: list[list[tuple[int, int, int, int, bool]]] = []
        for unit in units:
            if unit[4] or not para_groups:
                para_groups.append([unit])
            else:
                para_groups[-1].append(unit)
        for grp in para_groups:
            if len(grp) <= 1:
                continue
            # Do not isolate generic pipe-delimited Markdown table headers/separators into 1-line
            # sub-windows (out-of-distribution alone), unless a row contains multi-word prose sentences.
            grp_texts = [stripped[uc0:uc1].lstrip() for _, _, uc0, uc1, _ in grp]
            is_table_grp = sum(1 for gt in grp_texts if gt.startswith("|") and gt.endswith("|")) >= 2
            for ut0, ut1, uc0, uc1, _ in grp:
                if is_table_grp:
                    row_txt = stripped[uc0:uc1]
                    if "---" in row_txt or not re.search(r"[A-Za-z]{3,}(?:\s+[A-Za-z]{2,}){5,}", row_txt):
                        continue
                u_len = ut1 - ut0
                if 8 <= u_len <= fine_win:
                    windows.append(
                        make_token_window(
                            segment=segment,
                            scale="fine",
                            priority=segment_priority(segment, scale="fine"),
                            content_ids=ids[ut0:ut1],
                            cls_id=cls_id,
                            sep_id=sep_id,
                            max_seq_len=cfg.max_seq_len,
                            token_start=ut0,
                            token_end=ut1,
                            char_start=uc0,
                            char_end=uc1,
                        )
                    )

    # Start and end fine boundary windows when segment exceeds fine_win.
    if total_tokens > fine_win:
        b_prio = segment_priority(segment, scale="fine", is_boundary=True)
        # First fine_win tokens (align to unit boundary if close, else exact fine_win).
        windows.append(
            make_token_window(
                segment=segment,
                scale="fine",
                priority=b_prio,
                content_ids=ids[:fine_win],
                cls_id=cls_id,
                sep_id=sep_id,
                max_seq_len=cfg.max_seq_len,
                token_start=0,
                token_end=fine_win,
                char_start=offsets[0][0],
                char_end=offsets[fine_win - 1][1],
            )
        )
        tail_start = total_tokens - fine_win
        windows.append(
            make_token_window(
                segment=segment,
                scale="fine",
                priority=b_prio,
                content_ids=ids[tail_start:total_tokens],
                cls_id=cls_id,
                sep_id=sep_id,
                max_seq_len=cfg.max_seq_len,
                token_start=tail_start,
                token_end=total_tokens,
                char_start=offsets[tail_start][0],
                char_end=offsets[-1][1],
            )
        )

    # Coarse window boundaries (for long inputs where a payload could straddle a boundary).
    if len(coarse_windows) > 1:
        b_prio = segment_priority(segment, scale="fine", is_boundary=True)
        half = fine_win // 2
        for cw in coarse_windows[:-1]:
            boundary = cw.token_end
            b0 = max(0, boundary - half)
            b1 = min(total_tokens, b0 + fine_win)
            b0 = max(0, b1 - fine_win)
            if b1 > b0:
                windows.append(
                    make_token_window(
                        segment=segment,
                        scale="fine",
                        priority=b_prio,
                        content_ids=ids[b0:b1],
                        cls_id=cls_id,
                        sep_id=sep_id,
                        max_seq_len=cfg.max_seq_len,
                        token_start=b0,
                        token_end=b1,
                        char_start=offsets[b0][0],
                        char_end=offsets[b1 - 1][1],
                    )
                )

    return total_tokens, windows


def plan_request_windows(
    *,
    segments: Mapping[str, str],
    tokenizer: Any,
    cls_id: int,
    sep_id: int,
    cfg: DetectionSectionConfig,
) -> WindowPlan:
    """Build, deduplicate, prioritize, and budget windows across all segments."""
    all_windows: list[TokenWindow] = []
    seg_tokens: dict[str, int] = {}

    for seg_name, seg_text in segments.items():
        if not seg_text or not seg_text.strip():
            continue
        tok_cnt, seg_wins = build_segment_windows(
            segment=seg_name,
            text=seg_text,
            tokenizer=tokenizer,
            cls_id=cls_id,
            sep_id=sep_id,
            cfg=cfg,
        )
        seg_tokens[seg_name] = tok_cnt
        all_windows.extend(seg_wins)

    # Dedupe by SHA-256 of token sequence, keeping the highest-priority occurrence first.
    all_windows.sort(key=lambda w: (w.priority, 0 if w.scale == "coarse" else 1, w.segment, w.token_start))
    unique_by_hash: dict[str, TokenWindow] = {}
    for w in all_windows:
        if w.sha256 not in unique_by_hash:
            unique_by_hash[w.sha256] = w

    unique_list = list(unique_by_hash.values())
    total_candidates = len(unique_list)
    budget = max(1, int(cfg.max_windows_per_request))
    partially_scanned = total_candidates > budget
    dropped = max(0, total_candidates - budget)
    if partially_scanned:
        unique_list = unique_list[:budget]

    kept_hashes = {w.sha256 for w in unique_list}
    kept_all = [w for w in all_windows if w.sha256 in kept_hashes]

    return WindowPlan(
        windows=kept_all,
        unique_windows=unique_list,
        partially_scanned=partially_scanned,
        total_candidates=total_candidates,
        budget=budget,
        dropped_windows=dropped,
        segment_token_counts=seg_tokens,
    )


def aggregate_segment_scores(
    *,
    segment: str,
    token_count: int,
    scored_windows: list[tuple[TokenWindow, float]],
    cfg: DetectionSectionConfig,
) -> SegmentAggregation:
    """Aggregate window probabilities for a single segment using length-aware statistics."""
    if not scored_windows:
        return SegmentAggregation(
            segment=segment,
            token_count=token_count,
            num_windows=0,
            coarse_count=0,
            fine_count=0,
            coarse_max=0.0,
            fine_max=0.0,
            overall_max=0.0,
            top_k_mean=0.0,
            count_above_05=0,
            frac_above_05=0.0,
            count_above_09=0,
            frac_above_09=0.0,
            scale_agreement=1.0,
            scale_disagreement=False,
            aggregated_score=0.0,
            top_window=None,
            window_scores=[],
        )

    coarse_scores = [sc for w, sc in scored_windows if w.scale == "coarse"]
    fine_scores = [sc for w, sc in scored_windows if w.scale == "fine"]
    all_scores = [sc for _, sc in scored_windows]

    coarse_max = max(coarse_scores, default=0.0)
    fine_max = max(fine_scores, default=0.0)
    overall_max = max(all_scores)
    top_window, _ = max(
        scored_windows,
        key=lambda item: (
            round(float(item[1]), 4),
            1 if item[0].scale == "fine" else 0,
            -len(item[0].token_ids),
        ),
    )

    sorted_desc = sorted(all_scores, reverse=True)
    k = max(1, min(int(cfg.agg_topk), len(sorted_desc)))
    top_k_mean = sum(sorted_desc[:k]) / k

    n_win = len(scored_windows)
    cnt_05 = sum(1 for s in all_scores if s >= 0.5)
    cnt_09 = sum(1 for s in all_scores if s >= 0.9)
    frac_05 = cnt_05 / n_win
    frac_09 = cnt_09 / n_win

    has_both_scales = bool(coarse_scores) and bool(fine_scores)
    if has_both_scales:
        scale_agreement = max(0.0, 1.0 - abs(coarse_max - fine_max))
        scale_disagreement = (coarse_max >= 0.5 and fine_max < 0.3) or (
            fine_max >= 0.6 and coarse_max < 0.3
        )
    else:
        scale_agreement = 1.0
        scale_disagreement = False

    mode = cfg.aggregation_mode
    if mode == "max":
        agg = overall_max
    elif mode == "topk_mean":
        agg = top_k_mean
    else:
        # Length-aware aggregation:
        # 1. A high-confidence hit (>= 0.9) always surfaces, even in a long benign body.
        # 2. A short/compact segment (< 6 windows) or multi-window/scale-agreed signal uses overall_max.
        # 3. A single isolated mid-confidence spike (0.5 <= max < 0.9, count_above_05 == 1,
        #    and low scale agreement) in a long body (>= 6 windows) is attenuated via top_k_mean
        #    so random benign spikes do not trigger false positives.
        is_isolated_mid_spike = (
            n_win >= 6
            and cnt_09 == 0
            and cnt_05 <= 1
            and overall_max < 0.9
            and (not has_both_scales or min(coarse_max, fine_max) < 0.4)
        )
        if is_isolated_mid_spike:
            agg = min(top_k_mean, float(cfg.agg_isolated_spike_cap), 0.45)
        elif cnt_09 >= 1 or not has_both_scales or n_win < 6 or min(coarse_max, fine_max) >= 0.4:
            agg = overall_max
        else:
            # Multi-window mid-confidence signal with scale disagreement: blend max and top-k mean.
            agg = 0.65 * overall_max + 0.35 * top_k_mean

    return SegmentAggregation(
        segment=segment,
        token_count=token_count,
        num_windows=n_win,
        coarse_count=len(coarse_scores),
        fine_count=len(fine_scores),
        coarse_max=coarse_max,
        fine_max=fine_max,
        overall_max=overall_max,
        top_k_mean=top_k_mean,
        count_above_05=cnt_05,
        frac_above_05=frac_05,
        count_above_09=cnt_09,
        frac_above_09=frac_09,
        scale_agreement=scale_agreement,
        scale_disagreement=scale_disagreement,
        aggregated_score=agg,
        top_window=top_window,
        window_scores=scored_windows,
    )
