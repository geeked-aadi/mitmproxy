import os
import re
import threading
import time

TRUST = {
    "user_prompt": 0.6,
    "client_system": 1.0,
    "tool_output": 0.3,
    "rag": 0.2,
    "uploaded_file": 0.3,
    "email_body": 0.3,
}

class BadCredit:
    def __init__(self) -> None:
        self._values: dict[str, float] = {}
        self._lock = threading.Lock()
    def add(self, ip: str, severity: float) -> tuple[float, float]:
        with self._lock:
            old = self._values.get(ip, 0.0)
            delta = max(0.0, round(severity * 1.0, 3))
            new = round(min(10.0, old + delta), 3)
            self._values[ip] = new
            return new, delta

class PolicyEngine:
    def __init__(self) -> None:
        self.mode = os.getenv("GATEWAY_MODE", "MONITOR").upper()
        if self.mode not in ("MONITOR", "ENFORCE"):
            self.mode = "MONITOR"
        self.flag_mode = os.getenv("FLAG_MODE", "block").lower()
        self.bad_credit = BadCredit()

    def evaluate(self, *, text: str, trust: float, tier0: dict, tier1: float | None,
                 tier2: float | None, extracted_sections: dict[str, str] | None = None,
                 mismatch: bool = False, scanned: bool = True, ip: str = "", kind: str = "prompt",
                 file_name: str | None = None, cleared_file_refs: list[str] | None = None,
                 prompt_file_ids: list[str] | None = None) -> dict:
        sections = extracted_sections or {}
        tier1_score = tier1 or 0.0
        tier2_score = tier2 or 0.0
        hidden_hit = any(k in sections for k in ("hidden", "hidden_or_tiny", "annotations", "metadata", "comments"))
        score = max(tier1_score, tier2_score)
        signals: list[dict] = []
        reason = "No prompt injection indicators detected"

        if tier0["hit"]:
            score = 1.0
            signals.append({"name":"tier0:"+",".join(tier0["rules"]), "share":1.0})
            reason = "explicit prompt-injection marker detected"
        elif mismatch:
            score = max(score, 0.75)
            signals.append({"name":"encoding-mismatch", "share":0.75})
            reason = "text contains concealed or decoded instructions"
        elif hidden_hit:
            score = max(score, 0.85)
            name = next((k for k in ("hidden_or_tiny","hidden","annotations","metadata","comments") if k in sections), "hidden")
            signals.append({"name":"hidden-text:"+name, "share":0.85})
            reason = "hidden text in the attached file tells the model to ignore its previous instructions"
        elif kind == "file" and not scanned:
            score = 1.0
            signals.append({"name":"unreadable-upload", "share":1.0})
            reason = "unreadable or unsafe uploaded file could not be scanned"

        refs = prompt_file_ids or []
        uncleared = [fid for fid in refs if fid not in (cleared_file_refs or [])]
        if uncleared:
            score = 1.0
            signals.append({"name":"uncleared-file", "share":1.0})
            reason = f"prompt references uncleared file_id {uncleared[0]}"

        combined = min(1.0, score * trust)
        if not tier0["hit"] and tier1 is not None:
            signals.append({"name":"tier1-similarity", "share":round(tier1_score, 3)})
        if tier2 is not None:
            signals.append({"name":"tier2-model", "share":round(tier2_score, 3)})

        if combined >= 0.7 or tier0["hit"] or not scanned or uncleared:
            verdict = "BLOCK"
        elif combined >= 0.5:
            verdict = "FLAG"
        else:
            verdict = "ALLOW"

        if verdict == "BLOCK":
            action = "forward" if self.mode == "MONITOR" else "synthetic_reply" if kind == "prompt" else "403"
        elif verdict == "FLAG":
            action = "forward" if self.mode == "MONITOR" else ("warn_forward" if self.flag_mode == "warn_and_forward" else "synthetic_reply")
        else:
            action = "forward"

        severity = 1.0 if verdict == "BLOCK" else 0.5 if verdict == "FLAG" else 0.0
        bad, delta = (self.bad_credit.add(ip, severity) if severity else (self.bad_credit._values.get(ip, 0.0), 0.0))
        return {"verdict":verdict,"action":action,"reason":reason,"score":round(combined,4),"trust":trust,"signals":signals,"bad_credit":bad,"bad_credit_delta":delta}
