# MINEARENA PS-02 — DPDP-Ready Privacy Gateway (Milestones 1 & 2)

## 1. Project Overview

The **DPDP-Ready Privacy Gateway** is a local-first privacy layer designed to detect sensitive Indian and standard Personal Identifiable Information (PII) in enterprise documents before any text is sent to external Large Language Models (LLMs).

**Implemented Scope:**
- **Milestone 1 (Presidio + Indian Recognizers):**
  - Local FastAPI backend infrastructure.
  - Microsoft Presidio Analyzer powered by local spaCy (`en_core_web_sm`).
  - Custom India-specific recognizers: **AADHAAR**, **PAN**, **GSTIN**, **VOTER_ID**, and **PASSPORT**.
  - Standard PII detection: **EMAIL**, **PHONE**, **CREDIT_CARD**, **IP_ADDRESS**, **URL**, and **IBAN**.
- **Milestone 2 (Local NER using GLiNER + Entity Merging):**
  - Local CPU-compatible **GLiNER** Named Entity Recognition (`urchade/gliner_small-v2.1`) for unstructured **PERSON**, **ADDRESS**, and **LOCATION** entities.
  - Unified **Presidio + GLiNER** pipeline with canonical entity normalization and deterministic overlap/duplicate resolution (`EntityMerger`).
  - Extended `/health` and `/api/detect` endpoints reporting per-engine status and entity `source`.
- **Milestone 3 (Secure Tokenization & Fernet-Encrypted Vault):**
  - Request-scoped typed placeholder generation (`<PERSON_1>`, `<PAN_1>`, `<AADHAAR_1>`, etc.) with intra-request deduplication.
  - Fernet symmetric encryption (`cryptography.fernet.Fernet`) of serialized placeholder-to-original mappings using a persistent `TOKEN_VAULT_KEY`.
  - Request-isolated, TTL-expiring in-memory vault (`InMemoryTokenVault`) storing **ciphertext only**.
  - `POST /api/tokenize` endpoint with outbound zero-leakage validation.
- **Milestone 4 (External Gemini LLM Integration):**
  - Official `google-genai` SDK wrapper (`GeminiClient`) configured via `GEMINI_API_KEY` and `GEMINI_MODEL` (default `gemini-3.8-flash`).
  - `POST /api/generate` pipeline forwarding **only** sanitized text to Gemini and capturing exact outbound payload records (`OutboundAuditStore`).
  - Strict failure isolation: no silent model switching, no local fallback yet (Milestone 5), and no response reinsertion yet (Milestone 6).
- **Zero External APIs & Zero PII Logging:** All NLP and NER inference runs 100% locally. No raw input text or detected PII is ever written to logs.

> **Important Note on Verification:** Format matching and structural/checksum checks (such as Aadhaar Verhoeff or GSTIN check-digit validation) only indicate syntactic or structural conformance. They **do not** verify whether an identifier is officially issued or active in any government database.

---

## 2. Combined Presidio + GLiNER Architecture

```text
Input Text
   │
   ├──► PresidioDetectionEngine (spaCy en_core_web_sm + Custom Indian Regex/Checksums)
   │       └─► AADHAAR, PAN, GSTIN, VOTER_ID, PASSPORT, EMAIL, PHONE, CREDIT_CARD
   │
   ├──► GLiNERDetectionEngine (urchade/gliner_small-v2.1 on local CPU)
   │       └─► PERSON, ADDRESS, LOCATION
   │
   ▼
EntityMerger (Canonical Normalization + Priority-Based Overlap Resolution)
   │
   ▼
Unified JSON Response (exact start/end offsets, confidence, source)
```

- Both engines are loaded **once** during FastAPI `lifespan` startup and reused across all requests.
- Long documents (>1,200 characters) are automatically chunked with whitespace-aligned overlap in `GLiNERDetectionEngine` and mapped back to exact original character offsets.

---

## 3. GLiNER Model Details & Limitations

- **Selected Model Identifier:** `urchade/gliner_small-v2.1`
- **Approximate Local Cache Size:** ~582 MB (includes `gliner_small-v2.1` weights and `microsoft/deberta-v3-small` tokenizer)
- **Execution Mode:** Local CPU (`torch.no_grad()`, `model.eval()`), ~75–90 ms per sentence on CPU after warmup.
- **Language & Code-Mixed Limitations:**
  - `urchade/gliner_small-v2.1` is trained primarily on English text.
  - **English & Indian English:** Accurately detects Indian names (e.g., `Rahul Sharma`) and Indian cities/streets (e.g., `Bengaluru`, `PB Road`, `Davangere`, `Karnataka`).
  - **Kannada-English Code-Mixed Text:** Detects known person/city names (e.g., `Rahul Sharma`, `Davangere`), but transliterated Kannada grammatical tokens (e.g., `avaru`, `alli iddini`, `alli vasistiddare`) can trigger false-positive spans or attach to adjacent place names. Full native Kannada script/code-mixed NER is not claimed; the modular `GLiNERDetectionEngine` allows swapping in a multilingual/fine-tuned model (e.g., `urchade/gliner_multi-v2.1`) via `GLINER_MODEL` in `.env` without changing the API.

---

## 4. Technology Stack

- **Python**: 3.12 (3.11+ compatible)
- **Web Framework**: FastAPI + Uvicorn
- **Structured PII Engine**: Microsoft Presidio Analyzer (`presidio-analyzer`) + spaCy (`en_core_web_sm`)
- **Local NER Engine**: GLiNER (`gliner`) + PyTorch CPU (`torch`) + `transformers` + `protobuf`
- **Validation & Schemas**: Pydantic + Python `re`
- **Testing**: Pytest + HTTPX

---

## 5. Folder Structure

```text
privacy-gateway/
├── backend/
│   ├── main.py
│   ├── config.py
│   ├── pytest.ini
│   ├── requirements.txt
│   ├── detection/
│   │   ├── __init__.py
│   │   ├── presidio_engine.py
│   │   ├── gliner_engine.py
│   │   ├── entity_merger.py
│   │   ├── india_recognizers.py
│   │   ├── custom_recognizers.py
│   │   └── entity_mapper.py
│   ├── schemas/
│   │   ├── __init__.py
│   │   └── detection_schema.py
│   ├── utils/
│   │   ├── __init__.py
│   │   └── validators.py
│   ├── tests/
│   │   ├── __init__.py
│   │   ├── conftest.py
│   │   ├── test_pan.py
│   │   ├── test_aadhaar.py
│   │   ├── test_gstin.py
│   │   ├── test_voter_id.py
│   │   ├── test_passport.py
│   │   ├── test_entity_merger.py
│   │   ├── test_gliner.py
│   │   └── test_api.py
│   └── logs/
├── .env.example
├── .gitignore
└── README.md
```

---

## 6. Setup & Installation (Windows PowerShell)

### 6.1 Create Virtual Environment & Install Dependencies

```powershell
cd C:\Users\prajw\.gemini\antigravity\scratch\privacy-gateway\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 6.2 Download Local spaCy Model

```powershell
python -m spacy download en_core_web_sm
```

### 6.3 Pre-Download Local GLiNER Model (One-Time)

```powershell
python -c "from gliner import GLiNER; GLiNER.from_pretrained('urchade/gliner_small-v2.1')"
```

Once cached, you can optionally set `GLINER_LOCAL_FILES_ONLY=true` in `.env` for strict offline CPU execution.

### 6.4 Generate Persistent `TOKEN_VAULT_KEY` (Required for Milestone 3)

Generate a Fernet encryption key and add it to `privacy-gateway\.env` (never commit `.env`):

```powershell
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Add the generated key to `.env`:

```ini
TOKEN_VAULT_KEY=<generated-key>
TOKEN_VAULT_TTL_SECONDS=900
GEMINI_API_KEY=<your-gemini-api-key>
GEMINI_MODEL=gemini-3.8-flash
GEMINI_TIMEOUT_SECONDS=30
```

---

## 7. Starting the FastAPI Server

From `privacy-gateway\backend`:

```powershell
.\.venv\Scripts\Activate.ps1
uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

Interactive Swagger documentation is available at `http://127.0.0.1:8000/docs`.

---

## 8. API Usage Examples

### `GET /health`

```powershell
Invoke-RestMethod -Uri http://127.0.0.1:8000/health -Method Get
```

### `POST /api/detect`

```powershell
$body = @{ text = "My name is Rahul Sharma. I live in Bengaluru. My PAN is ABCDE1234F." } | ConvertTo-Json
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/detect -Method Post -ContentType "application/json" -Body $body
```

Example response:

```json
{
  "success": true,
  "total_entities": 3,
  "entities": [
    {
      "entity_type": "PERSON",
      "text": "Rahul Sharma",
      "value": "Rahul Sharma",
      "start": 11,
      "end": 23,
      "confidence": 0.9819,
      "source": "GLiNER",
      "validation_note": null
    },
    {
      "entity_type": "LOCATION",
      "text": "Bengaluru",
      "value": "Bengaluru",
      "start": 35,
      "end": 44,
      "confidence": 0.9101,
      "source": "GLiNER",
      "validation_note": null
    },
    {
      "entity_type": "PAN",
      "text": "ABCDE1234F",
      "value": "ABCDE1234F",
      "start": 56,
      "end": 66,
      "confidence": 0.8,
      "source": "Presidio",
      "validation_note": "format_match_only"
    }
  ],
  "detection_engines": {
    "presidio": "active",
    "gliner": "active"
  }
}
```

### `POST /api/tokenize`

```powershell
$body = @{ text = "My name is Rahul Sharma. My PAN is ABCDE1234F." } | ConvertTo-Json
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/tokenize -Method Post -ContentType "application/json" -Body $body
```

Example response:

```json
{
  "success": true,
  "request_id": "generated-uuid",
  "sanitized_text": "My name is <PERSON_1>. My PAN is <PAN_1>.",
  "total_entities": 2,
  "entity_counts": {
    "PERSON": 1,
    "PAN": 1
  },
  "tokenization_status": "completed"
}
```

### `POST /api/generate`

```powershell
$body = @{ text = "My name is Rahul Sharma. My PAN is ABCDE1234F. Help me understand loan eligibility." } | ConvertTo-Json
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/generate -Method Post -ContentType "application/json" -Body $body
```

Example response:

```json
{
  "success": true,
  "request_id": "generated-uuid",
  "model": "gemini-3.8-flash",
  "sanitized_prompt": "My name is <PERSON_1>. My PAN is <PAN_1>. Help me understand loan eligibility.",
  "gemini_response": "Loan eligibility generally depends on income, credit history, and repayment capacity.",
  "privacy_status": "sanitized",
  "llm_status": "completed"
}
```

---

## 9. Running Automated Tests

From `privacy-gateway\backend`:

```powershell
$env:GLINER_LOCAL_FILES_ONLY = "true"
pytest -v --durations=0
```

To run only lightweight unit tests (no model download):

```powershell
pytest -v tests/test_entity_merger.py
```

---

## 10. Known Limitations & Remaining Roadmap

- **Temporary In-Memory Vault & Outbound Audit Store:** Both `InMemoryTokenVault` (Milestone 3) and `OutboundAuditStore` (Milestone 4) are temporary and in-memory only; persistent SQLite audit logging belongs to **Milestone 7**.
- **No Local Fallback or Response Reinsertion yet:** Scheduled for **Milestone 5** (local SLM fallback) and **Milestone 6** (response reinsertion).
- **Code-Mixed NER:** `urchade/gliner_small-v2.1` is English-trained and has reduced precision on transliterated Kannada words.
- **Format vs. Identity Verification:** Regex/checksum checks do not verify government issuance.
