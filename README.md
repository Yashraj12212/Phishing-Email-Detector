# PhishLens — 100% Offline Phishing Email Screenshot Detector

A local-first web application that analyzes email screenshots for phishing indicators with **zero external API calls**. Everything runs locally on `localhost` and processes uploaded screenshots purely in RAM—nothing is ever saved to disk.

## Key Features

* **100% Local & Offline:** Runs PaddleOCR (via `RapidOCR` + ONNX Runtime) and a locally cached DistilBERT phishing classifier with no internet connection required after initial setup.
* **3-Stage Hybrid Detection Pipeline:** Combines semantic NLP classification with deterministic security heuristics—typosquatting detection, raw IP link checks, suspicious TLD matching, and urgency/credential-harvesting cues.
* **False-Positive Mitigation:** Applies no-link dampening and trusted-domain exact-match discounts so legitimate transactional emails (such as booking refunds or OTPs) are not falsely flagged.
* **Privacy by Design:** Screenshots are decoded and analyzed entirely in memory (`bytes`) with zero filesystem persistence or database logging.
* **Frictionless Interface:** Supports click-to-upload, drag-and-drop, and `Ctrl+V` clipboard pasting directly in the browser.

## Architecture

```text
Browser (Click / Drag-and-Drop / Ctrl+V)
        │
        ▼
FastAPI Backend (In-Memory Processing)
        │
        ├── Stage 1: RapidOCR (ONNX Runtime) ──► Text Extraction
        ├── Stage 2A: DistilBERT Classifier  ──► Semantic Phishing Score
        ├── Stage 2B: Offline Heuristics     ──► Typosquatting, Suspicious TLDs, Raw IPs, Urgency Cues
        └── Stage 3: Weighted Fusion Engine  ──► Risk Score (0–100), Verdict & Red Flags
```

### Scoring & Verdict Logic

1. **Weighted Fusion:** `60% DistilBERT ML Confidence + 40% Deterministic Heuristics`.
2. **Severity Floor:** High-confidence heuristic hits (e.g., typosquatted domains or raw IP URLs with heuristic score `>= 40`) enforce a minimum risk score of `65`.
3. **False-Positive Dampening:** Emails with `0` heuristic red flags and `0` extracted URLs have their ML-only score dampened by 50%, with an additional `-20` discount for exact matches against trusted protected domains.
4. **Verdict Thresholds:**
   * `70 – 100`: **High Risk**
   * `35 – 69`: **Suspicious**
   * `0 – 34`: **Safe**

## Tech Stack

* **Backend:** Python, FastAPI, Uvicorn
* **OCR Engine:** RapidOCR (`onnxruntime`), Pillow, NumPy
* **ML Classifier:** `cybersectony/phishing-email-detection-distilbert_v2.4.1` (Hugging Face Transformers + PyTorch)
* **Heuristics:** Regex entity/domain extraction + `rapidfuzz` Levenshtein similarity
* **Frontend:** HTML, CSS, Vanilla JavaScript
* **Testing:** `pytest`

## Project Structure

```text
Phishing-Email-Detector/
├── backend/
│   ├── analyzer.py      # Hybrid OCR, DistilBERT, and heuristics engine
│   ├── main.py          # FastAPI API endpoint & static frontend mount
│   └── test_setup.py    # One-time local model download & verification script
├── frontend/
│   ├── index.html       # Screenshot upload UI & risk breakdown dashboard
│   ├── style.css        # Styling
│   └── app.js           # Upload, drag-and-drop, Ctrl+V paste, and Fetch API logic
├── tests/
│   └── test_analyzer.py # Unit tests for entity extraction, domain parsing, and heuristics
└── requirements.txt
```

## Setup & Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/Yashraj12212/Phishing-Email-Detector.git
   cd Phishing-Email-Detector
   ```

2. **Create and activate a virtual environment:**
   ```bash
   python -m venv .venv
   # Windows (PowerShell):
   .venv\Scripts\activate
   # macOS / Linux:
   source .venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Download and cache the local models (one-time setup, requires internet):**
   ```bash
   python backend/test_setup.py
   ```

5. **Run the application (works 100% offline after step 4):**
   ```bash
   cd backend
   uvicorn main:app --reload
   ```

6. Open `http://127.0.0.1:8000` in your browser, upload or `Ctrl+V` paste an email screenshot, and click **Analyze Screenshot**.

## Running Unit Tests

The test suite bypasses model loading to run isolated heuristic and entity-extraction checks in under a second. From the project root:

```bash
pytest -v
```
