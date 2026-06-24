# 🍎 Apple Intelligence Report Parser

**Tool by Bhargav Rathod (malwr4n6)**

An open-source forensic parser for Apple Intelligence Report JSON files. Extracts AI interaction data from iOS, iPadOS, and macOS devices and produces clean, human-readable output suitable for digital forensic analysis.

Note: This only works for Apple Intelligence with ChatGPT conversations
---

## 📋 Table of Contents

- [Features](#-features)
- [Prerequisites](#-prerequisites)
- [Installation](#-installation)
- [Usage](#-usage)
- [Input Format](#-input-format)
- [Output Files](#-output-files)
- [Output Columns](#-output-columns)
- [Platform Detection](#-platform-detection)
- [HTML Features](#-html-features)
- [Screenshots](#-screenshots)
- [How It Works](#-how-it-works)
- [Supported Use Cases](#-supported-use-cases)
- [License](#-license)

---

## ✨ Features

- **Parses Apple Intelligence Report JSON** files exported from iOS/iPadOS/macOS devices
- **Extracts critical forensic context** automatically:
  - **User Trigger** — What action the user performed (Summarize, Compose, List, Key Points, Knowledge, Visual Intelligence, Image Generation, etc.)
  - **Source Application** — Which app initiated the AI request (Siri, Writing Tools, Photos, Safari, Mail, etc.)
  - **Request** — The user's prompt or input text
  - **Response** — The exact AI-generated output text
- **Dual timestamps** — Both UTC and local time for every record
- **Platform detection** — Automatically identifies if the report came from iOS/iPadOS or macOS
- **Three output formats** — CSV, TXT, and interactive HTML
- **Interactive HTML report** with:
  - Per-column filters (text search, datetime picker, dropdowns)
  - Sortable columns
  - Row selection with copy-to-clipboard
  - Color-coded trigger badges
  - Full text display (no truncation)
- **Parses both sections** of the report:
  - `modelRequests` — Direct AI model interactions
  - `privateCloudComputeRequests` — Apple Private Cloud Compute (PCC) requests
- **Zero external dependencies** — Uses only Python standard library

---

## 📦 Prerequisites

| Requirement | Version | Notes |
|---|---|---|
| **Python** | 3.7+ | Standard CPython distribution |

### Dependencies

**None!** This tool uses only Python standard library modules:

- `json` — JSON parsing
- `csv` — CSV output
- `re` — Regular expressions for prompt extraction
- `os`, `sys` — File system operations
- `html` — HTML escaping
- `datetime` — Timestamp conversion
- `collections` — Statistics counters

No `pip install` required.

---

## 🚀 Installation

### Option 1: Clone the repository

```bash
git clone https://github.com/malwr4n6/apple-intelligence-parser.git
cd apple-intelligence-parser
```

### Option 2: Download the script directly

```bash
curl -O https://raw.githubusercontent.com/malwr4n6/apple-intelligence-parser/main/parse_apple_intelligence.py
```

### Option 3: Copy the single file

Simply copy `parse_apple_intelligence.py` to your working directory. That's it — no installation needed.

---

## 🔧 Usage

### Basic usage (default input file)

Place your Apple Intelligence Report JSON file in the same directory as the script, named `Apple_Intelligence_Report8March.json`, then run:

```bash
python3 parse_apple_intelligence.py
```

### Specify a custom input file

```bash
python3 parse_apple_intelligence.py /path/to/your/report.json
```

### Examples

```bash
# Parse a report from a specific case
python3 parse_apple_intelligence.py ~/Cases/Case001/apple_intelligence_report.json

# Parse with full path
python3 parse_apple_intelligence.py /Volumes/Evidence/AI_Report.json
```
