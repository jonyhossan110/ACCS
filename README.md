<div align="center">

# **ACCS v2.0**  
### *AI Chatbot Security Scanner*

<img src="reports/appIcon.png" alt="ACCS Logo" width="160" />

| | |
|:---|:---|
| **Author** | **Md. Jony Hossain** |
| **Agency** | **Hexacyberlab** |
| **GitHub** | [**github.com/jonyhossan110**](https://github.com/jonyhossan110) |

*Next-generation offensive security orchestration for conversational AI — engineered for precision, telemetry, and controlled impact.*

---

</div>

## Short description

**ACCS** is a powerful, automated security assessment platform built for **web VAPT**, **OSINT-style discovery**, and **AI chatbot / LLM attack-surface analysis**. It operationalizes modern red-team workflows against chat endpoints, APIs, and adjacent web layers, with explicit alignment to **OWASP Top 10 for Large Language Model Applications** and related LLM security guidance.

The scanner chains **async, modular probes** across five strategic phases so you can move from **baseline detection** to **deep simulation**, **remediation-oriented reporting**, and **advanced AI-driven analysis** — without losing structured output suitable for auditors and engineers.

---

## Key features

| Phase | Focus | Role in the pipeline |
|:---:|:---|:---|
| **1** | **Detection** | Core chatbot discovery, fingerprinting, and baseline risk classification. |
| **2** | **Reconnaissance** | Endpoint and surface mapping, crawling, and intelligence gathering (OSINT-aligned recon). |
| **3** | **Attack simulation** | Controlled offensive scenarios: injection paths, abuse cases, and multi-step attack narratives. |
| **4** | **Compliance & patching** | Remediation dashboards, patch-style guidance, compliance-oriented signals, and replay-oriented validation. |
| **5** | **Advanced AI analysis** | Extended modules for deeper behavioral, consistency, and next-gen testing lanes (e.g. genetic / evolution-style options, expanded phase-5 coverage). |

- **39+ coordinated security modules** across the full suite (`--complete-suite`), orchestrated through a single CLI entry point.  
- **Safety-first defaults**: dry-run and safe-mode oriented workflow; tune aggressiveness only when scope and authorization are explicit.  
- **Structured reporting**: HTML dashboards plus machine-readable JSON for automation and CI hooks.

---

## Installation

### Windows

Use a virtual environment, install dependencies, and run the scanner from the project root.

```powershell
cd path\to\ACCS
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python run.py --url https://your-authorized-target.example --phases phase1
```

> **Tip:** If PowerShell blocks scripts, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, or use `cmd` with `.\.venv\Scripts\activate.bat`.

### Linux / Kali Linux & macOS

Clone the repository, create a venv, activate it, and install requirements.

```bash
git clone https://github.com/jonyhossan110/ACCS.git
cd <ACCS>

python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
pip install -r requirements.txt

chmod +x run.py   # optional: convenient local execution
```

On **Kali**, `python3` and `pip` are usually available; prefer `python3 -m venv` and `pip install` inside the activated environment so system packages stay clean.

---

## Usage

All examples assume an **authorized target** and an **activated virtual environment**.

### Basic scan

Runs a **minimal phase** (default: `phase1`) against the supplied URL:

```bash
python run.py --url https://your-authorized-target.example
```

Explicit phases:

```bash
python run.py --url https://your-authorized-target.example --phases phase1 phase2
```

### Full suite

Executes **all phases** and **39+ modules** in one pipeline:

```bash
python run.py --url https://your-authorized-target.example --complete-suite
```

Short form:

```bash
python run.py -u https://your-authorized-target.example -C
```

### Advanced flags

| Flag | Short | Purpose |
|:---|:---:|:---|
| **`--aggressive`** | — | Relaxes selected safety-oriented limits for deeper testing (**authorized scopes only**). |
| **`--executive-report`** | **`-E`** | Emits the **executive dashboard** artifact (`reports/executive_summary.html`) when enabled in the pipeline. |
| **`--generations`** | — | Tunes genetic / evolution-style generation depth for Phase 5 (upper bound enforced by the tool). |
| **`--dry-run`** | **`-D`** | Dry-run mode (**default: on**); confirm behavior before live testing. |
| **`--list-phases`** | — | Lists available phases and exits. |

**Examples:**

```bash
python run.py --url https://your-authorized-target.example --complete-suite --aggressive
```

```bash
python run.py --url https://your-authorized-target.example --complete-suite --executive-report
```

```bash
python run.py -u https://your-authorized-target.example -C -E --generations 15
```

---

## Reporting

After a run completes, primary artifacts are written under the project directory:

| Output | Path | Description |
|:---|:---|:---|
| **Interactive HTML report** | **`reports/report.html`** | Open in a browser for the full audit-style layout (charts, tables, remediation sections). Styles load from `reports/styles.css`; keep the `reports/` folder intact. |
| **Machine-readable results** | **`scan_results.json`** | Structured results for scripting, SIEM ingestion, or custom dashboards. |

> Place **`reports/appIcon.png`** in the `reports/` directory so the HTML header logo resolves correctly (same path as referenced in this README).

---

## Disclaimer

**ACCS is strictly for authorized security testing, contractual penetration tests, and legitimate educational use.** Operating this tool against systems you do not own or lack **explicit written permission** to assess is **unlawful** and **unethical**. The **author** (**Md. Jony Hossain**), **Hexacyberlab**, and contributors **assume no liability** for misuse. You are solely responsible for compliance with applicable laws, regulations, and organizational policies.

---

<div align="center">

**Hexacyberlab · ACCS v2.0** · [*github.com/jonyhossan110*](https://github.com/jonyhossan110)

*Authorized testing only. Build defensively. Operate responsibly.*

</div>
