# cert-posting-graph-auditor

> Certificate–Posting–Authority Graph Auditor for Healthcare Staff Compliance

Bring four ledgers (staff, posts, certificates, equipment access logs) into a single **multi-entity directed graph**, run **5 categories of anomaly rules** (missing certificate / expired certificate / type mismatch / unauthorized access / certificate conflict), and output **a remediation ledger report that can be pasted into an Equal-Protection (等保) and unscheduled-inspection (飞检) rectification notice, a force-directed graph report, and a risk score**. Target users: Medical Affairs Office, HR, IT Department, Radiation Protection Group, Infection Control Office.

---

## One-Line Summary

> A single graph connects "who holds which certificate / on which post / touched which equipment / is it compliant";
> a single command fires 5 categories of anomalies + a rectification ledger + an inspection report.

---

## Pain Points

- Before an unscheduled inspection (飞检) / hospital grade review (等级评审), cross-checking **paper ledgers + multiple Excel spreadsheets** repeatedly still misses items;
- The same employee may have inconsistent "post / certificate / authority" information across **HIS / HR / Medical Insurance / Equipment Master Data**;
- Whether equipment access logs (especially for radiation, lab, and anesthesia equipment) match the "certificate scope" — **the human eye cannot tell**;
- Certificates about to expire, mutually exclusive certificates, mismatched certificates, etc. — **no one can lay them all out clearly in a Monday morning meeting**.

This tool uses **networkx MultiDiGraph** as the foundation, weaving 5 node types (Employee / Post / Certificate / Equipment / Department) and 5 edge types (POSTED_AT / HOLDS / OPERATES / REQUIRES / BELONGS_TO) into a single graph. **5 rules** run in parallel, producing rectification ledgers via three output channels: **Rich CLI + CSV + HTML force-directed graph**.

---

## 30-Second Demo Story

> Scenario: **Medical Affairs Office conducts a pre-inspection self-audit for a tertiary hospital on Monday morning**.

```
[Mon 08:30]  Xiao Zhang from Medical Affairs launches the tool:
                python -m cert_audit audit --data data/mock/ --out reports/ --format all

[Mon 08:30:05]  Rich terminal report flashes:
                - Top 10 high-risk departments across the hospital (red frame)
                - Top 20 certificates about to expire (yellow alert)
                - Total counts of 5 categories of anomaly Findings + risk tier (high/medium/low/none)

[Mon 08:30:08]  HTML report reports/audit_report.html is generated,
                forwarded to IT Department + each department head (with ECharts force-directed graph + risk heatmap + rectification ledger)

[Mon 08:30:10]  Pre-inspection materials are ready:
                - findings.csv          → rectification ledger (print / email ready)
                - summary_by_employee.csv → accountability per person
                - summary_by_department.csv → accountability per department

[Mon 08:31]  Xiao Zhang opens employee E0017 to view the single-person profile:
                python -m cert_audit employee E0017 --data data/mock/
                → The employee has 4 certificates (1 expired / 1 expiring) + 2 unauthorized accesses +
                  1 certificate number conflict = full material for the talk

[Mon 08:32]  Xiao Zhang opens expiring-soon to view the recertification ledger:
                python -m cert_audit expiring-soon --days 60 --dept D005
                → 4 certificates in D005 Radiology need recertification within 60 days, led by department head Zhang San (E0003)
```

The entire flow finishes within **30 seconds**, and every Finding comes with a built-in evidence chain (YAML/CSV row number + field path), which can be pasted directly into the **Unscheduled Inspection Rectification Notice**. **No LLM required, no network access, no external account dependency.**

---

## 5 Categories of Anomaly Rules

| Rule ID | Name | Severity | Typical Scenario | Default Weight |
|---------|------|----------|------------------|----------------|
| **R1** | Missing Certificate | high | Nurse is on duty but has no "Practice Nurse Certificate" | 5 |
| **R2** | Expired / Expiring Certificate | medium / low | Radiation worker certificate has been expired for 30 days; about to expire in 45 days | 3 |
| **R3** | Certificate Type Mismatch | medium | Nurse holds "Practice Physician Certificate" (held but not matching the post) | 4 |
| **R4** | Unauthorized Access | high | Pharmacist operated a CT scanner | 8 |
| **R5** | Certificate Number Conflict / Mutually Exclusive Certificates | high | The same practice certificate number is tied to two employees; simultaneously holding both "Practice Physician Certificate" and "Practice Assistant Physician Certificate" | 6 |

> Weights and severities can be tuned via `config/audit_config.yaml` (e.g., temporarily raise R4 weight before an inspection).

---

## Directory Structure

```
cert-posting-graph-auditor/
├── README.md                 # Chinese project documentation (this file)
├── requirements.txt          # Python dependencies (pandas / networkx / click / rich / jinja2 / pyyaml / matplotlib / pytest)
├── .gitignore                # Excludes venv/, data/, reports/, __pycache__/, score.json, etc.
├── buymeacoffee.png          # Tip image
├── src/
│   └── cert_audit/           # Main package (python -m cert_audit entry)
│       ├── __init__.py
│       ├── __main__.py       # python -m cert_audit bootstrap
│       ├── config_loader.py  # YAML config loading + validation
│       ├── loaders/          # Data loading: YAML/CSV parsing + mock generation
│       │   ├── __init__.py
│       │   ├── dataset.py    #   Unified data loading entry (5 ledger types → Dataset)
│       │   └── mock_generator.py  # Mock data generator (embeds 5 categories of anomalies)
│       ├── engine/           # Business engine
│       │   ├── __init__.py
│       │   ├── cert_lifecycle.py    # Certificate lifecycle valid/expiring/expired
│       │   ├── post_cert_matrix.py  # Post-certificate requirement matrix (with alias normalization)
│       │   ├── evidence.py          # Evidence chain tracking (Finding → YAML/CSV row number)
│       │   └── scoring.py           # Risk scoring engine (employee / department aggregation)
│       ├── graph/            # Graph
│       │   ├── __init__.py
│       │   ├── nodes.py      # 5 node type constants (Employee / Post / Certificate / Equipment / Department)
│       │   ├── edges.py      # 5 edge type constants (POSTED_AT / HOLDS / OPERATES / REQUIRES / BELONGS_TO)
│       │   └── builder.py    # MultiDiGraph construction and queries
│       ├── rules/            # Anomaly rules R1–R5 + rule engine aggregation
│       │   ├── __init__.py
│       │   ├── finding.py    # Finding / Severity / RuleId data classes
│       │   ├── r1_missing_cert.py
│       │   ├── r2_expired_cert.py
│       │   ├── r3_type_mismatch.py
│       │   ├── r4_unauthorized_access.py
│       │   ├── r5_cert_conflict.py
│       │   └── engine.py     # RuleEngine.run_all() unified entry
│       ├── reports/          # Three-channel report output
│       │   ├── __init__.py
│       │   ├── rich_report.py   # Rich terminal report (colored tables + panels)
│       │   ├── csv_report.py    # CSV detailed report (UTF-8 BOM / Excel-friendly)
│       │   ├── html_report.py   # HTML visualization (ECharts force-directed graph + risk heatmap + rectification ledger)
│       │   └── template.html    # Jinja2 template
│       └── cli/              # CLI entry
│           ├── __init__.py
│           └── main.py       # click group + audit / employee / expiring-soon subcommands
├── config/
│   ├── audit_config.yaml     # Certificate aliases / mutex rules / risk weights / thresholds / warning days
│   └── schema.md             # Field definition docs (5 ledger types + enums + loader error matrix)
├── data/
│   └── mock/                 # Mock dataset (5 anomaly categories embedded; for demo and testing)
├── reports/                  # Report output directory (gitignored)
└── tests/                    # pytest tests
    ├── test_cert_lifecycle.py
    ├── test_post_cert_matrix.py
    ├── test_graph_builder.py
    ├── test_rules_r1_r5.py
    ├── test_r1_missing_cert.py
    ├── test_r2_expired_cert.py
    ├── test_r3_type_mismatch.py
    ├── test_r4_unauthorized_access.py
    ├── test_r5_cert_conflict.py
    ├── test_scoring.py
    ├── test_evidence.py
    ├── test_engine.py
    ├── test_rich_report.py
    └── test_cli.py
```

---

## Module Overview

| Module | Path | Description |
|--------|------|-------------|
| Data Loading | `src/cert_audit/loaders/` | YAML / CSV dataset loading, mock data generation (5 anomaly categories) |
| Config Loading | `src/cert_audit/config_loader.py` | `config/audit_config.yaml` parsing + validation + env-var override |
| Engine | `src/cert_audit/engine/` | Certificate lifecycle, post-certificate matrix, evidence chain, scoring |
| Graph | `src/cert_audit/graph/` | Node / edge definitions, networkx MultiDiGraph construction and queries |
| Rules | `src/cert_audit/rules/` | R1–R5 five anomaly rules + rule engine aggregation |
| Reports | `src/cert_audit/reports/` | Rich CLI report / CSV detailed report / HTML visualization |
| CLI Entry | `src/cert_audit/cli/` | `audit` / `employee` / `expiring-soon` three subcommands |
| Config | `config/audit_config.yaml` | Certificate aliases / mutex rules / risk weights / thresholds |

---

## Complete Usage Examples

### 0. Installation and Initialization

```bash
# Enter the project directory
cd cert-posting-graph-auditor

# Install dependencies (Python 3.10+)
pip install -r requirements.txt

# (Optional) Generate mock dataset — 5 anomaly categories are embedded, ready to run
python -m cert_audit.loaders.mock_generator --out data/mock/

# You can also use the example data already included in data/mock/
```

### 1. `audit` — Full Audit (Main Entry for Pre-Inspection Self-Check)

```bash
# Three-channel output: Rich terminal + CSV + HTML
python -m cert_audit audit --data data/mock/ --out reports/ --format all

# Rich terminal report only (default)
python -m cert_audit audit --data data/mock/

# Specify the audit reference date (useful for replaying historical inspections)
python -m cert_audit audit --data data/mock/ --today 2026-06-01

# Run only a subset of rules (e.g., check R4 unauthorized access first)
python -m cert_audit audit --data data/mock/ --rules R1,R4 --format all

# Output example:
#   reports/audit_report.html              — ECharts force-directed graph + risk heatmap + rectification ledger
#   reports/findings.csv                    — Detailed 5-category anomalies (with evidence chain)
#   reports/summary_by_department.csv       — Department accountability ledger
#   reports/summary_by_employee.csv         — Employee accountability ledger
#
# Exit codes:
#   0 — No / low risk (recommended to monitor)
#   1 — Low-risk Findings present
#   2 — Medium / high-risk Findings present (block pipeline before inspection)
```

### 2. `employee` — Single-Employee Profile (For Talks / Rectification Notices)

```bash
# Rich terminal panel (4 blocks: basic info / certificate status / equipment access / related Findings)
python -m cert_audit employee E0001 --data data/mock/

# Historical snapshot (for reviewing a past talk)
python -m cert_audit employee E0001 --data data/mock/ --today 2026-05-01

# JSON output (for integration with HR / Medical Affairs systems)
python -m cert_audit employee E0001 --data data/mock/ --json > reports/E0001.json

# View only the most recent 5 equipment accesses
python -m cert_audit employee E0001 --data data/mock/ --access-top 5

# Exit codes:
#   0 — Rendered successfully
#   2 — Data / pipeline failure
#   3 — Employee ID does not exist (distinct from audit's 2, for script routing)
```

### 3. `expiring-soon` — Recertification Ledger (Expiring Certificate Alerts)

```bash
# Default 90-day window
python -m cert_audit expiring-soon --data data/mock/

# 60-day window
python -m cert_audit expiring-soon --days 60 --data data/mock/

# View a specific department only (e.g., D005 Radiology)
python -m cert_audit expiring-soon --days 90 --dept D005 --data data/mock/

# View a specific certificate type only (e.g., PRACTICE_LICENSE)
python -m cert_audit expiring-soon --type PRACTICE_LICENSE --data data/mock/

# Export CSV (ready to email the department head)
python -m cert_audit expiring-soon --days 90 --csv reports/expiring_20260613.csv

# Exit codes: 0 = success; 2 = parameter error / loading failure
```

### 4. Common Parameters

| Parameter | Description |
|-----------|-------------|
| `--data DIR` | Data directory (default `data/mock`) |
| `--config PATH` | YAML config path (default `config/audit_config.yaml`) |
| `--out DIR` | Report output directory (default `reports`) |
| `--today YYYY-MM-DD` | Audit reference date (default today; can be overridden by env var `AUDIT_TODAY`) |
| `--format` | Output format (`rich` / `csv` / `html` / `all`, can be specified multiple times) |
| `--rules R1,R2,...` | Subset of rules to enable (default: R1–R5 all on) |
| `-v / --verbose` | DEBUG-level logging (default WARNING) |

### 5. Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `AUDIT_DATA_DIR` | Data directory override | `data/mock` |
| `AUDIT_OUT_DIR` | Output directory override | `reports` |
| `AUDIT_WARN_DAYS` | Certificate warning days | `90` |
| `AUDIT_TODAY` | Reference date (`YYYY-MM-DD`) | Today |

---

## Configuration (config/audit_config.yaml)

```yaml
cert_aliases:           # Colloquial/short certificate names → enum values (used by PostCertMatrix normalization)
  执业医师证: PRACTICE_LICENSE
  执业护士证: PRACTICE_LICENSE        # Treated as the same family as 执业医师证
  放射证: RADIATION_SAFETY
  ...

universal_certs:        # Universal certificates across posts (implicitly required for medium-high risk posts)
  - FIRST_AID_CERT
  - PRACTICE_LICENSE

mutex_rules:            # R5 mutex scanning
  - name: Practice Physician vs Practice Assistant Physician
    type_a: PRACTICE_LICENSE
    type_b: PRACTICE_ASSISTANT
  ...

rule_weights:           # Weights for the five rule categories (scoring engine)
  R1: 5
  R2: 3
  R3: 4
  R4: 8                  # Unauthorized access has the highest weight (most sensitive to inspection)
  R5: 6

risk_thresholds:        # Finding total score → risk tier
  high_min: 10
  medium_min: 5
  low_min: 1

warn_days: 90           # Certificate expiration warning days (distance from expire_date ≤ this value enters EXPIRING_SOON)
data_dir: data/mock
out_dir: reports
```

> See `config/schema.md` for detailed field descriptions.
> Before an inspection, you can temporarily raise `rule_weights.R4` to push unauthorized accesses to the top of the rectification ledger.

---

## Data Integration (Production Environment)

Export the hospital's actual ledgers to the following 5 file types in the data directory (format consistent with `data/mock/`):

- `employees.yaml` — Employee roster
- `certificates.yaml` — Certificate ledger
- `posts.yaml` — Post dictionary (required `required_cert_types`)
- `departments.yaml` — Department dictionary
- `equipment_access.csv` — Equipment access log

See `config/schema.md` for field definitions, constraints, and example YAML snippets.
The loader performs basic type / date / enum validation, with error messages including row number + field path.

---

## Development and Testing

```bash
# Install dependencies (incl. dev)
pip install -r requirements.txt

# Run all tests
pytest tests/ -v

# Run only the R4 unauthorized access rule
pytest tests/test_r4_unauthorized_access.py -v

# With coverage
pytest tests/ --cov=cert_audit --cov-report=term-missing

# Run the demo
python -m cert_audit.loaders.mock_generator --out data/mock/
python -m cert_audit audit --data data/mock/ --out reports/ --format all
python -m cert_audit employee E0001 --data data/mock/
python -m cert_audit expiring-soon --days 90 --data data/mock/

# Lint (if ruff is enabled)
ruff check src/ tests/
```

---

## Use Cases (Examples)

- **Pre-inspection self-check for grade review / unscheduled inspection**: Run `audit` automatically before the Monday morning meeting; forward the HTML report to each department head.
- **Quarterly recertification ledger**: `expiring-soon --days 90` exports an Excel and sends it to the HR Office.
- **Equipment operation compliance audit**: Raise the `R4` weight to focus on unauthorized accesses.
- **Borrowed-certificate / duplicate-number investigation**: `R5` number-conflict Findings are suspicious leads.
- **New employee onboarding validation**: Use the `employee` subcommand to see "post vs certificate" gaps.
- **CI integration**: Exit code 2 automatically blocks deployment, embedding Equal-Protection compliance into the pipeline.

---

## Limitations

- **Does NOT replace an LLM**: This tool is a **rule engine + graph**; every Finding can be traced back to a specific source data row; it suits compliance scenarios that are "falsifiable / reviewable / cannot be explained away".
- **Does NOT replace professional legal / medical insurance auditing**: For internal self-check and ledger cross-referencing only; conclusions must be confirmed by Medical Affairs / HR / IT Departments.
- **Does NOT store raw personally sensitive information**: This tool only reads ledger fields, **does not access the network**, and **does not write back raw data**; the report CSV / HTML output is managed by the user according to internal data security standards.

---

## License

MIT
