# cert-posting-graph-auditor

> 医务人员证书-岗位-权限图谱合规体检器（Certificate / Posting / Authority Graph Auditor）

把员工、岗位、证书、设备访问日志四类台账放进同一张**多边有向图谱**，跑 **5 类异常规则**（持证缺失 / 证书过期 / 类型错位 / 越权访问 / 证书冲突），输出**可粘贴进等保与飞检整改清单的台账报告 + 力导向图谱报告 + 风险评分**。落地岗位：医务科、人事科、信息科、放射防护组、感控科。

---

## 一句话简介

> 用一张图把「谁持什么证 / 在哪个岗 / 动了哪台设备 / 是否合规」串起来，
> 一键跑出 5 类异常 + 整改清单 + 飞检报告。

---

## 痛点

- 飞检 / 等级评审前，**纸质台账 + 多张 Excel** 反复核对，仍难免漏项；
- 同一名员工可能在 **HIS / HR / 医保 / 设备主数据** 中各有一套不一致的「岗位 / 证书 / 权限」信息；
- 设备访问日志（特别是放射、检验、麻醉类设备）与「持证范围」是否对得上，**靠人眼看不出**；
- 即将过期的证书、互斥证书、错位证书等问题，**没人能在周一的晨会上一次性讲清楚**。

本工具以 **networkx MultiDiGraph** 为底，把 5 类节点（员工 / 岗位 / 证书 / 设备 / 科室）和 5 类边（任职 / 持证 / 操作 / 岗位要求 / 隶属）织成一张图，**5 条规则**并行体检，**Rich CLI + CSV + HTML 力导向图** 三路输出整改清单。

---

## 30 秒 demo 故事线

> 场景：**医务科周一对某三甲医院做飞检前自检**。

```
[周一 08:30]  医务科小张拉起本工具：
                python -m cert_audit audit --data data/mock/ --out reports/ --format all

[周一 08:30:05]  终端 Rich 报告刷出：
                - 全院高风险科室 TOP10（红色框）
                - 即将过期证书 TOP20（黄色预警）
                - 5 类异常 Finding 总数 + 风险档位（high/medium/low/none）

[周一 08:30:08]  HTML 报告 reports/audit_report.html 已生成，
                转发给信息科 + 各科主任（含 ECharts 力导向图 + 风险热力 + 整改清单）

[周一 08:30:10]  飞检前材料齐了：
                - findings.csv          → 整改清单（可直接打印 / 邮件）
                - summary_by_employee.csv → 责任到人
                - summary_by_department.csv → 责任到科

[周一 08:31]  小张打开 employee E0017 看单人画像：
                python -m cert_audit employee E0017 --data data/mock/
                → 该员工 4 张证书（1 张已过期 / 1 张即将过期）+ 2 条越权访问 +
                  1 条证书编号冲突 = 谈话材料齐全

[周一 08:32]  小张打开 expiring-soon 看复证台账：
                python -m cert_audit expiring-soon --days 60 --dept D005
                → D005 放射科 60 天内 4 张证书需复证，科主任张三（E0003）牵头
```

整个流程 **30 秒** 内跑完，且所有 Finding 自带证据链（YAML/CSV 行号 + 字段路径），
可一键粘贴进《飞检整改通知单》。**不需要 LLM，不需要联网，不依赖任何外部账号。**

---

## 5 类异常规则

| 规则 ID | 名称 | 严重度 | 典型场景 | 默认权重 |
|---------|------|--------|----------|----------|
| **R1** | 持证缺失 | high | 护士在岗但无「执业护士证」 | 5 |
| **R2** | 证书过期 / 即将过期 | medium / low | 放射工作人员证已过期 30 天；即将过期 45 天 | 3 |
| **R3** | 证书类型错位 | medium | 护士持有「执业医师证」（持有但不对岗） | 4 |
| **R4** | 越权访问 | high | 药剂士操作了 CT 设备 | 8 |
| **R5** | 证书编号冲突 / 互斥证书 | high | 同一执业证编号挂在两个员工名下；同时持「执业医师证」与「执业助理医师证」 | 6 |

> 权重与严重度可通过 `config/audit_config.yaml` 调整（飞检前可临时调高 R4 权重）。

---

## 目录结构

```
cert-posting-graph-auditor/
├── README.md                 # 中文项目说明（本文件）
├── requirements.txt          # Python 依赖清单（pandas / networkx / click / rich / jinja2 / pyyaml / matplotlib / pytest）
├── .gitignore                # 排除 venv/、data/、reports/、__pycache__/、score.json 等
├── buymeacoffee.png          # 打赏图片
├── src/
│   └── cert_audit/           # 主包（python -m cert_audit 入口）
│       ├── __init__.py
│       ├── __main__.py       # python -m cert_audit 引导
│       ├── config_loader.py  # YAML 配置加载 + 校验
│       ├── loaders/          # 数据加载：YAML/CSV 解析 + mock 生成
│       │   ├── __init__.py
│       │   ├── dataset.py    #   统一数据加载入口（5 类台账 → Dataset）
│       │   └── mock_generator.py  # mock 数据生成器（埋入 5 类异常）
│       ├── engine/           # 业务引擎
│       │   ├── __init__.py
│       │   ├── cert_lifecycle.py    # 证书生命周期 valid/expiring/expired
│       │   ├── post_cert_matrix.py  # 岗位-证书需求矩阵（含别名归一）
│       │   ├── evidence.py          # 证据链追踪（Finding → YAML/CSV 行号）
│       │   └── scoring.py           # 风险评分引擎（员工 / 部门聚合）
│       ├── graph/            # 图谱
│       │   ├── __init__.py
│       │   ├── nodes.py      # 5 类节点常量（Employee / Post / Certificate / Equipment / Department）
│       │   ├── edges.py      # 5 类边常量（POSTED_AT / HOLDS / OPERATES / REQUIRES / BELONGS_TO）
│       │   └── builder.py    # MultiDiGraph 构建与查询
│       ├── rules/            # 异常规则 R1–R5 + 规则引擎汇总
│       │   ├── __init__.py
│       │   ├── finding.py    # Finding / Severity / RuleId 数据类
│       │   ├── r1_missing_cert.py
│       │   ├── r2_expired_cert.py
│       │   ├── r3_type_mismatch.py
│       │   ├── r4_unauthorized_access.py
│       │   ├── r5_cert_conflict.py
│       │   └── engine.py     # RuleEngine.run_all() 统一入口
│       ├── reports/          # 三路报告输出
│       │   ├── __init__.py
│       │   ├── rich_report.py   # Rich 终端报告（彩色表格 + 面板）
│       │   ├── csv_report.py    # CSV 详细报告（UTF-8 BOM / Excel 友好）
│       │   ├── html_report.py   # HTML 可视化（ECharts 力导向图 + 风险热力 + 整改清单）
│       │   └── template.html    # Jinja2 模板
│       └── cli/              # CLI 入口
│           ├── __init__.py
│           └── main.py       # click 群组 + audit / employee / expiring-soon 子命令
├── config/
│   ├── audit_config.yaml     # 证书别名 / 互斥规则 / 风险权重 / 阈值 / 预警天数
│   └── schema.md             # 字段定义文档（5 类台账 + 枚举 + 加载器错误矩阵）
├── data/
│   └── mock/                 # mock 数据集（5 类异常已埋入；供 demo 与测试）
├── reports/                  # 报告输出目录（gitignore）
└── tests/                    # pytest 测试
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

## 模块概览

| 模块 | 路径 | 说明 |
|------|------|------|
| 数据加载 | `src/cert_audit/loaders/` | YAML / CSV 数据集加载、mock 数据生成（5 类异常） |
| 配置加载 | `src/cert_audit/config_loader.py` | `config/audit_config.yaml` 解析 + 校验 + 环境变量覆盖 |
| 引擎 | `src/cert_audit/engine/` | 证书生命周期、岗位-证书矩阵、证据链、评分 |
| 图谱 | `src/cert_audit/graph/` | 节点 / 边定义、networkx MultiDiGraph 构建与查询 |
| 规则 | `src/cert_audit/rules/` | R1–R5 五类异常规则 + 规则引擎汇总 |
| 报告 | `src/cert_audit/reports/` | Rich CLI 报告 / CSV 详细报告 / HTML 可视化 |
| CLI 入口 | `src/cert_audit/cli/` | `audit` / `employee` / `expiring-soon` 三子命令 |
| 配置 | `config/audit_config.yaml` | 证书别名 / 互斥规则 / 风险权重 / 阈值 |

---

## 完整用法示例

### 0. 安装与初始化

```bash
# 进入项目目录
cd cert-posting-graph-auditor

# 安装依赖（Python 3.10+）
pip install -r requirements.txt

# （可选）生成 mock 数据集 — 5 类异常已埋入，可直接跑
python -m cert_audit.loaders.mock_generator --out data/mock/

# 也可使用仓库已附带的 data/mock/ 示例数据
```

### 1. `audit` —— 完整体检（飞检前自检主入口）

```bash
# 三路输出：Rich 终端 + CSV + HTML
python -m cert_audit audit --data data/mock/ --out reports/ --format all

# 仅终端 Rich 报告（默认）
python -m cert_audit audit --data data/mock/

# 指定体检基准日（便于复盘历史飞检）
python -m cert_audit audit --data data/mock/ --today 2026-06-01

# 仅跑部分规则（如飞检前先看 R4 越权）
python -m cert_audit audit --data data/mock/ --rules R1,R4 --format all

# 输出示例：
#   reports/audit_report.html              — ECharts 力导向图 + 风险热力 + 整改清单
#   reports/findings.csv                    — 5 类异常明细（含证据链）
#   reports/summary_by_department.csv       — 部门责任清单
#   reports/summary_by_employee.csv         — 员工责任清单
#
# 退出码：
#   0 — 无 / 低风险（建议关注）
#   1 — 存在低风险 Finding
#   2 — 存在中 / 高风险 Finding（飞检前阻断流水线）
```

### 2. `employee` —— 单员工画像（谈话 / 整改通知用）

```bash
# 终端 Rich 面板（4 块：基本信息 / 证书状态 / 设备访问 / 相关 Finding）
python -m cert_audit employee E0001 --data data/mock/

# 历史快照（用于复盘某次谈话）
python -m cert_audit employee E0001 --data data/mock/ --today 2026-05-01

# JSON 输出（便于与 HR / 医务系统对接）
python -m cert_audit employee E0001 --data data/mock/ --json > reports/E0001.json

# 仅看最近 5 条设备访问
python -m cert_audit employee E0001 --data data/mock/ --access-top 5

# 退出码：
#   0 — 渲染成功
#   2 — 数据 / 流水线失败
#   3 — 员工 ID 不存在（区别于 audit 的 2，便于脚本分流）
```

### 3. `expiring-soon` —— 复证台账（即将过期证书预警）

```bash
# 默认 90 天窗口
python -m cert_audit expiring-soon --data data/mock/

# 60 天窗口
python -m cert_audit expiring-soon --days 60 --data data/mock/

# 仅看某科室（如 D005 放射科）
python -m cert_audit expiring-soon --days 90 --dept D005 --data data/mock/

# 仅看某类证书（如 PRACTICE_LICENSE）
python -m cert_audit expiring-soon --type PRACTICE_LICENSE --data data/mock/

# 导出 CSV（可直接发邮件给科主任）
python -m cert_audit expiring-soon --days 90 --csv reports/expiring_20260613.csv

# 退出码：0 = 成功；2 = 参数错误 / 加载失败
```

### 4. 公共参数

| 参数 | 说明 |
|------|------|
| `--data DIR` | 数据目录（默认 `data/mock`） |
| `--config PATH` | YAML 配置路径（默认 `config/audit_config.yaml`） |
| `--out DIR` | 报告输出目录（默认 `reports`） |
| `--today YYYY-MM-DD` | 体检基准日（默认今日；可由环境变量 `AUDIT_TODAY` 覆盖） |
| `--format` | 输出格式（`rich` / `csv` / `html` / `all`，可多次指定） |
| `--rules R1,R2,...` | 启用规则子集（默认 R1–R5 全开） |
| `-v / --verbose` | DEBUG 级日志（默认 WARNING） |

### 5. 环境变量

| 变量 | 说明 | 默认 |
|------|------|------|
| `AUDIT_DATA_DIR` | 数据目录覆盖 | `data/mock` |
| `AUDIT_OUT_DIR` | 输出目录覆盖 | `reports` |
| `AUDIT_WARN_DAYS` | 证书预警天数 | `90` |
| `AUDIT_TODAY` | 基准日（`YYYY-MM-DD`） | 今日 |

---

## 配置说明（config/audit_config.yaml）

```yaml
cert_aliases:           # 证书口语/简称 → 枚举值（PostCertMatrix 归一化用）
  执业医师证: PRACTICE_LICENSE
  执业护士证: PRACTICE_LICENSE        # 与执业医师证视为同族
  放射证: RADIATION_SAFETY
  ...

universal_certs:        # 跨岗位通用证书（中高风险岗位隐含必需）
  - FIRST_AID_CERT
  - PRACTICE_LICENSE

mutex_rules:            # R5 互斥扫描
  - name: 执业医师 vs 执业助理医师
    type_a: PRACTICE_LICENSE
    type_b: PRACTICE_ASSISTANT
  ...

rule_weights:           # 五类规则权重（评分引擎）
  R1: 5
  R2: 3
  R3: 4
  R4: 8                  # 越权最重（飞检最敏感）
  R5: 6

risk_thresholds:        # Finding 总分 → 风险档位
  high_min: 10
  medium_min: 5
  low_min: 1

warn_days: 90           # 证书到期预警天数（距 expire_date ≤ 该值进入 EXPIRING_SOON）
data_dir: data/mock
out_dir: reports
```

> 字段含义详见 `config/schema.md`。
> 飞检前可临时调高 `rule_weights.R4` 权重，让越权访问浮在整改清单顶部。

---

## 数据接入（生产环境）

将本院真实台账导出为以下 5 类文件放入数据目录即可（格式与 `data/mock/` 一致）：

- `employees.yaml` —— 员工花名册
- `certificates.yaml` —— 证书台账
- `posts.yaml` —— 岗位字典（必填 `required_cert_types`）
- `departments.yaml` —— 科室字典
- `equipment_access.csv` —— 设备访问日志

详见 `config/schema.md` 字段定义、约束与示例 YAML 片段。
加载器会做基本类型 / 日期 / 枚举校验，错误信息含行号 + 字段路径。

---

## 开发与测试

```bash
# 装依赖（含 dev）
pip install -r requirements.txt

# 全量跑测试
pytest tests/ -v

# 仅跑 R4 越权规则
pytest tests/test_r4_unauthorized_access.py -v

# 带覆盖率
pytest tests/ --cov=cert_audit --cov-report=term-missing

# 跑 demo
python -m cert_audit.loaders.mock_generator --out data/mock/
python -m cert_audit audit --data data/mock/ --out reports/ --format all
python -m cert_audit employee E0001 --data data/mock/
python -m cert_audit expiring-soon --days 90 --data data/mock/

# Lint（如启用 ruff）
ruff check src/ tests/
```

---

## 适用场景（举例）

- **等级评审 / 飞检前自检**：周一晨会前自动跑一次 `audit`，HTML 报告转发各科主任
- **季度复证台账**：`expiring-soon --days 90` 导出 Excel，发给人事科
- **设备操作合规审计**：调高 `R4` 权重，专门看越权访问
- **借证 / 重复编号排查**：`R5` 编号冲突 Finding 可疑线索
- **新员工入岗校验**：`employee` 子命令看「在岗 vs 持证」缺口
- **CI 集成**：退出码 2 自动阻断部署，等保合规性嵌入流水线

---

## 适用边界

- **不替代 LLM**：本工具是**规则引擎 + 图谱**，所有 Finding 均可追溯到具体源数据行；
  适合「可证伪 / 可复核 / 不可解释为零」的合规场景。
- **不替代专业法务 / 医保审核**：仅供院内自查与台账校对，结论需由医务科 / 人事科 / 信息科确认。
- **不存储个人敏感信息原文**：本工具只读取台账字段，**不联网**，**不写入原始数据**；
  报告 CSV / HTML 输出由使用方按院内数据安全规范管理。

---

## License

MIT

---

## 支持作者

如果您觉得这个项目对您有帮助，欢迎打赏支持！
Wechat:gdgdmp
![Buy Me a Coffee](buymeacoffee.png)

**Buy me a coffee (crypto)**

| 币种 | 地址 |
|------|------|
| BTC | `bc1qc0f5tv577z7yt59tw8sqaq3tey98xehy32frzd` |
| ETH / USDT | `0x3b7b6c47491e4778157f0756102f134d05070704` |
| SOL | `6Xuk373zc6x6XWcAAuqvbWW92zabJdCmN3CSwpsVM6sd` |
