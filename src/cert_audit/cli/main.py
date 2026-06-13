"""click CLI 入口（main 群组 + audit / employee / expiring-soon 子命令）。

设计动机
--------

医务科 / 信息科 / 人事科 / 放射防护组拿到本工具后，最自然的入口是一个
``python -m cert_audit ...`` 的命令行界面：

* ``audit`` —— 跑一次完整体检（数据 → 图谱 → 规则 → 评分 → 报告）
* ``employee`` —— 单员工画像（谈话 / 整改通知用）
* ``expiring-soon`` —— 即将过期证书预警列表（复证台账用）

设计上：

* 三个子命令**复用同一份 Config + Dataset + RuleEngine 加载管线**，
  避免「CLI 各自实现一次」的代码冗余。
* **退出码分级**（高=2 / 中=1 / 低或无=0）便于 CI / 等保脚本集成：
  飞检前自检若退码 2，则阻断部署流水线。
* **格式分发**（rich / csv / html / all）使用 click ``multiple=True``，
  允许 ``--format rich --format html`` 与 ``--format all`` 两种写法。

CI / 临时复跑
------------

环境变量 ``AUDIT_TODAY``（``YYYY-MM-DD``）允许回放历史飞检核查。
``AUDIT_DATA_DIR`` / ``AUDIT_OUT_DIR`` / ``AUDIT_WARN_DAYS`` 在 :mod:`config_loader`
中已实现覆盖；本模块只负责读取 ``AUDIT_TODAY``。

退出码
------

* ``0`` —— 风险档位 ``none``（无 Finding 或全部 ``low`` 以下）
* ``1`` —— 风险档位 ``low``
* ``2`` —— 风险档位 ``medium`` 或 ``high``（飞检前必须阻断）
* ``employee`` 子命令单独使用 ``3`` 表示「员工 ID 不存在」（与 audit
  退出码语义不冲突，便于脚本侧区分「体检失败」与「查无此人」）。

口径详见 :func:`_exit_code_for_band`。
"""
from __future__ import annotations

import json
import logging
import os
import sys
from datetime import date, datetime
from pathlib import Path
from typing import List, Mapping, Optional, Sequence

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

# ---------------------------------------------------------------------------
# 模块导入策略（重要）
# ---------------------------------------------------------------------------
# 项目内 ``cert_audit.rules.__init__`` → ``cert_audit.rules.r1_missing_cert``
# → ``cert_audit.graph.builder`` 的反向引用会与 ``cert_audit.engine.post_cert_matrix``
# 形成「部分初始化」循环。
#
# 经验证：当 ``cert_audit.rules.engine`` 先被导入时，``cert_audit.rules``
# 子包完成初始化，``cert_audit.graph.builder`` 已被预先加载；
# 之后再 ``from cert_audit.graph.builder import GraphBuilder`` 就不会撞
# circular import。
#
# 因此本模块的 import 顺序固定为：
#   1) cert_audit.rules.engine    (顺带初始化 rules 子包 → 间接加载 graph.builder)
#   2) cert_audit.graph.builder   (此时 graph.builder 已被 rules 间接完整初始化)
#   3) 其余模块（loaders / engine / reports / config_loader）
# ---------------------------------------------------------------------------
from cert_audit.rules.engine import (  # noqa: E402  (顺序敏感)
    RuleEngine,
    RuleEngineError,
)
from cert_audit.graph.builder import GraphBuilder  # noqa: E402  (顺序敏感)
from cert_audit.graph.builder import build_graph  # noqa: E402  (顺序敏感)
from cert_audit.graph.nodes import NodeKind  # noqa: E402  (顺序敏感)

import click

from cert_audit.config_loader import (
    Config,
    ConfigLoadError,
    ConfigValidationError,
    load_config,
)
from cert_audit.engine.cert_lifecycle import (
    DEFAULT_WARN_DAYS,
    CertificateStatus,
    classify,
    list_expiring,
)
from cert_audit.engine.post_cert_matrix import PostCertMatrix
from cert_audit.engine.scoring import (
    RISK_HIGH,
    RISK_LOW,
    RISK_MEDIUM,
    RISK_NONE,
    ScoringEngine,
)
from cert_audit.loaders.dataset import (
    Dataset,
    DatasetLoadError,
    DatasetTooSmallError,
    load_dataset,
)
from cert_audit.reports.csv_report import (
    export_findings_csv,
    export_expiring_csv,
    export_summary_by_employee_csv,
    export_summary_csv,
)
from cert_audit.reports.html_report import export_html
from cert_audit.reports.rich_report import (
    DEFAULT_TOP_DEPT,
    DEFAULT_TOP_EMPLOYEE,
    DEFAULT_TOP_EXPIRING,
    RISK_COLOR,
    RULE_NAME_ZH,
    SEVERITY_COLOR,
    print_main,
    render_employee_panel,
    render_expiring_panel,
)

# 导入 Finding / RULE_IDS 用于 employee 子命令的 Finding 过滤
from cert_audit.rules.finding import (
    RULE_IDS,
    RULE_R1_MISSING,
    RULE_R2_EXPIRED,
    RULE_R3_MISMATCH,
    RULE_R4_UNAUTHORIZED,
    RULE_R5_CONFLICT,
    SEVERITIES,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    Finding,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------


#: 默认配置文件路径（相对项目根目录）
DEFAULT_CONFIG_PATH = Path("config/audit_config.yaml")

#: 默认数据目录（与 ConfigLoader.DEFAULT_DATA_DIR 一致）
DEFAULT_DATA_DIR = "data/mock"

#: 默认输出目录
DEFAULT_OUT_DIR = "reports"

#: 输出格式白名单
SUPPORTED_FORMATS = ("rich", "csv", "html")

#: 输出文件名模板（带日期戳，便于历史归档）
FINDINGS_CSV_NAME = "findings.csv"
SUMMARY_DEPT_CSV_NAME = "summary_by_department.csv"
SUMMARY_EMP_CSV_NAME = "summary_by_employee.csv"
HTML_REPORT_NAME = "audit_report.html"

#: CLI ``--today`` 解析格式
TODAY_FMT = "%Y-%m-%d"


# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------


def _parse_today(value: Optional[str]) -> date:
    """解析 ``--today`` / ``AUDIT_TODAY`` 参数；``None`` → :func:`date.today`。

    接受 ``YYYY-MM-DD`` 与 ``None``；非法字符串抛 :class:`click.BadParameter`。
    """
    if value is None:
        return date.today()
    s = str(value).strip()
    if not s:
        return date.today()
    try:
        return datetime.strptime(s, TODAY_FMT).date()
    except ValueError as exc:
        raise click.BadParameter(
            f"--today 必须是 {TODAY_FMT} 格式的日期，得到 {value!r}"
        ) from exc


def _resolve_today(
    today_arg: Optional[str],
    apply_env: bool = True,
) -> date:
    """``--today`` 参数优先级 > ``AUDIT_TODAY`` 环境变量 > 今日。"""
    if today_arg:
        return _parse_today(today_arg)
    if apply_env:
        env_today = os.environ.get("AUDIT_TODAY")
        if env_today:
            try:
                return _parse_today(env_today)
            except click.BadParameter as exc:
                click.echo(
                    f"[warn] AUDIT_TODAY={env_today!r} 不是 {TODAY_FMT} 格式，"
                    f"已忽略（{exc.message}）",
                    err=True,
                )
    return date.today()


def _load_pipeline(
    data_dir: Path,
    config: Config,
    today: date,
    enabled_rules: Optional[Sequence[str]] = None,
) -> tuple:
    """加载数据集 + 构建图谱 + 跑规则 + 评分，返回 5 元组。

    Parameters
    ----------
    data_dir:
        数据目录（已解析为 :class:`Path`）。
    config:
        已校验的 :class:`Config` 实例。
    today:
        基准日（影响 cert_lifecycle / R2 / R4 等时间敏感判定）。
    enabled_rules:
        启用规则子集；``None`` 表示全部 R1-R5。

    Returns
    -------
    ``(dataset, matrix, builder, engine, scoring_result, findings)``
    """
    # 1) 数据加载
    dataset = load_dataset(data_dir)
    if dataset.warnings:
        click.echo(
            f"[info] 数据集含 {len(dataset.warnings)} 条加载期 warning"
            f"（详见日志；不阻断体检）",
            err=True,
        )
        for w in dataset.warnings[:5]:
            click.echo(f"  - {w}", err=True)
        if len(dataset.warnings) > 5:
            click.echo(
                f"  ... 还有 {len(dataset.warnings) - 5} 条（详见 logs）",
                err=True,
            )

    # 2) 岗位-证书矩阵（含别名归一 + universal_certs 合并）
    matrix = PostCertMatrix.from_posts(
        dataset.posts,
        alias_map=config.alias_map,
        universal_certs=config.alias_map.universal_certs,
    )

    # 3) 图谱构建（含证书生命周期分类）
    builder = GraphBuilder.from_dataset(
        dataset,
        matrix,
        today=today,
        warn_days=config.warn_days,
    )

    # 4) 规则引擎
    engine = RuleEngine(
        dataset,
        matrix,
        builder,
        today=today,
        warn_days=config.warn_days,
        mutex_rules=config.mutex_rules_list(),
        enabled_rules=enabled_rules,
    )
    findings = engine.run_all()

    # 5) 风险评分
    scorer = ScoringEngine(
        dataset=dataset,
        weights=config.rule_weights,
        thresholds=config.risk_thresholds,
    )
    scoring_result = scorer.score(findings)

    return dataset, matrix, builder, engine, findings, scoring_result


def _highest_risk_band(scoring_result) -> str:
    """取全院最高风险档位（high / medium / low / none）。

    口径：遍历 ``scoring_result.by_department.values()`` 的 ``risk_band``，
    按 :data:`RISK_BANDS` 顺序取最大档位。
    """
    order = {RISK_HIGH: 3, RISK_MEDIUM: 2, RISK_LOW: 1, RISK_NONE: 0}
    if not scoring_result or not getattr(scoring_result, "by_department", None):
        return RISK_NONE
    best = RISK_NONE
    best_rank = -1
    for d in scoring_result.by_department.values():
        rb = getattr(d, "risk_band", RISK_NONE) or RISK_NONE
        rank = order.get(rb, 0)
        if rank > best_rank:
            best_rank = rank
            best = rb
    return best


def _exit_code_for_band(band: str) -> int:
    """风险档位 → 退出码（飞检 / CI 集成用）。

    * ``high`` / ``medium`` → ``2``（飞检前必须阻断）
    * ``low`` → ``1``（建议整改）
    * ``none`` / 其它 → ``0``
    """
    if band in (RISK_HIGH, RISK_MEDIUM):
        return 2
    if band == RISK_LOW:
        return 1
    return 0


def _resolve_formats(formats: Sequence[str]) -> tuple:
    """校验 + 展开 ``--format all`` / ``--format rich --format csv``。

    返回 ``tuple[str, ...]``（去重 + 保序）。
    """
    if not formats:
        return ("rich",)
    out = []
    for f in formats:
        f_norm = str(f).strip().lower()
        if f_norm == "all":
            for x in SUPPORTED_FORMATS:
                if x not in out:
                    out.append(x)
        elif f_norm in SUPPORTED_FORMATS:
            if f_norm not in out:
                out.append(f_norm)
        else:
            raise click.BadParameter(
                f"--format 取值必须是 {SUPPORTED_FORMATS} 或 'all' 之一，"
                f"得到 {f!r}"
            )
    return tuple(out)


def _ensure_dir(p: Path) -> Path:
    """确保目录存在；返回 :class:`Path` 便于链式调用。"""
    p.mkdir(parents=True, exist_ok=True)
    return p


# ---------------------------------------------------------------------------
# employee 子命令辅助
# ---------------------------------------------------------------------------


#: employee 子命令的证书状态颜色映射（VALID 绿 / EXPIRING_SOON 黄 / EXPIRED 红 /
#: INVALID_DATE 灰）
_CERT_STATUS_COLOR: Mapping[str, str] = {
    "valid": "green",
    "expiring_soon": "yellow",
    "expired": "red",
    "invalid_date": "bright_black",
}

#: 证书状态 → 中文标签
_CERT_STATUS_ZH: Mapping[str, str] = {
    "valid": "有效",
    "expiring_soon": "即将过期",
    "expired": "已过期",
    "invalid_date": "日期异常",
}

#: employee --json 输出的固定字段顺序（便于脚本集成）
_EMPLOYEE_JSON_KEYS: tuple = (
    "emp_id",
    "found",
    "name",
    "dept_id",
    "dept_name",
    "post_code",
    "post_name",
    "status",
    "post_start_date",
    "required_cert_types",
    "held_certs",
    "operated_equipment",
    "belonged_departments",
    "risk",
    "certificates",
    "equipment_access",
    "findings",
    "today",
)


def _employee_lookup_names(dataset: Dataset) -> dict:
    """构造 ``emp_id / dept_id → 中文名`` 索引（薄包装，与 rich_report 解耦）。"""
    result: dict = {"emp": {}, "dept": {}, "post": {}}
    if dataset is None:
        return result
    if hasattr(dataset, "employees") and dataset.employees is not None:
        df = dataset.employees
        if "emp_id" in df.columns and "name" in df.columns:
            for r in df[["emp_id", "name"]].itertuples(index=False):
                result["emp"][str(r.emp_id)] = str(r.name)
    if hasattr(dataset, "departments") and dataset.departments is not None:
        df = dataset.departments
        if "dept_id" in df.columns and "dept_name" in df.columns:
            for r in df[["dept_id", "dept_name"]].itertuples(index=False):
                result["dept"][str(r.dept_id)] = str(r.dept_name)
    if hasattr(dataset, "posts") and dataset.posts is not None:
        df = dataset.posts
        if "post_code" in df.columns and "post_name" in df.columns:
            for r in df[["post_code", "post_name"]].itertuples(index=False):
                result["post"][str(r.post_code)] = str(r.post_name)
    return result


def _employee_basic_panel(
    emp_id: str,
    profile: Mapping,
    scoring,
    name_lookup: Mapping,
) -> Panel:
    """渲染员工基本信息面板（来自 ``builder.query_employee`` + scoring）。"""

    body = Table.grid(padding=(0, 2))
    body.add_column(style="bold cyan", justify="right")
    body.add_column()

    if not profile.get("found"):
        body.add_row("员工 ID", emp_id)
        body.add_row("状态", Text("未找到该员工 ID（不在 employees.yaml）", style="red"))
        return Panel(body, title=f"[bold]员工画像 {emp_id}[/bold]", border_style="red", box=box.SIMPLE)

    emp_name = profile.get("name") or name_lookup["emp"].get(emp_id, "(未知)")
    dept_id = profile.get("dept_id") or "—"
    dept_name = name_lookup["dept"].get(dept_id, "")
    post_code = profile.get("post_code") or "—"
    post_name = name_lookup["post"].get(post_code, "")

    body.add_row("员工 ID", emp_id)
    body.add_row("姓名", emp_name)
    body.add_row("科室", f"{dept_id} {dept_name}".strip())
    body.add_row("岗位", f"{post_code} {post_name}".strip())
    body.add_row("员工状态", str(profile.get("status") or "—"))
    body.add_row("入岗日期", str(profile.get("post_start_date") or "—"))

    if scoring is not None and emp_id in scoring.by_employee:
        e = scoring.by_employee[emp_id]
        body.add_row("风险总分", f"{e.total_score:.2f}")
        body.add_row("Finding 数", str(e.finding_count))
        body.add_row(
            "风险档位",
            Text(e.risk_band, style=RISK_COLOR.get(e.risk_band, "white")),
        )
        rule_text = Text()
        for rid in RULE_IDS:
            cnt = e.by_rule.get(rid, {}).get("count", 0)
            if cnt:
                rule_text.append(f"{rid}({RULE_NAME_ZH.get(rid, rid)})×{cnt}  ")
        if rule_text.plain.strip():
            body.add_row("按规则", rule_text)
    else:
        body.add_row("风险总分", "—（无评分）")

    held = profile.get("held_certs") or []
    operated = profile.get("operated_equipment") or []
    body.add_row("持证数", f"{len(held)} 张")
    body.add_row("操作设备数", f"{len(operated)} 台")

    return Panel(
        body,
        title=f"[bold]员工画像 {emp_id}[/bold]",
        border_style="magenta",
        box=box.SIMPLE,
    )


def _employee_certs_panel(
    emp_id: str,
    builder: GraphBuilder,
    dataset: Dataset,
    today: date,
    warn_days: int,
) -> Panel:
    """渲染员工证书状态表：包含每张证的 cert_id / 类型 / 状态 / 剩余天数。"""

    table = Table(
        title=f"{emp_id} — 证书状态（基于 {today.isoformat()}）",
        title_style="bold",
        box=box.SIMPLE_HEAVY,
        show_lines=False,
    )
    table.add_column("证书 ID", width=8)
    table.add_column("证书编号", width=20)
    table.add_column("类型", width=18)
    table.add_column("发证日", width=12)
    table.add_column("到期日", width=12)
    table.add_column("剩余天数", justify="right", width=10)
    table.add_column("状态", justify="center", width=10)

    # 1) 取 employee → HOLDS → cert_ids
    held_cert_ids = builder.neighbors(emp_id, kind=NodeKind.CERTIFICATE) or []
    if not held_cert_ids:
        table.add_row("—", "—", "(无证书)", "—", "—", "—", "—")
        return Panel(table, title="[bold]证书状态[/bold]", border_style="cyan", box=box.SIMPLE)

    # 2) 从 dataset.certificates 取每张证的元数据
    cert_df = dataset.certificates if dataset is not None else None
    rows: List[dict] = []
    if cert_df is not None and not cert_df.empty:
        for cert_id in held_cert_ids:
            sub = cert_df.loc[cert_df["cert_id"] == cert_id]
            if sub.empty:
                continue
            row = sub.iloc[0]
            exp = row.get("expire_date")
            if hasattr(exp, "date") and not isinstance(exp, date):
                try:
                    exp_date = exp.date() if hasattr(exp, "date") else None
                except Exception:  # pragma: no cover
                    exp_date = None
            elif isinstance(exp, date):
                exp_date = exp
            else:
                exp_date = None
            cls = classify(exp_date, today=today, warn_days=warn_days, cert_id=cert_id)
            issue = row.get("issue_date")
            issue_label = str(issue)[:10] if issue is not None and not pd_isna(issue) else "—"
            expire_label = str(exp)[:10] if exp is not None and not pd_isna(exp) else "—"
            days_label = "—"
            if cls.days_to_expiry is not None:
                days_label = f"{cls.days_to_expiry} 天"
            rows.append(
                {
                    "cert_id": str(row.get("cert_id") or "—"),
                    "cert_no": str(row.get("cert_no") or "—"),
                    "cert_type": str(row.get("cert_type") or "—"),
                    "issue_label": issue_label,
                    "expire_label": expire_label,
                    "days_label": days_label,
                    "status_value": cls.status.value,
                    "status_zh": _CERT_STATUS_ZH.get(cls.status.value, cls.status.value),
                    "color": _CERT_STATUS_COLOR.get(cls.status.value, "white"),
                    "expire_sort": cls.days_to_expiry if cls.days_to_expiry is not None else -99999,
                }
            )

    if not rows:
        table.add_row("—", "—", "(dataset 中未匹配到证书)", "—", "—", "—", "—")
        return Panel(table, title="[bold]证书状态[/bold]", border_style="cyan", box=box.SIMPLE)

    # 3) 排序：按剩余天数升序（过期最大负数优先 → 即将过期 → 有效）
    rows.sort(key=lambda r: r["expire_sort"])
    for r in rows:
        table.add_row(
            r["cert_id"],
            r["cert_no"],
            r["cert_type"],
            r["issue_label"],
            r["expire_label"],
            r["days_label"],
            Text(r["status_zh"], style=r["color"]),
        )

    return Panel(table, title="[bold]证书状态[/bold]", border_style="cyan", box=box.SIMPLE)


def _employee_access_panel(
    emp_id: str,
    dataset: Dataset,
    top_n: int = 10,
) -> Panel:
    """渲染员工近期设备访问表（按时间戳降序，取最近 N 条）。"""

    table = Table(
        title=f"{emp_id} — 近期设备访问（最近 {top_n} 条）",
        title_style="bold",
        box=box.SIMPLE_HEAVY,
        show_lines=False,
    )
    table.add_column("时间戳", width=20)
    table.add_column("设备", width=12)
    table.add_column("操作类型", width=10)
    table.add_column("结果", width=10)
    table.add_column("备注", style="white")

    if dataset is None or dataset.equipment_access is None or dataset.equipment_access.empty:
        table.add_row("—", "—", "—", "(无访问日志)", "—")
        return Panel(table, title="[bold]设备访问[/bold]", border_style="blue", box=box.SIMPLE)

    df = dataset.equipment_access
    if "emp_id" in df.columns:
        sub = df.loc[df["emp_id"] == emp_id]
    else:
        sub = df.iloc[0:0]
    if sub.empty:
        table.add_row("—", "—", "—", "(无该员工访问记录)", "—")
        return Panel(table, title="[bold]设备访问[/bold]", border_style="blue", box=box.SIMPLE)

    # 排序：按 timestamp 降序
    if "timestamp" in sub.columns:
        try:
            sub = sub.sort_values("timestamp", ascending=False)
        except Exception:  # pragma: no cover
            pass
    head = sub.head(top_n)
    for r in head.to_dict(orient="records"):
        ts = r.get("timestamp")
        ts_label = str(ts)[:19] if ts is not None and not pd_isna(ts) else "—"
        op = str(r.get("op_type") or "—")
        result = str(r.get("result") or "—")
        result_color = (
            "green" if result == "success" else "red" if result == "denied" else "yellow"
        )
        table.add_row(
            ts_label,
            str(r.get("equipment_id") or "—"),
            op,
            Text(result, style=result_color),
            str(r.get("remark") or "")[:60],
        )

    return Panel(table, title="[bold]设备访问[/bold]", border_style="blue", box=box.SIMPLE)


def _employee_findings_panel(
    emp_id: str,
    findings: Sequence[Finding],
) -> Panel:
    """渲染员工相关 Finding 表（按严重度 → rule_id → cert_id 排序）。"""

    table = Table(
        title=f"{emp_id} — 相关 Finding",
        title_style="bold",
        box=box.SIMPLE_HEAVY,
        show_lines=False,
    )
    table.add_column("规则", width=6)
    table.add_column("严重度", justify="center", width=8)
    table.add_column("证书/设备", width=14)
    table.add_column("说明", style="white")

    emp_findings = [f for f in findings if f.emp_id == emp_id]
    if not emp_findings:
        table.add_row("—", "—", "—", "(无相关 Finding)")
        return Panel(
            table,
            title="[bold]相关 Finding[/bold]",
            border_style="green",
            box=box.SIMPLE,
        )

    sev_rank = {SEVERITY_HIGH: 0, SEVERITY_MEDIUM: 1, SEVERITY_LOW: 2}
    rule_order = {rid: idx for idx, rid in enumerate(RULE_IDS)}
    ordered = sorted(
        emp_findings,
        key=lambda f: (sev_rank.get(f.severity, 99), rule_order.get(f.rule_id, 99), f.cert_id or ""),
    )
    for f in ordered:
        obj = f.cert_id or "—"
        if not obj or obj == "—":
            extra_obj = f.extra.get("equipment_id") if isinstance(f.extra, Mapping) else None
            if extra_obj:
                obj = str(extra_obj)
        message = f.message
        if len(message) > 60:
            message = message[:59] + "…"
        table.add_row(
            f.rule_id,
            Text(f.severity, style=SEVERITY_COLOR.get(f.severity, "white")),
            obj,
            message,
        )

    border = (
        "red" if any(f.severity == SEVERITY_HIGH for f in emp_findings)
        else "yellow" if any(f.severity == SEVERITY_MEDIUM for f in emp_findings)
        else "green"
    )
    return Panel(
        table,
        title=f"[bold]相关 Finding（{len(emp_findings)} 条）[/bold]",
        border_style=border,
        box=box.SIMPLE,
    )


def _employee_to_dict(
    emp_id: str,
    profile: Mapping,
    builder: GraphBuilder,
    dataset: Dataset,
    scoring,
    findings: Sequence[Finding],
    today: date,
    warn_days: int,
) -> dict:
    """``--json`` 输出的结构化数据（字段顺序固定，便于脚本集成）。"""

    out: dict = {k: None for k in _EMPLOYEE_JSON_KEYS}
    out["emp_id"] = emp_id
    out["found"] = bool(profile.get("found"))
    out["today"] = today.isoformat()
    out["warn_days"] = int(warn_days)

    if not profile.get("found"):
        out["findings"] = []
        out["certificates"] = []
        out["equipment_access"] = []
        return out

    name_lookup = _employee_lookup_names(dataset)
    out["name"] = profile.get("name")
    out["dept_id"] = profile.get("dept_id")
    out["dept_name"] = name_lookup["dept"].get(profile.get("dept_id") or "", None)
    out["post_code"] = profile.get("post_code")
    out["post_name"] = name_lookup["post"].get(profile.get("post_code") or "", None)
    out["status"] = profile.get("status")
    out["post_start_date"] = (
        str(profile.get("post_start_date")) if profile.get("post_start_date") else None
    )
    out["required_cert_types"] = list(profile.get("required_certs") or [])
    out["held_certs"] = list(profile.get("held_certs") or [])
    out["operated_equipment"] = list(profile.get("operated_equipment") or [])
    out["belonged_departments"] = list(profile.get("belonged_departments") or [])

    if scoring is not None and emp_id in scoring.by_employee:
        e = scoring.by_employee[emp_id]
        out["risk"] = e.to_dict()
    else:
        out["risk"] = None

    # certificates 列表
    cert_records: List[dict] = []
    cert_df = dataset.certificates if dataset is not None else None
    for cert_id in out["held_certs"]:
        if cert_df is None or cert_df.empty:
            continue
        sub = cert_df.loc[cert_df["cert_id"] == cert_id]
        if sub.empty:
            continue
        row = sub.iloc[0]
        exp = row.get("expire_date")
        if hasattr(exp, "date") and not isinstance(exp, date):
            try:
                exp_date = exp.date() if hasattr(exp, "date") else None
            except Exception:  # pragma: no cover
                exp_date = None
        elif isinstance(exp, date):
            exp_date = exp
        else:
            exp_date = None
        cls = classify(exp_date, today=today, warn_days=warn_days, cert_id=cert_id)
        cert_records.append(
            {
                "cert_id": cert_id,
                "cert_no": str(row.get("cert_no") or ""),
                "cert_type": str(row.get("cert_type") or ""),
                "issue_date": str(row.get("issue_date") or "")[:10] or None,
                "expire_date": str(exp)[:10] if exp is not None and not pd_isna(exp) else None,
                "days_to_expiry": cls.days_to_expiry,
                "status": cls.status.value,
            }
        )
    out["certificates"] = cert_records

    # equipment_access 列表
    access_records: List[dict] = []
    if dataset is not None and dataset.equipment_access is not None and not dataset.equipment_access.empty:
        df = dataset.equipment_access
        if "emp_id" in df.columns:
            sub = df.loc[df["emp_id"] == emp_id]
            if "timestamp" in sub.columns:
                try:
                    sub = sub.sort_values("timestamp", ascending=False)
                except Exception:  # pragma: no cover
                    pass
            for r in sub.to_dict(orient="records"):
                access_records.append(
                    {
                        "access_id": str(r.get("access_id") or ""),
                        "equipment_id": str(r.get("equipment_id") or ""),
                        "op_type": str(r.get("op_type") or ""),
                        "timestamp": str(r.get("timestamp") or "")[:19] or None,
                        "result": str(r.get("result") or ""),
                        "remark": str(r.get("remark") or ""),
                    }
                )
    out["equipment_access"] = access_records

    # findings 列表
    out["findings"] = [
        f.to_dict() for f in findings if f.emp_id == emp_id
    ]

    return out


def pd_isna(value) -> bool:
    """``pd.isna`` 的极简代理（不引入 pandas 顶层 import）。"""
    try:
        import pandas as pd  # 局部 import 避免顶层依赖

        return bool(pd.isna(value))
    except Exception:  # pragma: no cover
        return False


# ---------------------------------------------------------------------------
# click 群组
# ---------------------------------------------------------------------------


@click.group(name="cert_audit", help="医务人员证书-岗位-权限图谱合规体检器。")
@click.option(
    "-v",
    "--verbose",
    is_flag=True,
    default=False,
    help="输出 DEBUG 级日志（默认 WARNING）。",
)
def main_cli(verbose: bool) -> None:
    """click 群组入口；仅做日志初始化 + 全局状态。"""
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
        force=True,
    )
    logger.debug("cert_audit CLI 启动 (verbose=%s)", verbose)


# ---------------------------------------------------------------------------
# audit 子命令
# ---------------------------------------------------------------------------


@main_cli.command(name="audit", help="跑一次完整体检：数据 → 图谱 → 规则 → 评分 → 报告。")
@click.option(
    "--data",
    "data_dir",
    type=click.Path(exists=False, file_okay=False, dir_okay=True, path_type=Path),
    default=None,
    help=f"数据目录（默认取 Config.data_dir，缺省 {DEFAULT_DATA_DIR}）。",
)
@click.option(
    "--config",
    "config_path",
    type=click.Path(exists=False, file_okay=True, dir_okay=False, path_type=Path),
    default=DEFAULT_CONFIG_PATH,
    show_default=True,
    help="YAML 配置文件路径（不存在时使用纯默认 + 环境变量覆盖）。",
)
@click.option(
    "--out",
    "out_dir",
    type=click.Path(exists=False, file_okay=False, dir_okay=True, path_type=Path),
    default=None,
    help=f"报告输出目录（默认取 Config.out_dir，缺省 {DEFAULT_OUT_DIR}）。",
)
@click.option(
    "--format",
    "formats",
    multiple=True,
    type=click.Choice([*SUPPORTED_FORMATS, "all"], case_sensitive=False),
    default=("rich",),
    show_default=True,
    help="输出格式（可多次指定；'all' = rich + csv + html）。",
)
@click.option(
    "--today",
    "today",
    type=str,
    default=None,
    help=f"体检基准日（{TODAY_FMT}；默认今日或环境变量 AUDIT_TODAY）。",
)
@click.option(
    "--rules",
    "rules",
    type=str,
    default=None,
    help='启用规则子集（如 "R1,R2,R4"），默认 R1-R5 全开。',
)
def cmd_audit(
    data_dir: Optional[Path],
    config_path: Path,
    out_dir: Optional[Path],
    formats: Sequence[str],
    today: Optional[str],
    rules: Optional[str],
) -> None:
    """audit 子命令：完整体检流水线 + 多格式输出。"""
    # ---- 配置加载 ----
    try:
        config = load_config(config_path)
    except (ConfigLoadError, ConfigValidationError) as exc:
        click.echo(f"[error] 配置加载失败：{exc}", err=True)
        sys.exit(2)

    # ---- 解析数据目录与输出目录 ----
    data_dir = data_dir if data_dir is not None else Path(config.data_dir)
    if not data_dir.exists() or not data_dir.is_dir():
        click.echo(
            f"[error] 数据目录不存在或不是目录：{data_dir}",
            err=True,
        )
        sys.exit(2)
    out_dir = out_dir if out_dir is not None else Path(config.out_dir)

    # ---- today / formats / rules 解析 ----
    try:
        today_d = _resolve_today(today)
        resolved_formats = _resolve_formats(formats)
    except click.BadParameter as exc:
        click.echo(f"[error] 参数解析失败：{exc.message}", err=True)
        sys.exit(2)

    enabled_rules: Optional[Sequence[str]] = None
    if rules:
        enabled_rules = tuple(
            r.strip().upper() for r in rules.split(",") if r.strip()
        )

    # ---- 跑流水线 ----
    click.echo(
        f"[info] audit 启动：data={data_dir}, config={config_path}, "
        f"today={today_d.isoformat()}, formats={resolved_formats}",
        err=True,
    )
    try:
        (
            dataset,
            _matrix,
            builder,
            _engine,
            findings,
            scoring_result,
        ) = _load_pipeline(
            data_dir=data_dir,
            config=config,
            today=today_d,
            enabled_rules=enabled_rules,
        )
    except (DatasetLoadError, DatasetTooSmallError, RuleEngineError) as exc:
        click.echo(f"[error] 体检流水线失败：{exc}", err=True)
        sys.exit(2)

    # ---- 输出 ----
    highest = _highest_risk_band(scoring_result)
    exit_code = _exit_code_for_band(highest)

    if "rich" in resolved_formats:
        try:
            print_main(
                findings=findings,
                scoring=scoring_result,
                today=today_d,
                dataset=dataset,
                top_dept=DEFAULT_TOP_DEPT,
                top_employee=DEFAULT_TOP_EMPLOYEE,
                top_expiring=DEFAULT_TOP_EXPIRING,
                warn_days=config.warn_days,
                title=(
                    f"医务人员证书-岗位-权限图谱合规体检 "
                    f"({today_d.isoformat()})"
                ),
            )
        except Exception as exc:  # pragma: no cover - 终端渲染兜底
            click.echo(f"[warn] Rich 渲染失败：{exc}", err=True)

    csv_findings_path: Optional[Path] = None
    csv_summary_path: Optional[Path] = None
    csv_emp_path: Optional[Path] = None
    html_path: Optional[Path] = None

    if "csv" in resolved_formats:
        _ensure_dir(out_dir)
        try:
            csv_findings_path = export_findings_csv(
                findings, out_dir / FINDINGS_CSV_NAME, dataset=dataset, today=today_d
            )
            csv_summary_path = export_summary_csv(
                scoring_result.by_department,
                out_dir / SUMMARY_DEPT_CSV_NAME,
                dataset=dataset,
            )
            csv_emp_path = export_summary_by_employee_csv(
                scoring_result.by_employee,
                out_dir / SUMMARY_EMP_CSV_NAME,
                dataset=dataset,
            )
            click.echo(
                f"[info] CSV 已导出：\n"
                f"  - {csv_findings_path}\n"
                f"  - {csv_summary_path}\n"
                f"  - {csv_emp_path}",
                err=True,
            )
        except Exception as exc:  # pragma: no cover - CSV 写入兜底
            click.echo(f"[warn] CSV 导出失败：{exc}", err=True)

    if "html" in resolved_formats:
        _ensure_dir(out_dir)
        try:
            html_path = export_html(
                findings=findings,
                scoring=scoring_result,
                builder=builder,
                dataset=dataset,
                out_path=out_dir / HTML_REPORT_NAME,
                today=today_d,
                top_dept=DEFAULT_TOP_DEPT,
                weights=config.rule_weights,
            )
            click.echo(f"[info] HTML 报告已导出：{html_path}", err=True)
        except Exception as exc:  # pragma: no cover - HTML 写入兜底
            click.echo(f"[warn] HTML 导出失败：{exc}", err=True)

    # ---- 退出码 ----
    click.echo(
        f"[info] audit 完成：findings={len(findings)}, "
        f"highest_risk_band={highest}, exit_code={exit_code}",
        err=True,
    )
    sys.exit(exit_code)


# ---------------------------------------------------------------------------
# employee 子命令
# ---------------------------------------------------------------------------


#: ``employee`` 子命令的退出码：当员工 ID 不存在时使用 3（区别于 audit 的 2）
EXIT_EMPLOYEE_NOT_FOUND = 3


@main_cli.command(
    name="employee",
    help="单员工画像：基本信息 / 证书状态 / 设备访问 / 相关 Finding。",
)
@click.argument(
    "emp_id",
    type=str,
)
@click.option(
    "--data",
    "data_dir",
    type=click.Path(exists=False, file_okay=False, dir_okay=True, path_type=Path),
    default=None,
    help=f"数据目录（默认取 Config.data_dir，缺省 {DEFAULT_DATA_DIR}）。",
)
@click.option(
    "--config",
    "config_path",
    type=click.Path(exists=False, file_okay=True, dir_okay=False, path_type=Path),
    default=DEFAULT_CONFIG_PATH,
    show_default=True,
    help="YAML 配置文件路径（不存在时使用纯默认 + 环境变量覆盖）。",
)
@click.option(
    "--today",
    "today",
    type=str,
    default=None,
    help=f"体检基准日（{TODAY_FMT}；默认今日或环境变量 AUDIT_TODAY）。",
)
@click.option(
    "--access-top",
    "access_top",
    type=int,
    default=10,
    show_default=True,
    help="设备访问表展示的最大条数（按时间戳降序）。",
)
@click.option(
    "--json",
    "as_json",
    is_flag=True,
    default=False,
    help="输出 JSON（结构化字段，便于脚本集成）。",
)
def cmd_employee(
    emp_id: str,
    data_dir: Optional[Path],
    config_path: Path,
    today: Optional[str],
    access_top: int,
    as_json: bool,
) -> None:
    """employee 子命令：单人画像（谈话 / 整改通知用）。

    \b
    使用示例：
        python -m cert_audit employee E0001
        python -m cert_audit employee E0001 --json
        python -m cert_audit employee E0001 --today 2026-06-01

    \b
    退出码：
        0 — 渲染成功；
        2 — 体检流水线 / 数据加载失败；
        3 — 员工 ID 不存在（不同于 audit 的 2）。
    """
    # ---- 参数校验 ----
    if not emp_id or not emp_id.strip():
        click.echo("[error] emp_id 不能为空", err=True)
        sys.exit(2)
    if access_top < 0:
        click.echo(f"[error] --access-top 必须 ≥ 0，得到 {access_top}", err=True)
        sys.exit(2)

    # ---- 配置加载 ----
    try:
        config = load_config(config_path)
    except (ConfigLoadError, ConfigValidationError) as exc:
        click.echo(f"[error] 配置加载失败：{exc}", err=True)
        sys.exit(2)

    # ---- 数据目录 ----
    data_dir = data_dir if data_dir is not None else Path(config.data_dir)
    if not data_dir.exists() or not data_dir.is_dir():
        click.echo(
            f"[error] 数据目录不存在或不是目录：{data_dir}",
            err=True,
        )
        sys.exit(2)

    # ---- today ----
    try:
        today_d = _resolve_today(today)
    except click.BadParameter as exc:
        click.echo(f"[error] 参数解析失败：{exc.message}", err=True)
        sys.exit(2)

    # ---- 跑流水线 ----
    click.echo(
        f"[info] employee {emp_id} 启动：data={data_dir}, config={config_path}, "
        f"today={today_d.isoformat()}, json={as_json}",
        err=True,
    )
    try:
        (
            dataset,
            _matrix,
            builder,
            _engine,
            findings,
            scoring_result,
        ) = _load_pipeline(
            data_dir=data_dir,
            config=config,
            today=today_d,
            enabled_rules=None,
        )
    except (DatasetLoadError, DatasetTooSmallError, RuleEngineError) as exc:
        click.echo(f"[error] 体检流水线失败：{exc}", err=True)
        sys.exit(2)

    # ---- 查员工画像 ----
    profile = builder.query_employee(emp_id)
    if not profile.get("found"):
        if as_json:
            payload = _employee_to_dict(
                emp_id, profile, builder, dataset, scoring_result, findings,
                today=today_d, warn_days=config.warn_days,
            )
            click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            click.echo(
                f"[error] 员工 ID 不存在：{emp_id}（employees.yaml 中未找到）",
                err=True,
            )
        sys.exit(EXIT_EMPLOYEE_NOT_FOUND)

    # ---- JSON 输出 ----
    if as_json:
        payload = _employee_to_dict(
            emp_id, profile, builder, dataset, scoring_result, findings,
            today=today_d, warn_days=config.warn_days,
        )
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        sys.exit(0)

    # ---- Rich 渲染：四块面板 ----
    name_lookup = _employee_lookup_names(dataset)
    panels = [
        _employee_basic_panel(emp_id, profile, scoring_result, name_lookup),
        _employee_certs_panel(emp_id, builder, dataset, today_d, config.warn_days),
        _employee_access_panel(emp_id, dataset, top_n=access_top),
        _employee_findings_panel(emp_id, findings),
    ]
    console = Console()
    console.print(
        Panel(
            Text(
                f"员工画像 {emp_id} — {today_d.isoformat()}",
                style="bold white on blue",
                justify="center",
            ),
            border_style="blue",
            box=box.DOUBLE,
        )
    )
    console.print(Group(*panels))

    emp_findings_count = sum(1 for f in findings if f.emp_id == emp_id)
    click.echo(
        f"[info] employee {emp_id} 完成：related_findings={emp_findings_count}",
        err=True,
    )
    sys.exit(0)


# ---------------------------------------------------------------------------
# expiring-soon 子命令辅助
# ---------------------------------------------------------------------------


#: expiring-soon 子命令的 CSV 输出文件名（带日期戳）
EXPIRING_CSV_NAME = "expiring_soon_{today}.csv"


def _build_dept_manager_lookup(dataset: Dataset) -> dict:
    """构造 ``dept_id → (manager_emp_id, manager_name)`` 索引。

    ``departments.yaml`` 每行含 ``manager``（FK → employees.emp_id）。
    复证联系人 = 科主任姓名 + emp_id，便于医务科 / 信息科派单。
    """
    result: dict = {}
    if dataset is None:
        return result
    if hasattr(dataset, "departments") and dataset.departments is not None:
        df = dataset.departments
        if "dept_id" in df.columns and "manager" in df.columns:
            emp_name_lookup = {}
            if hasattr(dataset, "employees") and dataset.employees is not None:
                emp_df = dataset.employees
                if "emp_id" in emp_df.columns and "name" in emp_df.columns:
                    for r in emp_df[["emp_id", "name"]].itertuples(index=False):
                        emp_name_lookup[str(r.emp_id)] = str(r.name)
            for r in df[["dept_id", "manager"]].itertuples(index=False):
                mgr_id = str(r.manager or "").strip()
                mgr_name = emp_name_lookup.get(mgr_id, "")
                result[str(r.dept_id)] = (mgr_id, mgr_name)
    return result


def _render_expiring_table(
    df_expiring,
    dataset: Dataset,
    days: int,
    today: date,
    dept_filter: Optional[str],
    cert_type_filter: Optional[str],
    top_n: int,
) -> Table:
    """渲染「即将过期证书 + 复证联系人」Rich 表格（expiring-soon CLI 专用）。

    表头：排名 / 员工 ID / 姓名 / 科室 / 岗位 / 证书 ID / 类型 / 到期日 /
    剩余天数 / 复证联系人。

    排序：按 ``days_to_expiry`` 升序（最近过期在前）。
    """
    manager_lookup = _build_dept_manager_lookup(dataset)
    name_lookup = _employee_lookup_names(dataset)

    table = Table(
        title=(
            f"即将过期证书预警（≤ {days} 天，"
            f"基准日 {today.isoformat()}）"
            + (f" — 科室 {dept_filter}" if dept_filter else "")
            + (f" — 类型 {cert_type_filter}" if cert_type_filter else "")
        ),
        title_style="bold",
        box=box.SIMPLE_HEAVY,
        show_lines=False,
    )
    table.add_column("排名", justify="right", style="bold", width=4)
    table.add_column("员工 ID", width=8)
    table.add_column("姓名", style="cyan", width=10)
    table.add_column("科室", width=8)
    table.add_column("岗位", width=14)
    table.add_column("证书 ID", width=8)
    table.add_column("类型", width=18)
    table.add_column("到期日", width=12)
    table.add_column("剩余天数", justify="right", width=8)
    table.add_column("复证联系人", style="magenta")

    if df_expiring is None or df_expiring.empty:
        table.add_row("—", "—", "—", "—", "—", "—", "(无即将过期)", "—", "—", "—")
        return table

    # 客户端过滤（与 export_expiring_csv 保持一致口径）
    sub = df_expiring
    if dept_filter and "emp_id" in sub.columns:
        if dataset is not None and hasattr(dataset, "employees") and dataset.employees is not None:
            emp_df = dataset.employees
            if "emp_id" in emp_df.columns and "dept_id" in emp_df.columns:
                target_emps = set(
                    str(eid) for eid in emp_df.loc[
                        emp_df["dept_id"].astype(str) == dept_filter, "emp_id"
                    ].tolist()
                )
                sub = sub.loc[sub["emp_id"].astype(str).isin(target_emps)]
    if cert_type_filter and "cert_type" in sub.columns:
        sub = sub.loc[sub["cert_type"].astype(str).str.upper() == cert_type_filter.upper()]

    if sub.empty:
        table.add_row("—", "—", "—", "—", "—", "—", "(过滤后无结果)", "—", "—", "—")
        return table

    sub = sub.head(top_n) if top_n and top_n > 0 else sub

    for idx, row in enumerate(sub.itertuples(index=False), 1):
        emp_id = str(getattr(row, "emp_id", "—"))
        cert_id = str(getattr(row, "cert_id", "—"))
        cert_type = str(getattr(row, "cert_type", "—"))
        exp = getattr(row, "expire_date", None)
        exp_label = str(exp)[:10] if exp is not None and not pd_isna(exp) else "—"
        days_left = getattr(row, "days_to_expiry", None)
        days_label = "—"
        if days_left is not None and not pd_isna(days_left):
            try:
                days_label = f"{int(days_left)} 天"
            except (ValueError, TypeError):
                days_label = str(days_left)

        # 员工姓名 / 科室 / 岗位
        emp_name = name_lookup["emp"].get(emp_id, "(未知)")
        dept_id = "—"
        post_code = "—"
        post_name = ""
        if dataset is not None and hasattr(dataset, "employees") and dataset.employees is not None:
            emp_df = dataset.employees
            if "emp_id" in emp_df.columns:
                hit = emp_df.loc[emp_df["emp_id"].astype(str) == emp_id]
                if not hit.empty:
                    erow = hit.iloc[0]
                    dept_id = str(erow.get("dept_id", "—") or "—")
                    post_code = str(erow.get("post_code", "—") or "—")
                    post_name = name_lookup["post"].get(post_code, "")
        dept_name = name_lookup["dept"].get(dept_id, "")

        # 复证联系人（科室主任）
        mgr_id, mgr_name = manager_lookup.get(dept_id, ("", ""))
        if mgr_id and mgr_name:
            contact_label = f"{mgr_name}（{mgr_id}）"
        elif mgr_id:
            contact_label = mgr_id
        else:
            contact_label = "—"

        table.add_row(
            str(idx),
            emp_id,
            emp_name,
            f"{dept_id} {dept_name}".strip(),
            f"{post_code} {post_name}".strip(),
            cert_id,
            cert_type,
            exp_label,
            days_label,
            contact_label,
        )
    return table


# ---------------------------------------------------------------------------
# expiring-soon 子命令
# ---------------------------------------------------------------------------


#: 默认预警窗口（与 cert_lifecycle.DEFAULT_WARN_DAYS 一致）
DEFAULT_EXPIRING_DAYS = DEFAULT_WARN_DAYS

#: expiring-soon 默认展示条数
DEFAULT_EXPIRING_TOP = 50


@main_cli.command(
    name="expiring-soon",
    help="即将过期证书预警：列出未来 N 天内到期的证书（含复证联系人）。",
)
@click.option(
    "--data",
    "data_dir",
    type=click.Path(exists=False, file_okay=False, dir_okay=True, path_type=Path),
    default=None,
    help=f"数据目录（默认取 Config.data_dir，缺省 {DEFAULT_DATA_DIR}）。",
)
@click.option(
    "--config",
    "config_path",
    type=click.Path(exists=False, file_okay=True, dir_okay=False, path_type=Path),
    default=DEFAULT_CONFIG_PATH,
    show_default=True,
    help="YAML 配置文件路径（不存在时使用纯默认 + 环境变量覆盖）。",
)
@click.option(
    "--today",
    "today",
    type=str,
    default=None,
    help=f"体检基准日（{TODAY_FMT}；默认今日或环境变量 AUDIT_TODAY）。",
)
@click.option(
    "--days",
    "days",
    type=int,
    default=DEFAULT_EXPIRING_DAYS,
    show_default=True,
    help="预警窗口天数（默认 90 天；与 Config.warn_days 无关，本参数优先）。",
)
@click.option(
    "--dept",
    "dept",
    type=str,
    default=None,
    help="仅显示指定科室员工的即将过期证书（如 D002）。",
)
@click.option(
    "--type",
    "cert_type",
    type=str,
    default=None,
    help='仅显示指定证书类型（如 "PRACTICE_LICENSE"）；不区分大小写。',
)
@click.option(
    "--top",
    "top",
    type=int,
    default=DEFAULT_EXPIRING_TOP,
    show_default=True,
    help="终端表格最多展示的行数；0 表示不限制。",
)
@click.option(
    "--csv",
    "csv_path",
    type=click.Path(exists=False, file_okay=True, dir_okay=False, path_type=Path),
    default=None,
    help="可选 CSV 导出路径；不指定则仅打印 Rich 表格。",
)
@click.option(
    "--out",
    "out_dir",
    type=click.Path(exists=False, file_okay=False, dir_okay=True, path_type=Path),
    default=None,
    help="若 --csv 为相对文件名且未指定 --out 时，输出目录（默认取 Config.out_dir）。",
)
def cmd_expiring_soon(
    data_dir: Optional[Path],
    config_path: Path,
    today: Optional[str],
    days: int,
    dept: Optional[str],
    cert_type: Optional[str],
    top: int,
    csv_path: Optional[Path],
    out_dir: Optional[Path],
) -> None:
    """expiring-soon 子命令：复证台账专用入口。

    \b
    使用示例：
        python -m cert_audit expiring-soon
        python -m cert_audit expiring-soon --days 60
        python -m cert_audit expiring-soon --dept D002
        python -m cert_audit expiring-soon --type PRACTICE_LICENSE
        python -m cert_audit expiring-soon --csv reports/expiring_soon_20260613.csv

    \b
    退出码：
        0 — 命令执行成功（无论是否存在即将过期证书）；
        2 — 参数错误 / 数据加载失败 / CSV 导出失败。
    """
    # ---- 参数校验 ----
    if days is None or days < 0:
        click.echo(f"[error] --days 必须 ≥ 0，得到 {days}", err=True)
        sys.exit(2)
    if top is None or top < 0:
        click.echo(f"[error] --top 必须 ≥ 0，得到 {top}", err=True)
        sys.exit(2)

    # ---- 配置加载 ----
    try:
        config = load_config(config_path)
    except (ConfigLoadError, ConfigValidationError) as exc:
        click.echo(f"[error] 配置加载失败：{exc}", err=True)
        sys.exit(2)

    # ---- 数据目录 ----
    data_dir = data_dir if data_dir is not None else Path(config.data_dir)
    if not data_dir.exists() or not data_dir.is_dir():
        click.echo(
            f"[error] 数据目录不存在或不是目录：{data_dir}",
            err=True,
        )
        sys.exit(2)

    # ---- today ----
    try:
        today_d = _resolve_today(today)
    except click.BadParameter as exc:
        click.echo(f"[error] 参数解析失败：{exc.message}", err=True)
        sys.exit(2)

    # ---- 数据加载 ----
    try:
        dataset = load_dataset(data_dir)
    except (DatasetLoadError, DatasetTooSmallError) as exc:
        click.echo(f"[error] 数据加载失败：{exc}", err=True)
        sys.exit(2)

    # ---- 取即将过期证书 ----
    df_expiring = list_expiring(dataset.certificates, today_d, days=days)

    # ---- 客户端过滤（用于终端展示）----
    def _client_filter(df):
        sub = df
        if dept and "emp_id" in sub.columns:
            if hasattr(dataset, "employees") and dataset.employees is not None:
                emp_df = dataset.employees
                if "emp_id" in emp_df.columns and "dept_id" in emp_df.columns:
                    target = set(
                        str(e) for e in emp_df.loc[
                            emp_df["dept_id"].astype(str) == dept, "emp_id"
                        ].tolist()
                    )
                    sub = sub.loc[sub["emp_id"].astype(str).isin(target)]
        if cert_type and "cert_type" in sub.columns:
            sub = sub.loc[sub["cert_type"].astype(str).str.upper() == cert_type.upper()]
        return sub

    df_filtered = _client_filter(df_expiring)
    rows_after_filter = len(df_filtered)

    # ---- 渲染 ----
    console = Console()
    console.print(
        Panel(
            Text(
                f"复证台账 — 即将过期证书预警 ({today_d.isoformat()})",
                style="bold white on blue",
                justify="center",
            ),
            border_style="blue",
            box=box.DOUBLE,
        )
    )
    console.print(
        Text(
            f"数据目录: {data_dir} | 窗口: ≤ {days} 天 | 过滤: "
            f"{'科室=' + dept if dept else '全部科室'} | "
            f"{'类型=' + cert_type if cert_type else '全部类型'} | "
            f"命中: {rows_after_filter} 条 / 共 {len(df_expiring)} 条",
            style="cyan",
        )
    )

    table = _render_expiring_table(
        df_expiring=df_expiring,
        dataset=dataset,
        days=days,
        today=today_d,
        dept_filter=dept,
        cert_type_filter=cert_type,
        top_n=top,
    )
    console.print(table)

    # ---- 可选 CSV 导出 ----
    if csv_path is not None:
        # 解析 csv_path：若为相对路径且未指定 out_dir，则使用 Config.out_dir
        csv_p = Path(csv_path)
        if not csv_p.is_absolute() and out_dir is None and str(csv_p.parent) in ("", "."):
            out_dir_p = Path(config.out_dir)
            out_dir_p.mkdir(parents=True, exist_ok=True)
            csv_p = out_dir_p / csv_p.name
        try:
            written = export_expiring_csv(
                dataset=dataset,
                today=today_d,
                days=days,
                path=csv_p,
                dept_id=dept,
                cert_type=cert_type,
            )
            click.echo(f"[info] 已导出 CSV: {written}", err=True)
        except Exception as exc:  # pragma: no cover - 写入兜底
            click.echo(f"[error] CSV 导出失败：{exc}", err=True)
            sys.exit(2)

    click.echo(
        f"[info] expiring-soon 完成：rows={rows_after_filter}, days={days}, "
        f"dept={dept or '-'}, type={cert_type or '-'}, today={today_d.isoformat()}",
        err=True,
    )
    sys.exit(0)


# ---------------------------------------------------------------------------
# module-level alias（供 ``python -m cert_audit`` 调用）
# ---------------------------------------------------------------------------

#: 与 ``python -m cert_audit`` 入口一致的 click 群组实例
main = main_cli


if __name__ == "__main__":  # pragma: no cover
    main_cli()
