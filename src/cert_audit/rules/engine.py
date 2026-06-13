"""异常规则引擎（RuleEngine）：统一调度 R1-R5 检测并输出统一 Finding 列表。

设计动机
--------

T10–T14 已经分别实现了 5 类异常规则的 ``detect()`` 函数，每个函数都返回
:class:`Finding` 列表。RuleEngine 的职责是：

1. **统一入口**：在 CLI / HTML 报告 / Rich 报告 / 评分引擎等上层模块中，
   只需要调用一次 ``engine.run_all()``，即可拿到全部 Finding；上层不必
   关心各规则的入参差异（``today`` / ``access_df`` / ``cert_df`` /
   ``mutex_rules`` 等）。
2. **顺序稳定**：R1 → R2 → R3 → R4 → R5 的执行顺序固定（便于可复现的
   报告与 CI 集成）；上层若需按严重度排序，可调用 :func:`sort_findings`。
3. **可配置裁剪**：通过 ``enabled_rules`` 参数可关闭某些规则（如快速 demo
   时只跑 R1+R2，避免 R4 的 400+ 条 Finding 把演示时间拖长）。
4. **可复用过滤**：基于统一的 ``rule_id`` / ``emp_id`` / ``dept_id`` /
   ``severity`` 维度做交互式过滤（医务科关心「我的科室」时只传
   ``dept_id``；信息科关心「证书冲突」时只传 ``rule_id="R5"``）。
5. **基础统计**：内置 :meth:`RuleEngine.summarize` 给出按规则 / 严重度的
   计数（不替代 :mod:`cert_audit.engine.scoring` 的多权重评分，但足够
   给 Rich 报告做「规则 × 严重度热力」）。

约束
----

* RuleEngine **不**重复实现规则判定逻辑，仅做编排。
* RuleEngine **不**替代 :class:`cert_audit.engine.scoring.ScoringEngine`：
  本模块只做计数与过滤，权重评分由 T17 实现。
* 任何单条规则失败：记录 ``logger.exception`` 并 **跳过该规则**，其它规则
  继续运行（保证一次 audit 任务不会因 R3 单点失败而中断）。
* 报告层（Rich / CSV / HTML）只依赖本模块的 ``Finding`` 列表与
  ``summarize`` 输出，不直接调用 R1–R5 detect，便于 Phase 5 后续演进。

示例
----

>>> from datetime import date
>>> from cert_audit.loaders.dataset import load_dataset
>>> from cert_audit.engine.post_cert_matrix import PostCertMatrix
>>> from cert_audit.graph.builder import GraphBuilder
>>> from cert_audit.rules.engine import RuleEngine
>>> dataset = load_dataset("data/mock/")
>>> matrix = PostCertMatrix.from_posts(dataset.posts)
>>> builder = GraphBuilder.from_dataset(dataset, matrix, today=date(2026, 6, 13))
>>> engine = RuleEngine(dataset, matrix, builder, today=date(2026, 6, 13))
>>> findings = engine.run_all()
>>> len(findings) > 0
True
>>> high_findings = engine.filter(findings, severity="high")
>>> summary = engine.summarize(findings)
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from cert_audit.engine.post_cert_matrix import PostCertMatrix
from cert_audit.graph.builder import GraphBuilder
from cert_audit.loaders.dataset import Dataset

from .finding import (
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
from .r1_missing_cert import detect as detect_r1_missing_cert
from .r2_expired_cert import detect as detect_r2_expired_cert
from .r3_type_mismatch import detect as detect_r3_type_mismatch
from .r4_unauthorized_access import (
    REPEAT_THRESHOLD,
    detect as detect_r4_unauthorized_access,
)
from .r5_cert_conflict import (
    DEFAULT_MUTEX_RULES,
    MutexRule,
    detect as detect_r5_cert_conflict,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# 严重度排序权重（RuleEngine 自身不参与评分，仅做排序与展示用）
# ---------------------------------------------------------------------------

#: 严重度 → 排序权重（high > medium > low）
SEVERITY_RANK: Dict[str, int] = {
    SEVERITY_HIGH: 3,
    SEVERITY_MEDIUM: 2,
    SEVERITY_LOW: 1,
}

#: 默认规则执行顺序（R1 → R2 → R3 → R4 → R5）
DEFAULT_RULE_ORDER: Tuple[str, ...] = RULE_IDS

#: 报告层常用「可启用规则集合」全集
ALL_RULES: frozenset[str] = frozenset(RULE_IDS)


# ---------------------------------------------------------------------------
# 错误类型
# ---------------------------------------------------------------------------


class RuleEngineError(Exception):
    """RuleEngine 顶层错误：构造期必填参数缺失 / 非法组合。"""


# ---------------------------------------------------------------------------
# Finding 排序工具（RuleEngine 静态方法，不依赖 engine 实例）
# ---------------------------------------------------------------------------


def sort_findings(
    findings: Sequence[Finding],
    *,
    key: str = "severity",
) -> List[Finding]:
    """对 Finding 列表做稳定排序。

    Parameters
    ----------
    findings:
        待排序的 Finding 列表（**不会原地修改**）。
    key:
        * ``"severity"``（默认）：先按 severity rank（高→低），再按 rule_id 顺序，
          最后按 (dept_id, post_code, emp_id) 字典序。
        * ``"rule"``：按 rule_id 顺序（R1→R5），部门 / 岗位 / 员工 字典序次之。
        * ``"emp"``：按 emp_id 字典序，再按 rule_id，再按 severity rank。

    Returns
    -------
    新的排序后的 ``list[Finding]``（frozen dataclass，不会修改原列表）。
    """

    rule_order = {rid: idx for idx, rid in enumerate(DEFAULT_RULE_ORDER)}

    if key == "severity":

        def sort_key(f: Finding) -> tuple:
            return (
                -SEVERITY_RANK.get(f.severity, 0),
                rule_order.get(f.rule_id, 99),
                f.dept_id or "",
                f.post_code or "",
                f.emp_id or "",
                f.cert_id or "",
            )

    elif key == "rule":

        def sort_key(f: Finding) -> tuple:
            return (
                rule_order.get(f.rule_id, 99),
                f.dept_id or "",
                f.post_code or "",
                f.emp_id or "",
                -SEVERITY_RANK.get(f.severity, 0),
                f.cert_id or "",
            )

    elif key == "emp":

        def sort_key(f: Finding) -> tuple:
            return (
                f.emp_id or "",
                rule_order.get(f.rule_id, 99),
                -SEVERITY_RANK.get(f.severity, 0),
                f.cert_id or "",
            )

    else:
        raise ValueError(
            f"sort_findings.key 必须是 'severity' / 'rule' / 'emp'，得到 {key!r}"
        )

    return sorted(findings, key=sort_key)


# ---------------------------------------------------------------------------
# 汇总结果
# ---------------------------------------------------------------------------


@dataclass
class RuleRunResult:
    """单次 ``RuleEngine.run_all()`` 的结构化结果。

    Attributes
    ----------
    findings:
        全部 Finding 列表（已包含 R1-R5 输出，按 R1→R5 顺序拼接；未做排序）。
    by_rule:
        ``{rule_id: count}`` 计数器。
    by_severity:
        ``{severity: count}`` 计数器（high / medium / low）。
    by_employee:
        ``{emp_id: count}`` 计数器（emp_id 为空的 Finding 归入 ``"(无员工)"``）。
    by_department:
        ``{dept_id: count}`` 计数器（dept_id 为空的 Finding 归入 ``"(无科室)"``）。
    rule_failures:
        ``{rule_id: error_message}`` 字典；仅当某条规则 ``detect()`` 抛异常时填入。
    total:
        ``len(findings)`` 冗余字段，便于上层直接显示。
    enabled_rules:
        实际执行的规则集合（按 ``DEFAULT_RULE_ORDER`` 顺序）。
    today:
        实际使用的基准日期（与构造参数一致；便于在报告页脚显示）。
    warn_days:
        R2 使用的告警窗口（与构造参数一致）。
    """

    findings: List[Finding]
    by_rule: Dict[str, int] = field(default_factory=dict)
    by_severity: Dict[str, int] = field(default_factory=dict)
    by_employee: Dict[str, int] = field(default_factory=dict)
    by_department: Dict[str, int] = field(default_factory=dict)
    rule_failures: Dict[str, str] = field(default_factory=dict)
    total: int = 0
    enabled_rules: Tuple[str, ...] = ()
    today: Optional[date] = None
    warn_days: int = 90

    def to_dict(self) -> dict:
        """转可 JSON 序列化的 dict（findings 用 to_dict() 递归）。"""

        return {
            "total": self.total,
            "by_rule": dict(self.by_rule),
            "by_severity": dict(self.by_severity),
            "by_employee": dict(self.by_employee),
            "by_department": dict(self.by_department),
            "rule_failures": dict(self.rule_failures),
            "enabled_rules": list(self.enabled_rules),
            "today": self.today.isoformat() if self.today else None,
            "warn_days": self.warn_days,
            "findings": [f.to_dict() for f in self.findings],
        }


# ---------------------------------------------------------------------------
# RuleEngine
# ---------------------------------------------------------------------------


class RuleEngine:
    """统一规则引擎：编排 R1-R5 检测 + 过滤 + 汇总。

    Parameters
    ----------
    dataset:
        :class:`cert_audit.loaders.dataset.Dataset` 实例（5 表齐全）。
    matrix:
        :class:`cert_audit.engine.post_cert_matrix.PostCertMatrix` 实例
        （R1 / R2 / R3 必需）。
    builder:
        :class:`cert_audit.graph.builder.GraphBuilder` 实例（图谱已构建，
        证书节点 ``payload.status`` 已由 lifecycle 阶段写入）。
    today:
        基准日期；默认 ``date.today()``。R2 用此判定证书过期状态。
    warn_days:
        R2 ``EXPIRING_SOON`` 窗口（默认 90 天）。
    mutex_rules:
        R5 互斥规则集合；``None`` = 使用 :data:`DEFAULT_MUTEX_RULES`，
        ``[]`` = 禁用互斥扫描（保留 cert_no 冲突检测）。
    repeat_threshold:
        R4 反复越权升级阈值（默认 :data:`REPEAT_THRESHOLD` = 3）。
    enabled_rules:
        启用规则集合；``None`` = 全部启用（按 ``DEFAULT_RULE_ORDER`` 顺序）。
        传入例如 ``("R1", "R2")`` 可裁剪范围。
    """

    def __init__(
        self,
        dataset: Dataset,
        matrix: PostCertMatrix,
        builder: GraphBuilder,
        *,
        today: Optional[date] = None,
        warn_days: int = 90,
        mutex_rules: Optional[Sequence[MutexRule]] = None,
        repeat_threshold: int = REPEAT_THRESHOLD,
        enabled_rules: Optional[Sequence[str]] = None,
    ) -> None:
        # -------- 参数校验 --------
        if dataset is None:
            raise RuleEngineError("RuleEngine 必填参数：dataset")
        if matrix is None:
            raise RuleEngineError("RuleEngine 必填参数：matrix")
        if builder is None:
            raise RuleEngineError("RuleEngine 必填参数：builder")

        # 统一 today
        if today is None:
            today = date.today()
        if not isinstance(today, date):
            raise TypeError(f"RuleEngine.today 必须为 date，得到 {type(today).__name__}")
        if warn_days < 0:
            logger.warning("RuleEngine.warn_days < 0，自动钳为 0（原值=%d）", warn_days)
            warn_days = 0
        if repeat_threshold < 1:
            logger.warning(
                "RuleEngine.repeat_threshold < 1，自动钳为 1（原值=%d）",
                repeat_threshold,
            )
            repeat_threshold = 1

        # 校验 enabled_rules
        if enabled_rules is None:
            enabled_rules = DEFAULT_RULE_ORDER
        bad = [r for r in enabled_rules if r not in RULE_IDS]
        if bad:
            raise RuleEngineError(
                f"enabled_rules 含非法 rule_id: {bad}；仅支持 {RULE_IDS}"
            )
        # 保持 DEFAULT_RULE_ORDER 的子序列顺序
        self._enabled_rules: Tuple[str, ...] = tuple(
            r for r in DEFAULT_RULE_ORDER if r in set(enabled_rules)
        )
        if not self._enabled_rules:
            raise RuleEngineError("enabled_rules 不能为空集合")

        # mutex_rules: None → 默认；[] → 禁用互斥
        if mutex_rules is None:
            self._mutex_rules: Sequence[MutexRule] = list(DEFAULT_MUTEX_RULES)
        else:
            for mr in mutex_rules:
                if not isinstance(mr, MutexRule):
                    raise RuleEngineError(
                        f"mutex_rules 元素必须是 MutexRule，得到 {type(mr).__name__}"
                    )
            self._mutex_rules = list(mutex_rules)

        # -------- 字段 --------
        self.dataset = dataset
        self.matrix = matrix
        self.builder = builder
        self.today = today
        self.warn_days = warn_days
        self.repeat_threshold = repeat_threshold

        # 上次 run_all 缓存（便于 summarize / 多次 filter 而不必重跑）
        self._last_result: Optional[RuleRunResult] = None

    # ------------------------------------------------------------------ 属性

    @property
    def enabled_rules(self) -> Tuple[str, ...]:
        """实际执行的规则集合（R1→R5 子序列）。"""
        return self._enabled_rules

    @property
    def last_result(self) -> Optional[RuleRunResult]:
        """最近一次 :meth:`run_all` 的结构化结果；未运行过为 ``None``。"""
        return self._last_result

    # ------------------------------------------------------------------ 主入口

    def run_all(
        self,
        *,
        emp_id: Optional[str] = None,
        dept_id: Optional[str] = None,
        post_code: Optional[str] = None,
    ) -> List[Finding]:
        """顺序执行 R1-R5（按 ``enabled_rules`` 裁剪），返回统一 Finding 列表。

        Parameters
        ----------
        emp_id / dept_id / post_code:
            顶层过滤参数，会透传给支持这些参数的规则（R1 / R2 / R3 / R4 / R5
            均支持 emp_id 与 dept_id；R1 / R2 / R3 额外支持 post_code）。
            透传而非统一二次过滤：避免 R4 / R5 的内存聚合操作在
            ``emp_id`` 过滤时被错误裁剪（例如 R5 互斥扫描需要全员工集合）。

        Returns
        -------
        全部 Finding 列表（**按 R1→R5 顺序拼接**；未做排序——调用
        :func:`sort_findings` 或 ``engine.filter(..., sort="severity")`` 排序）。
        """

        result = self._run_all_impl(
            emp_id=emp_id, dept_id=dept_id, post_code=post_code
        )
        self._last_result = result
        return result.findings

    def _run_all_impl(
        self,
        *,
        emp_id: Optional[str],
        dept_id: Optional[str],
        post_code: Optional[str],
    ) -> RuleRunResult:
        """run_all 内部实现：单次执行 + 汇总。"""

        all_findings: List[Finding] = []
        rule_failures: Dict[str, str] = {}

        for rule_id in self._enabled_rules:
            try:
                rule_findings = self._run_one(
                    rule_id,
                    emp_id=emp_id,
                    dept_id=dept_id,
                    post_code=post_code,
                )
                all_findings.extend(rule_findings)
            except Exception as e:  # noqa: BLE001 — 单规则失败不应阻断 audit
                logger.exception(
                    "RuleEngine: 规则 %s detect() 异常，已跳过该规则", rule_id
                )
                rule_failures[rule_id] = f"{type(e).__name__}: {e}"

        # -------- 汇总统计 --------
        by_rule: Dict[str, int] = {r: 0 for r in RULE_IDS}
        by_severity: Dict[str, int] = {s: 0 for s in SEVERITIES}
        by_employee: Dict[str, int] = {}
        by_department: Dict[str, int] = {}

        for f in all_findings:
            by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
            by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
            emp_key = f.emp_id if f.emp_id else "(无员工)"
            by_employee[emp_key] = by_employee.get(emp_key, 0) + 1
            dept_key = f.dept_id if f.dept_id else "(无科室)"
            by_department[dept_key] = by_department.get(dept_key, 0) + 1

        return RuleRunResult(
            findings=all_findings,
            by_rule=by_rule,
            by_severity=by_severity,
            by_employee=by_employee,
            by_department=by_department,
            rule_failures=rule_failures,
            total=len(all_findings),
            enabled_rules=self._enabled_rules,
            today=self.today,
            warn_days=self.warn_days,
        )

    def _run_one(
        self,
        rule_id: str,
        *,
        emp_id: Optional[str],
        dept_id: Optional[str],
        post_code: Optional[str],
    ) -> List[Finding]:
        """单规则执行：分发到对应的 detect()。

        各规则的 filter 参数支持矩阵（与 T10-T14 spec 一致）：

        =========  =============  =============  =============
        规则       emp_id         dept_id        post_code
        =========  =============  =============  =============
        R1 missing  ×              ✓              ✓
        R2 expired  ✓              ✓              ✓
        R3 mismatch ✓              ✓              ✓
        R4 unauth   ✓              ✓              ×
        R5 conflict ✓              ✓              ×
        =========  =============  =============  =============

        不支持的参数会被丢弃（不会触发 TypeError）。
        """

        if rule_id == RULE_R1_MISSING:
            # R1 不支持 emp_id（spec: 仅 post_code / dept_id 过滤）
            return detect_r1_missing_cert(
                self.builder,
                self.matrix,
                post_code=post_code,
                dept_id=dept_id,
            )
        if rule_id == RULE_R2_EXPIRED:
            return detect_r2_expired_cert(
                self.builder,
                self.matrix,
                self.today,
                warn_days=self.warn_days,
                emp_id=emp_id,
                dept_id=dept_id,
                post_code=post_code,
            )
        if rule_id == RULE_R3_MISMATCH:
            return detect_r3_type_mismatch(
                self.builder,
                self.matrix,
                emp_id=emp_id,
                dept_id=dept_id,
                post_code=post_code,
            )
        if rule_id == RULE_R4_UNAUTHORIZED:
            # R4 不支持 post_code（spec: 仅 emp_id / dept_id 过滤）
            return detect_r4_unauthorized_access(
                self.builder,
                self.matrix,
                emp_id=emp_id,
                dept_id=dept_id,
                repeat_threshold=self.repeat_threshold,
            )
        if rule_id == RULE_R5_CONFLICT:
            # R5 不支持 post_code（spec: 仅 emp_id / dept_id 过滤）
            return detect_r5_cert_conflict(
                self.builder,
                mutex_rules=self._mutex_rules,
                emp_id=emp_id,
                dept_id=dept_id,
            )
        raise RuleEngineError(f"未知 rule_id: {rule_id!r}")

    # ------------------------------------------------------------------ 过滤

    def filter(
        self,
        findings: Sequence[Finding],
        *,
        rule_id: Optional[str] = None,
        emp_id: Optional[str] = None,
        dept_id: Optional[str] = None,
        post_code: Optional[str] = None,
        severity: Optional[str] = None,
        sort: Optional[str] = None,
    ) -> List[Finding]:
        """对 Finding 列表做交互式过滤（AND 语义）。

        Parameters
        ----------
        findings:
            待过滤的 Finding 列表（**不会原地修改**）。
        rule_id / emp_id / dept_id / post_code / severity:
            各维度的精确匹配过滤；``None`` 表示该维度不参与过滤。
        sort:
            * ``None``（默认）：返回原顺序；
            * ``"severity"``：按严重度降序 → rule_id → 部门 / 岗位 / 员工；
            * ``"rule"``：按 rule_id → 部门 / 岗位 / 员工 → 严重度降序；
            * ``"emp"``：按 emp_id → rule_id → 严重度降序。

        Notes
        -----
        与 R1-R5 自带的 ``filter_findings`` 区别：本方法**同时**支持五维过滤
        + 排序，规则层 ``filter_findings`` 仅支持单规则内的多维过滤。
        """

        out: List[Finding] = []
        for f in findings:
            if rule_id is not None and f.rule_id != rule_id:
                continue
            if emp_id is not None and f.emp_id != emp_id:
                continue
            if dept_id is not None and f.dept_id != dept_id:
                continue
            if post_code is not None and f.post_code != post_code:
                continue
            if severity is not None and f.severity != severity:
                continue
            out.append(f)

        if sort is not None:
            out = sort_findings(out, key=sort)
        return out

    # ------------------------------------------------------------------ 汇总

    @staticmethod
    def summarize(findings: Sequence[Finding]) -> Dict[str, Any]:
        """静态方法：对任意 Finding 列表做基础统计（不依赖 engine 实例）。

        与 :class:`RuleRunResult` 的字段不同——本方法只给「快速摘要」用；
        完整汇总（含 ``today`` / ``enabled_rules`` 等元数据）请用
        :attr:`RuleEngine.last_result`。
        """

        by_rule: Dict[str, int] = {r: 0 for r in RULE_IDS}
        by_severity: Dict[str, int] = {s: 0 for s in SEVERITIES}
        for f in findings:
            by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
            by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        return {
            "total": len(findings),
            "by_rule": by_rule,
            "by_severity": by_severity,
        }

    # ------------------------------------------------------------------ 便捷查询

    def employees_with_findings(
        self,
        findings: Optional[Sequence[Finding]] = None,
    ) -> List[str]:
        """返回出现 Finding 的员工 ID 列表（去重 + 排序，便于报告层展示）。"""

        if findings is None:
            findings = self._last_result.findings if self._last_result else []
        emp_ids: Set[str] = {f.emp_id for f in findings if f.emp_id}
        return sorted(emp_ids)

    def departments_with_findings(
        self,
        findings: Optional[Sequence[Finding]] = None,
    ) -> List[str]:
        """返回出现 Finding 的科室 ID 列表（去重 + 排序）。"""

        if findings is None:
            findings = self._last_result.findings if self._last_result else []
        dept_ids: Set[str] = {f.dept_id for f in findings if f.dept_id}
        return sorted(dept_ids)

    def top_offenders(
        self,
        findings: Optional[Sequence[Finding]] = None,
        *,
        by: str = "employee",
        top_n: int = 10,
    ) -> List[Tuple[str, int]]:
        """返回「Finding 最多的员工 / 科室」TOP N 列表。

        Parameters
        ----------
        by:
            * ``"employee"``（默认）：按 emp_id 聚合；
            * ``"department"``：按 dept_id 聚合。
        top_n:
            返回的最大条目数（默认 10）。

        Returns
        -------
        ``[(key, count), ...]`` 列表，按 count 降序。
        """

        if findings is None:
            findings = self._last_result.findings if self._last_result else []
        counter: Dict[str, int] = {}
        for f in findings:
            key = f.emp_id if by == "employee" else f.dept_id
            if not key:
                key = "(未知)"
            counter[key] = counter.get(key, 0) + 1
        ranked = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
        return ranked[:top_n]


# ---------------------------------------------------------------------------
# 便捷函数（无需构造 engine 即可做最小调度）
# ---------------------------------------------------------------------------


def run_all_rules(
    dataset: Dataset,
    matrix: PostCertMatrix,
    builder: GraphBuilder,
    *,
    today: Optional[date] = None,
    warn_days: int = 90,
    mutex_rules: Optional[Sequence[MutexRule]] = None,
    repeat_threshold: int = REPEAT_THRESHOLD,
    enabled_rules: Optional[Sequence[str]] = None,
    emp_id: Optional[str] = None,
    dept_id: Optional[str] = None,
    post_code: Optional[str] = None,
) -> List[Finding]:
    """函数式便捷入口：构造 + 跑一次 + 返回 findings。

    适合 CLI / 脚本一次性调用；需要多次过滤 / 查询时建议直接使用
    :class:`RuleEngine` 实例。
    """

    engine = RuleEngine(
        dataset,
        matrix,
        builder,
        today=today,
        warn_days=warn_days,
        mutex_rules=mutex_rules,
        repeat_threshold=repeat_threshold,
        enabled_rules=enabled_rules,
    )
    return engine.run_all(emp_id=emp_id, dept_id=dept_id, post_code=post_code)


__all__ = [
    # 常量
    "SEVERITY_RANK",
    "DEFAULT_RULE_ORDER",
    "ALL_RULES",
    # 错误
    "RuleEngineError",
    # 数据类
    "RuleRunResult",
    # 主类
    "RuleEngine",
    # 工具函数
    "sort_findings",
    "run_all_rules",
]
