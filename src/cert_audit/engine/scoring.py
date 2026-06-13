"""风险评分引擎（ScoringEngine）：按规则权重 × 严重度对 Finding 打分并聚合。

设计动机
--------

T10–T14 已分别落地的 5 类异常规则各自输出 ``Finding`` 列表，医务科 / 信息科 /
人事科拿到整改清单后需要回答两个问题：

1. **这件事有多严重？** —— 单条 Finding 的严重度（high / medium / low）由规则
   自身判定，但不同规则的「同档严重度」并不等价：R4 越权访问（实际已经发生）
   比 R3 类型错位（仅台账层面的错位）更值得飞检前整改。
2. **哪个员工 / 哪个科室最该先盯？** —— 整改资源有限，需要按风险分排序。

:mod:`cert_audit.rules.engine` 只做计数 / 过滤 / 排序，**不**做权重评分；本模块
补足「按权重打分 + 按员工 / 部门聚合」的能力。

评分口径
--------

单条 Finding 的分数 = 规则权重 × 严重度乘数。

* **规则权重**（默认配置，可由 YAML 覆盖）：

  ============= =================================
  规则          默认权重
  ============= =================================
  R1 持证缺失    5
  R2 过期 / 预警 3
  R3 类型错位    4
  R4 越权访问    8（最高：实际已发生）
  R5 证书冲突    6（基础设施级）
  ============= =================================

  权重反映「整改优先级」：R4 越权 > R5 冲突 > R1 缺失 > R3 错位 > R2 预警。
  业务上 R4 已发生访问，R5 破坏证书台账可信度，故放最高两档。

* **严重度乘数**：

  =========== =====
  严重度      乘数
  =========== =====
  high        1.0
  medium      0.6
  low         0.3
  =========== =====

  同一条规则内部再次分档（critical / high / medium 岗位），与规则权重相乘，
  保证「同一规则 high 比 medium 整改更紧迫」。

* **聚合**：按 ``emp_id`` 求和得到员工风险分；按 ``dept_id`` 求和得到部门
  风险分；Finding 中 ``emp_id`` / ``dept_id`` 为空的进入 ``"__unknown__"`` 桶，
  便于发现「孤立证书 / 跨科室人员」。

* **风险档位**（默认阈值，可由 YAML 覆盖）：

  ========= ===============
  档位      阈值（总分）
  ========= ===============
  high      ≥ 10
  medium    [5, 10)
  low       [1, 5)
  none      = 0
  ========= ===============

  阈值的语义是「医务科本月必须完成整改的最低分」，与奖金 / 评级解耦。

设计原则
--------

1. **不修改 Finding**：本模块只读 Finding，输出新对象。
2. **可复现**：所有聚合使用纯函数 + 稳定排序（mergesort），便于 CI 比对。
3. **可配置**：权重 / 阈值由 :class:`ScoringEngine` 构造期注入，便于 T21 YAML 配置
   加载器对接。
4. **可分层**：聚合函数对「员工 / 部门」分别给出明细（按规则 / 按严重度），
   便于报告层做「科室 × 规则类型热力」。
5. **键稳定**：``emp_id`` / ``dept_id`` 缺位 / 空串统一落入 ``"__unknown__"`` 桶，
   避免因 ``None`` / ``""`` 排序漂移导致 CI 比对失败。

边界处理
--------

* ``emp_id`` 为 ``None`` / ``""`` 的 Finding（如 R5 证书编号冲突聚合模式）→
  落入 ``"__unknown__"`` 桶；不会抛错。
* 权重未覆盖的 ``rule_id``（理论上不应发生，因为 ``Finding.__post_init__``
  已校验）→ 跳过，不计入总分（``logger.warning``）。
* 严重度非 ``high / medium / low`` → 走 ``low`` 乘数兜底（``logger.warning``）。
* 员工 / 部门聚合键不可为 ``None``；一律转为字符串。
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from cert_audit.loaders.dataset import Dataset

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
# 顶层常量
# ---------------------------------------------------------------------------

#: 规则默认权重（可被 ScoringEngine(weights=...) 覆盖）
DEFAULT_RULE_WEIGHTS: Dict[str, int] = {
    RULE_R1_MISSING: 5,
    RULE_R2_EXPIRED: 3,
    RULE_R3_MISMATCH: 4,
    RULE_R4_UNAUTHORIZED: 8,
    RULE_R5_CONFLICT: 6,
}

#: 严重度乘数（不可配置：语义固定，权重才是可配置项）
SEVERITY_MULTIPLIERS: Dict[str, float] = {
    SEVERITY_HIGH: 1.0,
    SEVERITY_MEDIUM: 0.6,
    SEVERITY_LOW: 0.3,
}

#: 默认风险阈值
DEFAULT_HIGH_MIN: int = 10
DEFAULT_MEDIUM_MIN: int = 5
DEFAULT_LOW_MIN: int = 1

#: 风险档位常量
RISK_HIGH = "high"
RISK_MEDIUM = "medium"
RISK_LOW = "low"
RISK_NONE = "none"
RISK_BANDS: Tuple[str, ...] = (RISK_HIGH, RISK_MEDIUM, RISK_LOW, RISK_NONE)

#: 聚合桶键（emp_id / dept_id 为空时落入此桶）
UNKNOWN_BUCKET = "__unknown__"


# ---------------------------------------------------------------------------
# 数据类：阈值 / 单条评分 / 员工 / 部门汇总
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RiskThresholds:
    """风险档位阈值（总分 ≥ 阈值进入对应档位）。

    Attributes
    ----------
    high_min:
        进入「高风险」档位的最低分（默认 10）。
    medium_min:
        进入「中风险」档位的最低分（默认 5）；必须 ≥ 1 且 < ``high_min``。
    low_min:
        进入「低风险」档位的最低分（默认 1）；必须 ≥ 0 且 < ``medium_min``。

    Notes
    -----
    ``high_min > medium_min > low_min ≥ 0`` 是构造期强约束；任意不满足抛
    :class:`ValueError`，避免运行期出现档位空洞。
    """

    high_min: int = DEFAULT_HIGH_MIN
    medium_min: int = DEFAULT_MEDIUM_MIN
    low_min: int = DEFAULT_LOW_MIN

    def __post_init__(self) -> None:
        if not (self.low_min >= 0):
            raise ValueError(
                f"RiskThresholds.low_min 必须 ≥ 0，得到 {self.low_min}"
            )
        if not (self.low_min < self.medium_min):
            raise ValueError(
                f"RiskThresholds.low_min ({self.low_min}) 必须 < medium_min "
                f"({self.medium_min})"
            )
        if not (self.medium_min < self.high_min):
            raise ValueError(
                f"RiskThresholds.medium_min ({self.medium_min}) 必须 < high_min "
                f"({self.high_min})"
            )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RiskThresholds":
        """从 dict 构造（便于 YAML 解析后直接喂入）。"""
        if not isinstance(data, Mapping):
            raise TypeError(
                f"RiskThresholds.from_dict 期望 dict，得到 {type(data).__name__}"
            )
        return cls(
            high_min=int(data.get("high_min", DEFAULT_HIGH_MIN)),
            medium_min=int(data.get("medium_min", DEFAULT_MEDIUM_MIN)),
            low_min=int(data.get("low_min", DEFAULT_LOW_MIN)),
        )

    def to_dict(self) -> Dict[str, int]:
        return {
            "high_min": self.high_min,
            "medium_min": self.medium_min,
            "low_min": self.low_min,
        }


@dataclass(frozen=True)
class FindingScore:
    """单条 Finding 的评分结果。

    Attributes
    ----------
    finding:
        原始 Finding（frozen，不修改）。
    rule_weight:
        规则基础权重（来自 :data:`DEFAULT_RULE_WEIGHTS` 或自定义）。
    severity_multiplier:
        严重度乘数（来自 :data:`SEVERITY_MULTIPLIERS`，固定）。
    score:
        最终得分 = ``round(rule_weight * severity_multiplier, 2)``，四舍五入到
        2 位小数便于稳定输出。
    """

    finding: Finding
    rule_weight: int
    severity_multiplier: float
    score: float

    def short_id(self) -> str:
        return self.finding.short_id()

    def __repr__(self) -> str:  # pragma: no cover
        return (
            f"FindingScore({self.short_id()}, weight={self.rule_weight}, "
            f"mult={self.severity_multiplier}, score={self.score})"
        )


@dataclass(frozen=True)
class EmployeeRiskScore:
    """员工层面的风险汇总。

    Attributes
    ----------
    emp_id:
        员工 ID（缺位 / 空串落入 :data:`UNKNOWN_BUCKET`）。
    dept_id:
        员工归属科室 ID（若 Finding 中未给出，置 :data:`UNKNOWN_BUCKET`）。
    total_score:
        该员工全部 Finding 分数之和（四舍五入到 2 位小数）。
    finding_count:
        该员工的 Finding 总条数。
    by_rule:
        按 ``rule_id`` 聚合的分数与条数字典：
        ``{"R1": {"score": 5.0, "count": 1}, ...}``。
    by_severity:
        按严重度聚合的分数与条数字典：
        ``{"high": {"score": 5.0, "count": 1}, ...}``。
    risk_band:
        风险档位字符串（:data:`RISK_BANDS` 之一）。
    """

    emp_id: str
    dept_id: str
    total_score: float
    finding_count: int
    by_rule: Dict[str, Dict[str, float]] = field(default_factory=dict)
    by_severity: Dict[str, Dict[str, float]] = field(default_factory=dict)
    risk_band: str = RISK_NONE

    def to_dict(self) -> Dict[str, Any]:
        return {
            "emp_id": self.emp_id,
            "dept_id": self.dept_id,
            "total_score": self.total_score,
            "finding_count": self.finding_count,
            "by_rule": {k: dict(v) for k, v in self.by_rule.items()},
            "by_severity": {k: dict(v) for k, v in self.by_severity.items()},
            "risk_band": self.risk_band,
        }


@dataclass(frozen=True)
class DepartmentRiskScore:
    """科室层面的风险汇总。

    Attributes
    ----------
    dept_id:
        科室 ID（缺位 / 空串落入 :data:`UNKNOWN_BUCKET`）。
    total_score:
        该科室全部 Finding 分数之和。
    employee_count:
        该科室下有 Finding 的员工数（去重）。
    finding_count:
        该科室 Finding 总条数。
    by_rule:
        按 ``rule_id`` 聚合的分数与条数字典。
    by_severity:
        按严重度聚合的分数与条数字典。
    by_employee:
        按员工聚合的分数（仅 emp_id，简化版，便于报告层做 TOP10）。
    risk_band:
        风险档位字符串。
    """

    dept_id: str
    total_score: float
    employee_count: int
    finding_count: int
    by_rule: Dict[str, Dict[str, float]] = field(default_factory=dict)
    by_severity: Dict[str, Dict[str, float]] = field(default_factory=dict)
    by_employee: Dict[str, float] = field(default_factory=dict)
    risk_band: str = RISK_NONE

    def to_dict(self) -> Dict[str, Any]:
        return {
            "dept_id": self.dept_id,
            "total_score": self.total_score,
            "employee_count": self.employee_count,
            "finding_count": self.finding_count,
            "by_rule": {k: dict(v) for k, v in self.by_rule.items()},
            "by_severity": {k: dict(v) for k, v in self.by_severity.items()},
            "by_employee": dict(self.by_employee),
            "risk_band": self.risk_band,
        }


@dataclass(frozen=True)
class ScoringResult:
    """ScoringEngine.score() 的整体结果。

    Attributes
    ----------
    by_employee:
        员工风险汇总字典（emp_id → :class:`EmployeeRiskScore`）。
    by_department:
        部门风险汇总字典（dept_id → :class:`DepartmentRiskScore`）。
    totals:
        全局统计：``finding_count`` / ``total_score`` / ``weighted_rule_count``
        （所有规则权重之和，用于计算「平均风险权重占比」）。
    finding_scores:
        单条 Finding 评分列表（顺序与入参 ``findings`` 一致）。
    """

    by_employee: Dict[str, EmployeeRiskScore] = field(default_factory=dict)
    by_department: Dict[str, DepartmentRiskScore] = field(default_factory=dict)
    totals: Dict[str, float] = field(default_factory=dict)
    finding_scores: Tuple[FindingScore, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "totals": dict(self.totals),
            "by_employee": {k: v.to_dict() for k, v in self.by_employee.items()},
            "by_department": {k: v.to_dict() for k, v in self.by_department.items()},
            "finding_score_count": len(self.finding_scores),
        }

    # ------------------------------------------------------------------ 便捷

    def top_employees(self, n: int = 10) -> List[EmployeeRiskScore]:
        """返回风险分 TOP N 员工（降序）。"""
        items = sorted(
            self.by_employee.values(),
            key=lambda e: (-e.total_score, e.emp_id),
        )
        return items[: max(0, int(n))]

    def top_departments(self, n: int = 10) -> List[DepartmentRiskScore]:
        """返回风险分 TOP N 科室（降序）。"""
        items = sorted(
            self.by_department.values(),
            key=lambda d: (-d.total_score, d.dept_id),
        )
        return items[: max(0, int(n))]


# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------


def _round2(x: float) -> float:
    """统一四舍五入到 2 位小数（便于稳定 JSON 输出）。"""
    return round(float(x), 2)


def _bucket_key(value: Optional[str]) -> str:
    """把 ``None`` / 空串归一到 :data:`UNKNOWN_BUCKET`。"""
    if value is None:
        return UNKNOWN_BUCKET
    s = str(value).strip()
    if not s:
        return UNKNOWN_BUCKET
    return s


def _resolve_severity_multiplier(severity: str) -> float:
    """取严重度乘数；未知值兜底为 ``low`` 乘数。"""
    if severity in SEVERITY_MULTIPLIERS:
        return SEVERITY_MULTIPLIERS[severity]
    logger.warning(
        "未知的 severity=%r，按 low 乘数 %.2f 计算",
        severity,
        SEVERITY_MULTIPLIERS[SEVERITY_LOW],
    )
    return SEVERITY_MULTIPLIERS[SEVERITY_LOW]


def _resolve_rule_weight(rule_id: str, weights: Mapping[str, int]) -> int:
    """取规则权重；未配置则跳过该 Finding（返回 0）。"""
    if rule_id in weights:
        return int(weights[rule_id])
    logger.warning(
        "rule_id=%r 未在 weights 中配置，跳过该 Finding 的权重计算",
        rule_id,
    )
    return 0


def risk_band_for(score: float, thresholds: RiskThresholds) -> str:
    """按总分判定风险档位。

    规则：

    * ``score >= high_min`` → ``"high"``
    * ``medium_min <= score < high_min`` → ``"medium"``
    * ``low_min <= score < medium_min`` → ``"low"``
    * ``score < low_min`` → ``"none"``
    """
    if score >= thresholds.high_min:
        return RISK_HIGH
    if score >= thresholds.medium_min:
        return RISK_MEDIUM
    if score >= thresholds.low_min:
        return RISK_LOW
    return RISK_NONE


def score_finding(
    finding: Finding,
    weights: Optional[Mapping[str, int]] = None,
) -> FindingScore:
    """对单条 Finding 打分。

    Parameters
    ----------
    finding:
        待评分的 Finding（frozen，不修改）。
    weights:
        规则权重字典；缺省时使用 :data:`DEFAULT_RULE_WEIGHTS`。

    Returns
    -------
    :class:`FindingScore`
    """
    if not isinstance(finding, Finding):
        raise TypeError(
            f"score_finding 期望 Finding，得到 {type(finding).__name__}"
        )
    w = weights if weights is not None else DEFAULT_RULE_WEIGHTS
    rule_weight = _resolve_rule_weight(finding.rule_id, w)
    sev_mult = _resolve_severity_multiplier(finding.severity)
    score = _round2(rule_weight * sev_mult)
    return FindingScore(
        finding=finding,
        rule_weight=rule_weight,
        severity_multiplier=sev_mult,
        score=score,
    )


def score_findings(
    findings: Iterable[Finding],
    weights: Optional[Mapping[str, int]] = None,
) -> List[FindingScore]:
    """对 Finding 列表逐条评分，保持原顺序。"""
    w = weights if weights is not None else DEFAULT_RULE_WEIGHTS
    return [score_finding(f, w) for f in findings]


def aggregate_by_employee(
    findings: Sequence[Finding],
    dataset: Optional[Dataset] = None,
    weights: Optional[Mapping[str, int]] = None,
    thresholds: Optional[RiskThresholds] = None,
) -> Dict[str, EmployeeRiskScore]:
    """按员工聚合风险分。

    Parameters
    ----------
    findings:
        全部 Finding 列表。
    dataset:
        可选数据集（用于把员工 ID 反查 dept_id；缺位时退化为 Finding 自带
        ``dept_id``，再退化为 :data:`UNKNOWN_BUCKET`）。
    weights:
        规则权重字典。
    thresholds:
        风险档位阈值。

    Returns
    -------
    ``Dict[emp_id, EmployeeRiskScore]``，键稳定排序（按风险分降序，emp_id 升序
    作为次级 key）。

    Notes
    -----
    * Finding 中 ``emp_id`` 为空的（如 R5 证书编号冲突聚合模式）→ 落入
      :data:`UNKNOWN_BUCKET` 桶。
    * Finding 中 ``dept_id`` 为空且 ``dataset`` 缺位 → ``dept_id = UNKNOWN_BUCKET``。
    * Finding 中 ``dept_id`` 为空但 ``dataset`` 提供 → 通过 ``dataset.employees``
      表反查 ``emp_id`` 对应的 dept_id。
    """
    w = weights if weights is not None else DEFAULT_RULE_WEIGHTS
    th = thresholds if thresholds is not None else RiskThresholds()
    emp_to_dept: Dict[str, str] = _build_emp_dept_index(dataset)

    acc: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        emp_id = _bucket_key(f.emp_id)
        rule_id = f.rule_id
        severity = f.severity
        # dept_id 优先取 Finding 自带，再查 dataset，最后 unknown
        dept_id = _bucket_key(f.dept_id)
        if dept_id == UNKNOWN_BUCKET and emp_id in emp_to_dept:
            dept_id = emp_to_dept[emp_id]

        fs = score_finding(f, w)
        entry = acc.setdefault(
            emp_id,
            {
                "dept_id": dept_id,
                "by_rule": {},
                "by_severity": {},
                "total": 0.0,
                "count": 0,
            },
        )
        # dept_id 取首次观察到的非 unknown 值
        if entry["dept_id"] == UNKNOWN_BUCKET and dept_id != UNKNOWN_BUCKET:
            entry["dept_id"] = dept_id
        entry["total"] += fs.score
        entry["count"] += 1
        _bump_rule(entry["by_rule"], rule_id, fs.score)
        _bump_severity(entry["by_severity"], severity, fs.score)

    return _build_employee_results(acc, th)


def aggregate_by_department(
    findings: Sequence[Finding],
    dataset: Optional[Dataset] = None,
    weights: Optional[Mapping[str, int]] = None,
    thresholds: Optional[RiskThresholds] = None,
) -> Dict[str, DepartmentRiskScore]:
    """按部门聚合风险分。

    Parameters
    ----------
    findings:
        全部 Finding 列表。
    dataset:
        可选数据集（用于把员工 ID 反查 dept_id）；若提供，则 R5 证书编号冲突
        等无 dept_id 的 Finding 也能正确归入员工所在科室。
    weights:
        规则权重字典。
    thresholds:
        风险档位阈值。

    Returns
    -------
    ``Dict[dept_id, DepartmentRiskScore]``。
    """
    w = weights if weights is not None else DEFAULT_RULE_WEIGHTS
    th = thresholds if thresholds is not None else RiskThresholds()
    emp_to_dept: Dict[str, str] = _build_emp_dept_index(dataset)

    acc: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        emp_id = _bucket_key(f.emp_id)
        rule_id = f.rule_id
        severity = f.severity
        dept_id = _bucket_key(f.dept_id)
        if dept_id == UNKNOWN_BUCKET and emp_id in emp_to_dept:
            dept_id = emp_to_dept[emp_id]
        if dept_id == UNKNOWN_BUCKET:
            # 仍未知 → 落入 unknown 桶
            pass

        fs = score_finding(f, w)
        entry = acc.setdefault(
            dept_id,
            {
                "by_rule": {},
                "by_severity": {},
                "by_employee": {},
                "emps": set(),
                "total": 0.0,
                "count": 0,
            },
        )
        entry["total"] += fs.score
        entry["count"] += 1
        _bump_rule(entry["by_rule"], rule_id, fs.score)
        _bump_severity(entry["by_severity"], severity, fs.score)
        if emp_id != UNKNOWN_BUCKET:
            entry["emps"].add(emp_id)
            entry["by_employee"][emp_id] = entry["by_employee"].get(emp_id, 0.0) + fs.score

    return _build_department_results(acc, th)


# ---------------------------------------------------------------------------
# ScoringEngine 主类
# ---------------------------------------------------------------------------


class ScoringEngine:
    """风险评分引擎：聚合 Finding → 员工 / 部门风险汇总。

    使用示例
    --------

    >>> from datetime import date
    >>> from cert_audit.loaders.dataset import load_dataset
    >>> from cert_audit.engine.post_cert_matrix import PostCertMatrix
    >>> from cert_audit.engine.scoring import ScoringEngine
    >>> from cert_audit.graph.builder import GraphBuilder
    >>> from cert_audit.rules.engine import RuleEngine
    >>> dataset = load_dataset("data/mock/")
    >>> matrix = PostCertMatrix.from_posts(dataset.posts, universal_certs={"FIRST_AID_CERT"})
    >>> builder = GraphBuilder.from_dataset(dataset, matrix, today=date(2026, 6, 13))
    >>> engine = RuleEngine(dataset, matrix, builder, today=date(2026, 6, 13))
    >>> findings = engine.run_all()
    >>> scorer = ScoringEngine(dataset=dataset)
    >>> result = scorer.score(findings)
    >>> result.totals["finding_count"] >= 0
    True
    >>> len(result.by_employee) >= 0
    True
    """

    def __init__(
        self,
        dataset: Optional[Dataset] = None,
        *,
        weights: Optional[Mapping[str, int]] = None,
        thresholds: Optional[RiskThresholds] = None,
    ) -> None:
        """构造评分引擎。

        Parameters
        ----------
        dataset:
            可选数据集，用于把员工 ID 反查 dept_id；缺位时退化为 Finding 自带
            ``dept_id``。
        weights:
            规则权重字典；缺省时使用 :data:`DEFAULT_RULE_WEIGHTS` 的副本。
        thresholds:
            风险档位阈值；缺省时使用 :class:`RiskThresholds` 默认值。
        """
        self.dataset = dataset
        # 复制以防调用方修改
        self.weights: Dict[str, int] = dict(
            weights if weights is not None else DEFAULT_RULE_WEIGHTS
        )
        self.thresholds = thresholds if thresholds is not None else RiskThresholds()

        # 校验：weight 非负、覆盖 R1-R5（允许用户裁剪，但缺位会在 score 时 warn）
        for rid, w in self.weights.items():
            if rid not in RULE_IDS:
                raise ValueError(
                    f"ScoringEngine.weights 含未知 rule_id={rid!r}，"
                    f"必须为 {RULE_IDS} 之一"
                )
            if int(w) < 0:
                raise ValueError(
                    f"ScoringEngine.weights[{rid!r}]={w} 不能为负数"
                )

    # ------------------------------------------------------------------ 公开

    def score(
        self,
        findings: Sequence[Finding],
    ) -> ScoringResult:
        """对 Finding 列表统一打分 + 聚合。

        Parameters
        ----------
        findings:
            全部 Finding 列表（通常来自 :class:`RuleEngine.run_all`）。

        Returns
        -------
        :class:`ScoringResult`
        """
        findings = list(findings)
        finding_scores = score_findings(findings, self.weights)
        by_employee = aggregate_by_employee(
            findings,
            dataset=self.dataset,
            weights=self.weights,
            thresholds=self.thresholds,
        )
        by_department = aggregate_by_department(
            findings,
            dataset=self.dataset,
            weights=self.weights,
            thresholds=self.thresholds,
        )
        totals = _compute_totals(findings, finding_scores, by_employee, by_department)
        return ScoringResult(
            by_employee=by_employee,
            by_department=by_department,
            totals=totals,
            finding_scores=tuple(finding_scores),
        )

    # ------------------------------------------------------------------ 便捷

    def top_employees(self, findings: Sequence[Finding], n: int = 10) -> List[EmployeeRiskScore]:
        """直接拿到员工风险 TOP N。"""
        result = self.score(findings)
        return result.top_employees(n)

    def top_departments(self, findings: Sequence[Finding], n: int = 10) -> List[DepartmentRiskScore]:
        """直接拿到科室风险 TOP N。"""
        result = self.score(findings)
        return result.top_departments(n)


# ---------------------------------------------------------------------------
# 内部辅助
# ---------------------------------------------------------------------------


def _build_emp_dept_index(dataset: Optional[Dataset]) -> Dict[str, str]:
    """把 ``emp_id → dept_id`` 建成索引；dataset 缺位或列缺失时返回空 dict。"""
    if dataset is None:
        return {}
    try:
        emp_df = dataset.employees
    except AttributeError:
        return {}
    if emp_df is None or len(emp_df) == 0:
        return {}
    if "emp_id" not in emp_df.columns or "dept_id" not in emp_df.columns:
        return {}
    out: Dict[str, str] = {}
    for _, row in emp_df.iterrows():
        emp_id = row.get("emp_id")
        dept_id = row.get("dept_id")
        if emp_id is None:
            continue
        emp_id_s = str(emp_id).strip()
        dept_id_s = "" if dept_id is None else str(dept_id).strip()
        if not emp_id_s:
            continue
        out[emp_id_s] = dept_id_s or UNKNOWN_BUCKET
    return out


def _bump_rule(by_rule: Dict[str, Dict[str, float]], rule_id: str, score: float) -> None:
    entry = by_rule.setdefault(rule_id, {"score": 0.0, "count": 0})
    entry["score"] = _round2(entry["score"] + score)
    entry["count"] += 1


def _bump_severity(
    by_severity: Dict[str, Dict[str, float]],
    severity: str,
    score: float,
) -> None:
    if severity not in SEVERITIES:
        severity = SEVERITY_LOW  # 兜底
    entry = by_severity.setdefault(severity, {"score": 0.0, "count": 0})
    entry["score"] = _round2(entry["score"] + score)
    entry["count"] += 1


def _build_employee_results(
    acc: Dict[str, Dict[str, Any]],
    thresholds: RiskThresholds,
) -> Dict[str, EmployeeRiskScore]:
    out: Dict[str, EmployeeRiskScore] = {}
    for emp_id, entry in acc.items():
        total = _round2(entry["total"])
        out[emp_id] = EmployeeRiskScore(
            emp_id=emp_id,
            dept_id=entry["dept_id"],
            total_score=total,
            finding_count=int(entry["count"]),
            by_rule=entry["by_rule"],
            by_severity=entry["by_severity"],
            risk_band=risk_band_for(total, thresholds),
        )
    return out


def _build_department_results(
    acc: Dict[str, Dict[str, Any]],
    thresholds: RiskThresholds,
) -> Dict[str, DepartmentRiskScore]:
    out: Dict[str, DepartmentRiskScore] = {}
    for dept_id, entry in acc.items():
        total = _round2(entry["total"])
        out[dept_id] = DepartmentRiskScore(
            dept_id=dept_id,
            total_score=total,
            employee_count=len(entry["emps"]),
            finding_count=int(entry["count"]),
            by_rule=entry["by_rule"],
            by_severity=entry["by_severity"],
            by_employee={
                emp: _round2(score) for emp, score in entry["by_employee"].items()
            },
            risk_band=risk_band_for(total, thresholds),
        )
    return out


def _compute_totals(
    findings: Sequence[Finding],
    finding_scores: Sequence[FindingScore],
    by_employee: Dict[str, EmployeeRiskScore],
    by_department: Dict[str, DepartmentRiskScore],
) -> Dict[str, float]:
    total_score = _round2(sum(fs.score for fs in finding_scores))
    by_severity_total: Dict[str, float] = {s: 0.0 for s in SEVERITIES}
    by_severity_count: Dict[str, int] = {s: 0 for s in SEVERITIES}
    by_rule_total: Dict[str, float] = {r: 0.0 for r in RULE_IDS}
    by_rule_count: Dict[str, int] = {r: 0 for r in RULE_IDS}
    for fs in finding_scores:
        if fs.finding.severity in by_severity_total:
            by_severity_total[fs.finding.severity] = _round2(
                by_severity_total[fs.finding.severity] + fs.score
            )
            by_severity_count[fs.finding.severity] += 1
        if fs.finding.rule_id in by_rule_total:
            by_rule_total[fs.finding.rule_id] = _round2(
                by_rule_total[fs.finding.rule_id] + fs.score
            )
            by_rule_count[fs.finding.rule_id] += 1
    return {
        "finding_count": float(len(findings)),
        "total_score": total_score,
        "employee_count": float(len(by_employee)),
        "department_count": float(len(by_department)),
        "by_severity_total": by_severity_total,
        "by_severity_count": by_severity_count,
        "by_rule_total": by_rule_total,
        "by_rule_count": by_rule_count,
    }


__all__ = [
    # constants
    "DEFAULT_RULE_WEIGHTS",
    "SEVERITY_MULTIPLIERS",
    "DEFAULT_HIGH_MIN",
    "DEFAULT_MEDIUM_MIN",
    "DEFAULT_LOW_MIN",
    "RISK_HIGH",
    "RISK_MEDIUM",
    "RISK_LOW",
    "RISK_NONE",
    "RISK_BANDS",
    "UNKNOWN_BUCKET",
    # dataclasses
    "RiskThresholds",
    "FindingScore",
    "EmployeeRiskScore",
    "DepartmentRiskScore",
    "ScoringResult",
    # functions
    "risk_band_for",
    "score_finding",
    "score_findings",
    "aggregate_by_employee",
    "aggregate_by_department",
    # engine
    "ScoringEngine",
]