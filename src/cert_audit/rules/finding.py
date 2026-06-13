"""统一 Finding 数据结构 + 证据链引用（EvidenceRef）。

设计动机
--------

五类异常规则（R1 持证缺失 / R2 过期 / R3 类型错位 / R4 越权访问 / R5 证书冲突）
的运行结果需要落到一份统一的「整改清单」上：医务科、信息科、人事科、放射防护
组每月对照这份清单落实整改，并在飞检与等级评审前作为台账导出。

每条 Finding 必须满足：

1. **可定位**：通过 ``emp_id`` / ``post_code`` / ``dept_id`` / ``cert_id`` /
   ``cert_type`` 至少 1 项定位到具体对象。
2. **可追溯**：通过 ``evidence_refs`` 反向追溯到源数据（YAML/CSV 行号 + 字段）。
3. **可执行**：通过 ``message`` + ``suggested_action`` 给出可粘贴进整改通知的
   中性化措辞（**不**采用「控方/辩方」「有罪推定」等隐喻）。
4. **可排序**：通过 ``rule_id`` + ``severity`` 让上层（RuleEngine / 报告层）做
   排序、分组、评分，无需规则层各自实现聚合。

字段约定
--------

* ``rule_id`` 使用 ``"R1"`` ~ ``"R5"`` 五个常量（在 :data:`RULE_IDS` 内）。
* ``severity`` 取 ``"high"`` / ``"medium"`` / ``"low"``（与 scoring 模块阈值
  对齐）；本模块不强制 enum，便于未来扩展。
* ``evidence_refs`` 是 :class:`EvidenceRef` 的 tuple，**每条 Finding 至少 1 条**。
* ``missing_certs`` 仅 R1 使用：缺失证书类型的有序列表（其他规则保持空 tuple）。

边界处理
--------

* 所有字符串字段允许空串（``""``）表示「无对应信息」，便于上层安全格式化。
* ``frozen=True``：保证 Finding 实例不可变，避免报告层 / 评分层意外修改。
* ``EvidenceRef.line_no`` 可为 ``None``（聚合或多源场景无单一来源）。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Tuple


# ---------------------------------------------------------------------------
# 规则 ID 与风险等级常量（RuleEngine 共用）
# ---------------------------------------------------------------------------

#: 五类异常规则的 rule_id 常量
RULE_IDS: Tuple[str, ...] = ("R1", "R2", "R3", "R4", "R5")

#: R1 持证缺失
RULE_R1_MISSING = "R1"
#: R2 证书过期 / 即将过期
RULE_R2_EXPIRED = "R2"
#: R3 证书类型与岗位需求错位
RULE_R3_MISMATCH = "R3"
#: R4 越权访问（设备访问日志 vs 证书范围）
RULE_R4_UNAUTHORIZED = "R4"
#: R5 证书编号冲突 / 互斥证书
RULE_R5_CONFLICT = "R5"

#: 风险等级常量
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
SEVERITY_LOW = "low"
SEVERITIES: Tuple[str, ...] = (SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW)

#: 默认源数据路径常量（用于 EvidenceRef）
SOURCE_POSTS = "posts.yaml"
SOURCE_EMPLOYEES = "employees.yaml"
SOURCE_CERTIFICATES = "certificates.yaml"
SOURCE_EQUIPMENT_ACCESS = "equipment_access.csv"
SOURCE_DEPARTMENTS = "departments.yaml"


# ---------------------------------------------------------------------------
# 证据链引用
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EvidenceRef:
    """证据链引用：从 Finding 反向追溯到源数据的能力。

    Attributes
    ----------
    source_path:
        源数据文件路径（如 ``"posts.yaml"`` / ``"equipment_access.csv"``）。
    line_no:
        数据行号（**1-based**，与编辑器 / 表格查看器一致；聚合场景可为 ``None``）。
    snippet:
        数据片段的中文摘要（≤120 字），便于粘贴进整改通知正文。
    field_path:
        字段路径，如 ``"posts[5].required_cert_types[0]"``；无明确字段时可空串。
    """

    source_path: str
    line_no: Optional[int] = None
    snippet: str = ""
    field_path: str = ""

    def to_dict(self) -> dict:
        """转可 JSON 序列化的 dict。"""
        return {
            "source_path": self.source_path,
            "line_no": self.line_no,
            "snippet": self.snippet,
            "field_path": self.field_path,
        }


# ---------------------------------------------------------------------------
# 统一 Finding
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    """统一异常 Finding（五类规则共用，RuleEngine 汇总后入报表）。

    Attributes
    ----------
    rule_id:
        规则 ID，如 ``"R1"``（取值见 :data:`RULE_IDS`）。
    severity:
        风险等级，取值见 :data:`SEVERITIES`。
    emp_id:
        员工 ID（可空：R5 证书编号冲突可能只涉及证书本身）。
    post_code:
        岗位代码（可空：证书冲突场景可能无岗位）。
    dept_id:
        科室 ID（可空：若员工无明确科室归属）。
    cert_type:
        涉及证书类型（可空：非证书相关规则）。
    cert_id:
        涉及证书 ID（可空：缺失证书时无 cert 实例）。
    message:
        中文说明（≤200 字），给医务科 / 信息科 / 人事科阅读。
    evidence_refs:
        证据链引用 tuple（**至少 1 条**，否则视为不完整 Finding）。
    suggested_action:
        建议整改动作（≤120 字），中性化措辞。
    missing_certs:
        缺失证书类型的有序 tuple（**仅 R1 使用**：缺失的多个证书类型；其他规则
        保持空 tuple）。注意：R1 spec 是「对每张缺失证生成一条 Finding」，
        因此 ``missing_certs`` 通常为单元素 tuple（如 ``("ICU_SPECIALTY",)``），
        但保留多元素能力以便 R1 衍生场景（如「一次性报告某员工的全部缺失证」）。
    extra:
        规则专属扩展字段（dict），用于评分层 / 报告层做差异化处理。
    """

    rule_id: str
    severity: str
    emp_id: Optional[str] = None
    post_code: Optional[str] = None
    dept_id: Optional[str] = None
    cert_type: Optional[str] = None
    cert_id: Optional[str] = None
    message: str = ""
    evidence_refs: Tuple[EvidenceRef, ...] = ()
    suggested_action: str = ""
    missing_certs: Tuple[str, ...] = ()
    extra: Mapping[str, Any] = field(default_factory=dict)

    # ------------------------------------------------------------------ 校验

    def __post_init__(self) -> None:
        """构造期校验：rule_id ∈ RULE_IDS / severity ∈ SEVERITIES / 至少 1 条 evidence。"""

        if self.rule_id not in RULE_IDS:
            raise ValueError(
                f"Finding.rule_id 必须是 {RULE_IDS!r} 之一，得到 {self.rule_id!r}"
            )
        if self.severity not in SEVERITIES:
            raise ValueError(
                f"Finding.severity 必须是 {SEVERITIES!r} 之一，得到 {self.severity!r}"
            )
        if not self.evidence_refs:
            # 允许空 tuple 仅在调用方显式声明（极少见，多用于 RuleEngine 内部中转）；
            # 但常规检测场景必须至少 1 条
            import logging

            logging.getLogger(__name__).warning(
                "Finding %s %s %s 没有 evidence_refs，建议补充",
                self.rule_id,
                self.emp_id,
                self.cert_type,
            )

    # ------------------------------------------------------------------ 序列化

    def to_dict(self) -> dict:
        """转可 JSON 序列化的 dict。"""

        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "emp_id": self.emp_id,
            "post_code": self.post_code,
            "dept_id": self.dept_id,
            "cert_type": self.cert_type,
            "cert_id": self.cert_id,
            "message": self.message,
            "evidence_refs": [e.to_dict() for e in self.evidence_refs],
            "suggested_action": self.suggested_action,
            "missing_certs": list(self.missing_certs),
            "extra": dict(self.extra),
        }

    # ------------------------------------------------------------------ 工具

    def short_id(self) -> str:
        """短标识（用于报告 / 控制台快速定位）：``"R1 E0001 ICU_SPECIALTY"``。"""

        parts = [self.rule_id]
        if self.emp_id:
            parts.append(self.emp_id)
        if self.cert_type:
            parts.append(self.cert_type)
        elif self.missing_certs:
            parts.append("+".join(self.missing_certs))
        return " ".join(parts)

    def __repr__(self) -> str:  # pragma: no cover - 调试用
        return (
            f"Finding({self.short_id()}, severity={self.severity}, "
            f"evidence={len(self.evidence_refs)})"
        )


__all__ = [
    "RULE_IDS",
    "RULE_R1_MISSING",
    "RULE_R2_EXPIRED",
    "RULE_R3_MISMATCH",
    "RULE_R4_UNAUTHORIZED",
    "RULE_R5_CONFLICT",
    "SEVERITY_HIGH",
    "SEVERITY_MEDIUM",
    "SEVERITY_LOW",
    "SEVERITIES",
    "SOURCE_POSTS",
    "SOURCE_EMPLOYEES",
    "SOURCE_CERTIFICATES",
    "SOURCE_EQUIPMENT_ACCESS",
    "SOURCE_DEPARTMENTS",
    "EvidenceRef",
    "Finding",
]