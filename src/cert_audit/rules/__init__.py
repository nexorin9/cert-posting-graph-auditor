"""异常规则子包：R1 持证缺失 / R2 过期 / R3 类型错位 / R4 越权访问 / R5 证书冲突。

本子包输出三类核心对象：

* :class:`Finding` + :class:`EvidenceRef` — 统一异常 Finding 数据结构（T10 起）
* :func:`r1_missing_cert.detect` — R1 持证缺失检测函数
* :func:`r2_expired_cert.detect` — R2 证书过期 / 即将过期检测函数（T11 起）
* :func:`r3_type_mismatch.detect` — R3 证书类型错位检测函数（T12 起）
* :func:`r4_unauthorized_access.detect` — R4 越权访问检测函数（T13 起）
* :func:`r5_cert_conflict.detect` — R5 证书冲突（cert_no 冲突 + 互斥证书）检测函数（T14 起）
* :class:`RuleEngine` — R1–R5 统一调度 + 过滤 + 汇总引擎（T15 起）
* :func:`r1_missing_cert.filter_findings` — Finding 列表过滤工具

R5 证书冲突在同目录下独立模块化（r5_cert_conflict.py），由
:mod:`cert_audit.rules.engine`（T15）汇总为 RuleEngine。
"""

from cert_audit.rules.finding import (
    EvidenceRef,
    Finding,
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
    SOURCE_CERTIFICATES,
    SOURCE_DEPARTMENTS,
    SOURCE_EMPLOYEES,
    SOURCE_EQUIPMENT_ACCESS,
    SOURCE_POSTS,
)
from cert_audit.rules.r1_missing_cert import detect as detect_r1_missing_cert
from cert_audit.rules.r1_missing_cert import filter_findings as filter_findings_r1
from cert_audit.rules.r2_expired_cert import detect as detect_r2_expired_cert
from cert_audit.rules.r2_expired_cert import filter_findings as filter_findings_r2
from cert_audit.rules.r3_type_mismatch import (
    _HIGH_RISK_CERT_TYPES,
    detect as detect_r3_type_mismatch,
    filter_findings as filter_findings_r3,
)
from cert_audit.rules.r4_unauthorized_access import (
    REPEAT_THRESHOLD,
    detect as detect_r4_unauthorized_access,
    filter_findings as filter_findings_r4,
)
from cert_audit.rules.r5_cert_conflict import (
    DEFAULT_MUTEX_RULES,
    MutexRule,
    detect as detect_r5_cert_conflict,
    filter_findings as filter_findings_r5,
)
from cert_audit.rules.engine import (
    ALL_RULES,
    DEFAULT_RULE_ORDER,
    RuleEngine,
    RuleEngineError,
    RuleRunResult,
    SEVERITY_RANK,
    run_all_rules,
    sort_findings,
)

__all__ = [
    # 数据结构
    "EvidenceRef",
    "Finding",
    # 规则 ID 与风险等级常量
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
    "SEVERITY_RANK",
    # 源数据路径常量
    "SOURCE_POSTS",
    "SOURCE_EMPLOYEES",
    "SOURCE_CERTIFICATES",
    "SOURCE_EQUIPMENT_ACCESS",
    "SOURCE_DEPARTMENTS",
    # R3 高风险证书常量
    "_HIGH_RISK_CERT_TYPES",
    # R4 反复越权阈值
    "REPEAT_THRESHOLD",
    # R5 互斥规则
    "MutexRule",
    "DEFAULT_MUTEX_RULES",
    # 引擎（T15）
    "ALL_RULES",
    "DEFAULT_RULE_ORDER",
    "RuleEngine",
    "RuleEngineError",
    "RuleRunResult",
    "sort_findings",
    "run_all_rules",
    # 检测函数
    "detect_r1_missing_cert",
    "detect_r2_expired_cert",
    "detect_r3_type_mismatch",
    "detect_r4_unauthorized_access",
    "detect_r5_cert_conflict",
    # 过滤工具
    "filter_findings_r1",
    "filter_findings_r2",
    "filter_findings_r3",
    "filter_findings_r4",
    "filter_findings_r5",
    # 兼容别名（早期 R1 测试使用；T15 RuleEngine 之后建议迁移到带后缀版本）
    "filter_findings",
]

# 向后兼容别名：早期 R1 测试 / 旧代码仍按 ``from cert_audit.rules import filter_findings`` 导入。
# T15 RuleEngine 落地后，所有调用应迁移到 ``filter_findings_r1`` / ``filter_findings_r2`` 等带后缀版本。
filter_findings = filter_findings_r1