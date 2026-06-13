"""R2 异常规则：证书过期 / 即将过期（员工持有的必需证书状态异常）。

业务含义
--------

依据《医师定期考核管理办法》《护士条例》《放射工作人员职业健康管理办法》等
法规，多类医务人员证书（执业证、辐射防护培训合格证、特种设备操作证等）存在
明确的「有效期」与「复证窗口」。医院在飞检 / 等级评审前需要：

1. **已过期证书**（``EXPIRED``）— 必须立即暂停相关业务（处方权、设备操作
   权、放射工作权等），限期完成复证 / 重考 / 备案。
2. **即将过期证书**（``EXPIRING_SOON``，剩余 ≤ ``warn_days``，默认 90 天）
   — 列入下一季度复证清单，提前与员工 / 培训方 / 主管部门沟通，避免过期后
   出现业务断档。

判定口径
--------

1. **只看必需证书**：仅对 ``matrix.required_for_post(post_code)`` 中的证书
   类型判定；非必需证书（如护理员持电工证）即使过期也不报，避免噪音。
2. **状态机驱动**：由 :mod:`cert_audit.engine.cert_lifecycle` 给出
   ``valid`` / ``expiring_soon`` / ``expired`` / ``invalid_date`` 四态；本
   规则仅对 ``EXPIRED`` 与 ``EXPIRING_SOON`` 生成 Finding。
3. **universal_certs 自动并入**：必需证书集合已包含 ``alias_map.universal_certs``
   （如 ``FIRST_AID_CERT``），与 R1 口径一致。
4. **每张过期/即将过期证书 1 条 Finding**（与 R1 同口径，便于汇总后按
   员工 / 证书聚合）。
5. **severity 分档**：``EXPIRED`` 默认为 ``medium``，但岗位 ``risk_level``
   为 ``critical`` 或 ``high`` 时升级为 ``high``（影响高风险操作如放射、麻醉、
   急救）；``EXPIRING_SOON`` 默认为 ``low``，高风险岗位升至 ``medium``。

证据链
------

每条 Finding 至少 3 条 EvidenceRef：

1. **证书节点引用**（``certificates.yaml`` 行）：证书 PK / 类型 / 到期日。
2. **员工节点引用**（``employees.yaml`` 行）：证书持有人 + 当前定岗。
3. **岗位节点引用**（``posts.yaml`` 行）：声明该 cert_type 为必需。

``suggested_action`` 按证书状态给两档建议（已过期：立即停岗 + 限期复证；
即将过期：纳入复证清单 + 提前对接）。

落地岗位
--------

* **医务科** — 主责：执业医师 / 护士执业证 / 麻醉药品印鉴卡等。
* **人事科** — 主责：大型设备上岗证、放射工作人员证、辐射防护培训证。
* **信息科** — 协助：HIS 系统对过期证书员工的「强制培训锁」配置回查。
* **放射防护组** — 主责：辐射防护与放射工作人员证。

约束
----

* 时间复杂度 O(N)，N = 必需证书实例数（HOLDS 边数）。
* 单 Finding 实例 < 1 KB。
* ``extra`` 字段保留 ``days_to_expiry`` / ``cert_status`` / ``post_risk_level``
  供评分层 / 报告层差异化处理。
"""
from __future__ import annotations

import logging
from typing import Iterable, List, Optional, Set, Tuple

from cert_audit.engine.cert_lifecycle import CertificateStatus
from cert_audit.engine.post_cert_matrix import PostCertMatrix
from cert_audit.graph.builder import GraphBuilder
from cert_audit.graph.nodes import NodeKind

from .finding import (
    EvidenceRef,
    Finding,
    RULE_R2_EXPIRED,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SOURCE_CERTIFICATES,
    SOURCE_EMPLOYEES,
    SOURCE_POSTS,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

#: 风险等级映射：岗位 risk_level × 证书状态 → Finding severity
#: 优先级：高风险岗位 + 已过期 → high；其它组合见下表
_STATUS_TO_DEFAULT_SEVERITY = {
    CertificateStatus.EXPIRED: SEVERITY_MEDIUM,
    CertificateStatus.EXPIRING_SOON: SEVERITY_LOW,
}

#: 风险岗位（critical / high）下，severity 升级一档
_HIGH_RISK_POSTS = frozenset({"critical", "high"})

#: 默认 severity（状态非 EXPIRED/EXPIRING_SOON 时使用，不会触发）
_DEFAULT_SEVERITY = SEVERITY_LOW


# ---------------------------------------------------------------------------
# 主入口：detect()
# ---------------------------------------------------------------------------


def detect(
    builder: GraphBuilder,
    matrix: PostCertMatrix,
    today,
    *,
    warn_days: int = 90,
    emp_id: Optional[str] = None,
    dept_id: Optional[str] = None,
    post_code: Optional[str] = None,
) -> List[Finding]:
    """扫描员工持有的必需证书中已过期 / 即将过期的证书。

    Parameters
    ----------
    builder:
        :class:`cert_audit.graph.builder.GraphBuilder` 实例（图谱已构建，
        证书节点 ``payload.status`` 已由 lifecycle 阶段写入）。
    matrix:
        :class:`cert_audit.engine.post_cert_matrix.PostCertMatrix` 实例，
        提供 ``required_for_post(post_code)`` 反查。
    today:
        基准日（``date`` / ``datetime`` / ``pd.Timestamp``，由 lifecycle 兼容）。
    warn_days:
        预警窗口（天），默认 90；通常与 :func:`cert_lifecycle.classify` 保持一致。
    emp_id:
        可选过滤：仅扫描指定员工（``None`` 表示全部员工）。
    dept_id:
        可选过滤：仅扫描指定科室（``None`` 表示全部科室）。
    post_code:
        可选过滤：仅扫描指定岗位的员工（``None`` 表示全部岗位）。

    Returns
    -------
    list[Finding]
        Finding 列表。每张过期 / 即将过期证书 1 条 Finding，已按
        ``(dept_id, post_code, emp_id, cert_id)`` 排序。

    Notes
    -----
    * 多个过滤参数同时传时按 AND 关系组合。
    * ``warn_days`` 与 ``builder`` 构造期使用的 ``warn_days`` 不必一致：若
      本参数较小，则更多证书落入 ``EXPIRING_SOON``；若较大，则反向。本规则
      以**证书节点 payload.status** 为准（构造期已计算），不再二次分类。
    """
    if builder is None:
        raise ValueError("detect(builder, matrix, today) 必须传入 builder")
    if matrix is None:
        raise ValueError("detect(builder, matrix, today) 必须传入 matrix")
    if today is None:
        raise ValueError("detect(builder, matrix, today) 必须传入 today")

    findings: List[Finding] = []

    # 1) 候选员工列表（按过滤器）
    emp_ids = _candidate_employees(
        builder, emp_id=emp_id, dept_id=dept_id, post_code=post_code
    )
    if not emp_ids:
        logger.info(
            "R2: 候选员工为空（emp_id=%s, dept_id=%s, post_code=%s），返回空列表",
            emp_id,
            dept_id,
            post_code,
        )
        return findings

    # 2) 对每名员工扫描必需证书状态
    for emp in sorted(emp_ids):
        emp_findings = _detect_for_employee(builder, matrix, emp)
        findings.extend(emp_findings)

    # 3) 排序：dept_id → post_code → emp_id → cert_id
    findings.sort(
        key=lambda f: (
            str(f.dept_id or ""),
            str(f.post_code or ""),
            str(f.emp_id or ""),
            str(f.cert_id or ""),
        )
    )

    logger.info(
        "R2 扫描完成：候选员工=%d，命中过期/即将过期 Finding=%d（warn_days=%d）",
        len(emp_ids),
        len(findings),
        warn_days,
    )
    return findings


# ---------------------------------------------------------------------------
# 内部辅助
# ---------------------------------------------------------------------------


def _candidate_employees(
    builder: GraphBuilder,
    *,
    emp_id: Optional[str],
    dept_id: Optional[str],
    post_code: Optional[str],
) -> List[str]:
    """根据过滤器返回候选员工 ID 列表（去重，按 emp_id 升序）。"""

    candidates: Set[str] = set()

    # 路径 1：emp_id 直接定位
    if emp_id is not None:
        if builder._has_node(NodeKind.EMPLOYEE, emp_id):  # noqa: SLF001
            candidates.add(emp_id)

    # 路径 2：post_code → 该岗位下所有员工
    if post_code is not None:
        if builder._has_node(NodeKind.POST, post_code):  # noqa: SLF001
            candidates.update(
                builder.incoming(post_code, kind=NodeKind.EMPLOYEE)
            )

    # 路径 3：未指定 emp_id / post_code 时，遍历所有在岗员工（POSTED_AT 边）
    if emp_id is None and post_code is None:
        for node_id, data in builder.graph.nodes(data=True):
            kind = data.get("kind")
            if kind != NodeKind.POST:
                continue
            candidates.update(builder.incoming(node_id, kind=NodeKind.EMPLOYEE))

    # 路径 4：dept_id 二次过滤
    if dept_id is not None and candidates:
        filtered: Set[str] = set()
        for e in candidates:
            enode = builder._node_index.get((NodeKind.EMPLOYEE, e))  # noqa: SLF001
            if enode is None:
                continue
            if str(enode.payload.get("dept_id") or "") == str(dept_id):
                filtered.add(e)
        candidates = filtered

    return sorted(candidates)


def _detect_for_employee(
    builder: GraphBuilder,
    matrix: PostCertMatrix,
    emp_id: str,
) -> List[Finding]:
    """对单名员工扫描其必需证书的过期 / 即将过期情况。"""

    emp_node = builder._node_index.get((NodeKind.EMPLOYEE, emp_id))  # noqa: SLF001
    if emp_node is None:
        return []

    payload = emp_node.payload or {}
    emp_post = str(payload.get("post_code") or "").strip()
    emp_dept = str(payload.get("dept_id") or "").strip() or None
    emp_name = str(payload.get("name") or "").strip()
    emp_line = _row_line(payload)

    # 无 post_code → 无法判定必需证，跳过
    if not emp_post:
        logger.debug("R2: 员工 %s 无 post_code，跳过", emp_id)
        return []

    # 必需证书类型集合（已并入 universal_certs + 别名归一）
    required_types = set(matrix.required_for_post(emp_post))
    if not required_types:
        return []

    # 岗位 risk_level
    post_risk = str(matrix.post_to_risk.get(emp_post) or "")

    # post 节点行号 / 名称
    post_node = builder._node_index.get((NodeKind.POST, emp_post))  # noqa: SLF001
    post_line = None
    post_name = ""
    if post_node is not None:
        post_line = _row_line(post_node.payload)
        post_name = str(post_node.payload.get("post_name") or "").strip()

    findings: List[Finding] = []
    # 遍历员工持有的证书（HAS 边 → CERTIFICATE 节点）
    held_cert_ids = list(builder.neighbors(emp_id, kind=NodeKind.CERTIFICATE))
    for cert_id in held_cert_ids:
        cert_node = builder._node_index.get(  # noqa: SLF001
            (NodeKind.CERTIFICATE, cert_id)
        )
        if cert_node is None:
            continue

        cert_type = str(cert_node.payload.get("cert_type") or "").strip().upper()
        if not cert_type:
            continue

        # 非必需证书 → 跳过（避免噪音）
        if cert_type not in required_types:
            continue

        # 状态判定
        status_str = str(cert_node.payload.get("status") or "").strip().lower()
        status = _parse_status(status_str)
        if status not in (CertificateStatus.EXPIRED, CertificateStatus.EXPIRING_SOON):
            continue

        days_to_expiry = cert_node.payload.get("days_to_expiry")
        # days_to_expiry 在 builder 端可能是 int / None（NaT 已被转 None）
        days_clean: Optional[int]
        if days_to_expiry is None:
            days_clean = None
        else:
            try:
                days_clean = int(days_to_expiry)
            except (TypeError, ValueError):
                days_clean = None

        severity = _severity_for(status, post_risk)
        cert_line = _row_line(cert_node.payload)

        evidence = _build_evidence(
            emp_id=emp_id,
            emp_name=emp_name,
            emp_line=emp_line,
            dept_id=emp_dept,
            post_code=emp_post,
            post_name=post_name,
            post_line=post_line,
            cert_id=cert_id,
            cert_type=cert_type,
            cert_line=cert_line,
            status=status,
            days_to_expiry=days_clean,
        )
        msg = _format_message(
            emp_id=emp_id,
            emp_name=emp_name,
            post_code=emp_post,
            post_name=post_name,
            cert_type=cert_type,
            status=status,
            days_to_expiry=days_clean,
        )
        action = _format_action(status)

        findings.append(
            Finding(
                rule_id=RULE_R2_EXPIRED,
                severity=severity,
                emp_id=emp_id,
                post_code=emp_post,
                dept_id=emp_dept,
                cert_type=cert_type,
                cert_id=cert_id,
                message=msg,
                evidence_refs=evidence,
                suggested_action=action,
                missing_certs=(),
                extra={
                    "cert_status": status.value,
                    "days_to_expiry": days_clean,
                    "post_risk_level": post_risk,
                },
            )
        )

    return findings


def _parse_status(raw: str) -> CertificateStatus:
    """把证书节点 payload.status 字符串解析为枚举。"""

    raw_norm = (raw or "").strip().lower()
    if raw_norm.startswith("certificatestatus."):
        raw_norm = raw_norm.split(".", 1)[1].lower()
    for s in CertificateStatus:
        if s.value == raw_norm:
            return s
    # 兜底：未识别 → INVALID_DATE（不应触发 R2）
    return CertificateStatus.INVALID_DATE


def _severity_for(
    status: CertificateStatus,
    post_risk: str,
) -> str:
    """根据证书状态与岗位风险等级计算 severity。"""

    base = _STATUS_TO_DEFAULT_SEVERITY.get(status, _DEFAULT_SEVERITY)
    # VALID / INVALID_DATE / 未知状态不应触发本规则，但若调用方传入，按 low 处理
    if status not in (CertificateStatus.EXPIRED, CertificateStatus.EXPIRING_SOON):
        return SEVERITY_LOW
    if post_risk in _HIGH_RISK_POSTS:
        if base == SEVERITY_LOW:
            return SEVERITY_MEDIUM
        if base == SEVERITY_MEDIUM:
            return SEVERITY_HIGH
    return base


def _row_line(payload: dict) -> Optional[int]:
    """从 payload 提取 row_index，转 1-based 行号；不存在则 None。"""

    raw = payload.get("row_index")
    if isinstance(raw, int):
        return raw + 1
    return None


def _build_evidence(
    *,
    emp_id: str,
    emp_name: str,
    emp_line: Optional[int],
    dept_id: Optional[str],
    post_code: str,
    post_name: str,
    post_line: Optional[int],
    cert_id: str,
    cert_type: str,
    cert_line: Optional[int],
    status: CertificateStatus,
    days_to_expiry: Optional[int],
) -> Tuple[EvidenceRef, ...]:
    """构建 Finding 的证据链 tuple（证书 + 员工 + 岗位 三条）。"""

    refs: List[EvidenceRef] = []

    # 1) 证书节点引用
    days_zh = _format_days_zh(status, days_to_expiry)
    cert_snippet = (
        f"证书 {cert_id}（{cert_type}）状态：{status.value}；"
        f"{days_zh}。"
    )
    cert_field_path = f"certificates[?cert_id={cert_id}].expire_date"
    if cert_line is not None:
        cert_field_path = f"certificates[{cert_line}].expire_date"
    refs.append(
        EvidenceRef(
            source_path=SOURCE_CERTIFICATES,
            line_no=cert_line,
            snippet=cert_snippet,
            field_path=cert_field_path,
        )
    )

    # 2) 员工节点引用
    emp_snippet = (
        f"员工 {emp_id}"
        f"{('（' + emp_name + '）') if emp_name else ''}"
        f"当前定岗 {post_code}"
        f"{('，归属 ' + dept_id) if dept_id else ''}"
        f"，持有证书 {cert_id}。"
    )
    emp_field_path = f"employees[?emp_id={emp_id}].post_code"
    if emp_line is not None:
        emp_field_path = f"employees[{emp_line}].post_code"
    refs.append(
        EvidenceRef(
            source_path=SOURCE_EMPLOYEES,
            line_no=emp_line,
            snippet=emp_snippet,
            field_path=emp_field_path,
        )
    )

    # 3) 岗位节点引用
    post_snippet = (
        f"岗位 {post_code}"
        f"{('（' + post_name + '）') if post_name else ''}"
        f"声明必需证书：{cert_type}。"
    )
    post_field_path = f"posts[?post_code={post_code}].required_cert_types"
    if post_line is not None:
        post_field_path = f"posts[{post_line}].required_cert_types"
    refs.append(
        EvidenceRef(
            source_path=SOURCE_POSTS,
            line_no=post_line,
            snippet=post_snippet,
            field_path=post_field_path,
        )
    )

    return tuple(refs)


def _format_days_zh(status: CertificateStatus, days_to_expiry: Optional[int]) -> str:
    """把 days_to_expiry 翻译为中文时间说明。"""

    if days_to_expiry is None:
        if status == CertificateStatus.EXPIRED:
            return "已过期（具体天数缺失）"
        if status == CertificateStatus.EXPIRING_SOON:
            return "即将过期（具体天数缺失）"
        return "天数未知"

    if status == CertificateStatus.EXPIRED:
        n = abs(days_to_expiry)
        return f"已过期 {n} 天"
    # EXPIRING_SOON
    if days_to_expiry == 0:
        return "当天到期"
    return f"剩余 {days_to_expiry} 天"


def _format_message(
    *,
    emp_id: str,
    emp_name: str,
    post_code: str,
    post_name: str,
    cert_type: str,
    status: CertificateStatus,
    days_to_expiry: Optional[int],
) -> str:
    """生成 Finding.message（中性化措辞）。"""

    label = f"{emp_id}（{emp_name}）" if emp_name else emp_id
    post_label = f"{post_code}（{post_name}）" if post_name else post_code
    days_zh = _format_days_zh(status, days_to_expiry)
    if status == CertificateStatus.EXPIRED:
        return (
            f"员工 {label} 在岗 {post_label}，其岗位必需证书 {cert_type} "
            f"已过期（{days_zh}）。建议立即暂停相关业务并限期复证。"
        )
    # EXPIRING_SOON
    return (
        f"员工 {label} 在岗 {post_label}，其岗位必需证书 {cert_type} "
        f"即将过期（{days_zh}）。建议纳入复证清单并提前对接培训 / 主管部门。"
    )


def _format_action(status: CertificateStatus) -> str:
    """根据证书状态给出建议整改动作。"""

    if status == CertificateStatus.EXPIRED:
        return (
            "立即暂停该员工相关处方权 / 设备操作权 / 放射工作权等业务权限；"
            "限期 30 日内完成复证 / 重考 / 备案；HIS 系统同步标记「过期锁」。"
            "复证完成后重新登记 HOLDS 边与 lifecycle 状态。"
        )
    if status == CertificateStatus.EXPIRING_SOON:
        return (
            "将证书列入下一季度复证清单，提前与员工 / 培训方 / 主管部门沟通；"
            "到期前 30 天复核进度，避免业务断档。"
        )
    return "请核对证书状态数据完整性。"


# ---------------------------------------------------------------------------
# 过滤工具（便于 RuleEngine 与 CLI 子命令复用）
# ---------------------------------------------------------------------------


def filter_findings(
    findings: Iterable[Finding],
    *,
    emp_id: Optional[str] = None,
    post_code: Optional[str] = None,
    dept_id: Optional[str] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
) -> List[Finding]:
    """按维度过滤 Finding 列表（AND 关系）。

    Parameters
    ----------
    findings:
        待过滤 Finding 列表。
    emp_id:
        按员工 ID 过滤。
    post_code:
        按岗位代码过滤。
    dept_id:
        按科室 ID 过滤。
    severity:
        按风险等级过滤（如 ``"high"``）。
    status:
        按证书生命周期状态过滤（如 ``"expired"`` / ``"expiring_soon"``）；
        接受枚举或小写字符串。

    Returns
    -------
    list[Finding]
        过滤后的 Finding 列表（保持输入顺序）。
    """

    status_norm: Optional[str] = None
    if status is not None:
        if isinstance(status, CertificateStatus):
            status_norm = status.value
        else:
            status_norm = str(status).strip().lower()

    out: List[Finding] = []
    for f in findings:
        if emp_id is not None and f.emp_id != emp_id:
            continue
        if post_code is not None and f.post_code != post_code:
            continue
        if dept_id is not None and f.dept_id != dept_id:
            continue
        if severity is not None and f.severity != severity:
            continue
        if status_norm is not None:
            f_status = (f.extra or {}).get("cert_status") if f.extra else None
            if str(f_status or "").lower() != status_norm:
                continue
        out.append(f)
    return out


__all__ = [
    "detect",
    "filter_findings",
]