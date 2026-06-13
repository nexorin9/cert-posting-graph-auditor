"""R1 异常规则：持证缺失（员工在岗但缺少岗位必需的证书类型）。

业务含义
--------

依据《中华人民共和国医师法》《护士条例》《放射诊疗管理规定》等法规，
医务人员必须在取得相应资格证书后方可从事对应岗位工作。R1 检查：

> **员工 → 岗位（POSTED_AT）→ 必需证书类型集合（matrix.required_for_post）vs
> 实际持证类型集合（HOLDS 边中 Certificate.cert_type）**，对每名在岗员工
> 计算 ``missing = required - held``，对 ``missing`` 中每个 cert_type 生成一条
> Finding。

判定口径
--------

1. **只看存在性**：R1 不区分证书状态（VALID / EXPIRING_SOON / EXPIRED），
   只要 HOLDS 边存在即视为「持有」（R2 单独处理过期）。这样避免与 R2
   重复报警，也避免将「已过期但未复证」的员工从 R1 名单中漏掉。
2. **universal_certs 自动并入**：调用 :meth:`PostCertMatrix.required_for_post`
   已自动并入 ``alias_map.universal_certs``（如 ``FIRST_AID_CERT``）。
3. **别名归一**：通过 :class:`CertAliasMap.normalize` 归一后再做集合差，
   避免「护士持『执业护士证』未被识别为 PRACTICE_LICENSE」类误报。
4. **post_code 为空 / 未知岗位**：跳过（无法判定必需证），由 R3 / R5 等规则
   单独处理。
5. **dept_id 缺失**：仍生成 Finding，``dept_id`` 字段留空（不阻断）。

证据链
------

每条 Finding 至少 2 条 EvidenceRef：

1. **post 节点引用**（``posts.yaml`` 行）：声明该 cert_type 为必需。
2. **employee 节点引用**（``employees.yaml`` 行）：员工在该岗位。

若 mock 端在 ``posts.yaml`` 的 ``required_cert_types`` 中写了多个 cert_type，
则对应每个缺失 cert_type 都能在 evidence snippet 中看到具体行号。

报告输出
--------

* 每张缺失证书 1 条 Finding（即使某员工缺多张，也是多条 Finding 而非 1 条）。
* ``missing_certs`` 字段保存单元素 tuple ``(cert_type,)``，便于报告层 / 评分
  层差异化处理。
* ``severity`` 按岗位 ``risk_level`` 映射（critical→high, high→medium，
  medium/low→low），便于 RuleEngine 汇总后排序。

落地岗位
--------

医务科、人事科、信息科、放射防护组在飞检 / 等级评审前调用本规则，
生成「持证缺失清单」并通知相关员工限期补证 / 转岗。

约束
----

* 单个 Finding 实例 < 1 KB，避免大批量 Finding 占用过多内存。
* detect() 一次遍历在岗员工，时间复杂度 O(N × K)，N = 员工数，
  K = 平均岗位必需证书数（K 通常 ≤ 5），整体 O(N)。
"""
from __future__ import annotations

import logging
from typing import Iterable, List, Optional, Set

from cert_audit.engine.post_cert_matrix import PostCertMatrix
from cert_audit.graph.builder import GraphBuilder
from cert_audit.graph.nodes import NodeKind

from .finding import (
    EvidenceRef,
    Finding,
    RULE_R1_MISSING,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SOURCE_EMPLOYEES,
    SOURCE_POSTS,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

#: 风险等级映射：岗位 risk_level → Finding severity
_RISK_LEVEL_TO_SEVERITY = {
    "critical": SEVERITY_HIGH,
    "high": SEVERITY_MEDIUM,
    "medium": SEVERITY_LOW,
    "low": SEVERITY_LOW,
}

#: 默认 severity（岗位无 risk_level 或未知值时使用）
_DEFAULT_SEVERITY = SEVERITY_MEDIUM


# ---------------------------------------------------------------------------
# 主入口：detect()
# ---------------------------------------------------------------------------


def detect(
    builder: GraphBuilder,
    matrix: PostCertMatrix,
    *,
    post_code: Optional[str] = None,
    dept_id: Optional[str] = None,
) -> List[Finding]:
    """扫描在岗员工持证缺失情况。

    Parameters
    ----------
    builder:
        :class:`cert_audit.graph.builder.GraphBuilder` 实例（含完整图谱）。
    matrix:
        :class:`cert_audit.engine.post_cert_matrix.PostCertMatrix` 实例。
    post_code:
        可选过滤：仅扫描指定岗位的员工（``None`` 表示全部岗位）。
    dept_id:
        可选过滤：仅扫描指定科室的员工（``None`` 表示全部科室）。

    Returns
    -------
    list[Finding]
        Finding 列表。每张缺失证书 1 条 Finding，已按
        ``(dept_id, post_code, emp_id, cert_type)`` 排序，便于报告层直接渲染。

    Notes
    -----
    * ``post_code`` 与 ``dept_id`` 可同时传（AND 关系）。
    * 员工持证缺失多张时，会生成多条 Finding（每张 1 条）。
    """
    if builder is None:
        raise ValueError("detect(builder, matrix) 必须传入 builder")
    if matrix is None:
        raise ValueError("detect(builder, matrix) 必须传入 matrix")

    findings: List[Finding] = []

    # 1) 候选员工列表：基于 POSTED_AT 边遍历
    emp_ids = _candidate_employees(builder, post_code=post_code, dept_id=dept_id)

    if not emp_ids:
        logger.info(
            "R1: 候选员工为空（post_code=%s, dept_id=%s），返回空列表",
            post_code,
            dept_id,
        )
        return findings

    # 2) 对每名员工计算 missing = required - held
    for emp_id in sorted(emp_ids):
        finding = _detect_for_employee(builder, matrix, emp_id)
        findings.extend(finding)

    # 3) 排序：dept_id → post_code → emp_id → cert_type
    findings.sort(
        key=lambda f: (
            str(f.dept_id or ""),
            str(f.post_code or ""),
            str(f.emp_id or ""),
            str(f.cert_type or ""),
        )
    )

    logger.info(
        "R1 扫描完成：候选员工=%d，命中缺失 Finding=%d",
        len(emp_ids),
        len(findings),
    )
    return findings


# ---------------------------------------------------------------------------
# 内部辅助
# ---------------------------------------------------------------------------


def _candidate_employees(
    builder: GraphBuilder,
    *,
    post_code: Optional[str],
    dept_id: Optional[str],
) -> List[str]:
    """根据过滤器返回候选员工 ID 列表（去重）。"""

    candidates: Set[str] = set()

    # 路径 1：从 POSTED_AT 边出发（更准：以岗位为锚点）
    if post_code is not None:
        if builder._has_node(NodeKind.POST, post_code):  # noqa: SLF001（内部约定）
            candidates.update(
                builder.incoming(post_code, kind=NodeKind.EMPLOYEE)
            )
    else:
        # 遍历所有 POST 节点
        for node_id, data in builder.graph.nodes(data=True):
            kind = data.get("kind")
            if kind == NodeKind.POST:
                candidates.update(
                    builder.incoming(node_id, kind=NodeKind.EMPLOYEE)
                )

    # 路径 2：dept_id 过滤（在候选集合中按 employee.dept_id 二次过滤）
    if dept_id is not None and candidates:
        filtered: Set[str] = set()
        for emp_id in candidates:
            emp_node = builder._node_index.get(  # noqa: SLF001
                (NodeKind.EMPLOYEE, emp_id)
            )
            if emp_node is None:
                continue
            if str(emp_node.payload.get("dept_id") or "") == str(dept_id):
                filtered.add(emp_id)
        candidates = filtered

    return sorted(candidates)


def _detect_for_employee(
    builder: GraphBuilder,
    matrix: PostCertMatrix,
    emp_id: str,
) -> List[Finding]:
    """对单名员工计算 R1 Finding（可能多条，每张缺失证 1 条）。"""

    emp_node = builder._node_index.get((NodeKind.EMPLOYEE, emp_id))  # noqa: SLF001
    if emp_node is None:
        return []

    payload = emp_node.payload or {}
    emp_post = str(payload.get("post_code") or "").strip()
    emp_dept = str(payload.get("dept_id") or "").strip() or None
    emp_name = str(payload.get("name") or "").strip()

    # 无 post_code → 无法判定，跳过
    if not emp_post:
        logger.debug("R1: 员工 %s 无 post_code，跳过", emp_id)
        return []

    # 计算 missing（已在 PostCertMatrix 中并入 universal_certs + 别名归一）
    held_types = _held_cert_types(builder, emp_id)
    missing = matrix.missing_for_post(emp_post, held_types)
    if not missing:
        return []

    # 岗位 risk_level → severity
    post_risk = str(matrix.post_to_risk.get(emp_post) or "")
    severity = _RISK_LEVEL_TO_SEVERITY.get(post_risk, _DEFAULT_SEVERITY)

    # post 行号（用于 evidence）
    post_node = builder._node_index.get((NodeKind.POST, emp_post))  # noqa: SLF001
    post_line = None
    post_name = ""
    if post_node is not None:
        raw_idx = post_node.payload.get("row_index")
        if isinstance(raw_idx, int):
            post_line = raw_idx + 1  # 行号 1-based
        post_name = str(post_node.payload.get("post_name") or "").strip()

    # employee 行号
    emp_line = None
    raw_idx = payload.get("row_index")
    if isinstance(raw_idx, int):
        emp_line = raw_idx + 1

    findings: List[Finding] = []
    for cert_type in missing:
        evidence = _build_evidence(
            emp_id=emp_id,
            emp_line=emp_line,
            post_code=emp_post,
            post_name=post_name,
            post_line=post_line,
            cert_type=cert_type,
            emp_name=emp_name,
            dept_id=emp_dept,
        )
        msg = _format_message(
            emp_id=emp_id,
            emp_name=emp_name,
            post_code=emp_post,
            post_name=post_name,
            cert_type=cert_type,
        )
        action = _format_action(post_risk)

        findings.append(
            Finding(
                rule_id=RULE_R1_MISSING,
                severity=severity,
                emp_id=emp_id,
                post_code=emp_post,
                dept_id=emp_dept,
                cert_type=cert_type,
                cert_id=None,
                message=msg,
                evidence_refs=evidence,
                suggested_action=action,
                missing_certs=(cert_type,),
                extra={"post_risk_level": post_risk},
            )
        )

    return findings


def _held_cert_types(builder: GraphBuilder, emp_id: str) -> Set[str]:
    """返回员工持有的所有 cert_type 集合（去重，大小写无关）。"""

    held: Set[str] = set()
    for cert_id in builder.neighbors(emp_id, kind=NodeKind.CERTIFICATE):
        cnode = builder._node_index.get(  # noqa: SLF001
            (NodeKind.CERTIFICATE, cert_id)
        )
        if cnode is None:
            continue
        ct = str(cnode.payload.get("cert_type") or "").strip().upper()
        if ct:
            held.add(ct)
    return held


def _build_evidence(
    *,
    emp_id: str,
    emp_line: Optional[int],
    post_code: str,
    post_name: str,
    post_line: Optional[int],
    cert_type: str,
    emp_name: str,
    dept_id: Optional[str],
) -> tuple:
    """构建 Finding 的证据链 tuple（post 必需 + employee 定岗 两条）。"""

    refs: list = []

    # 1) post 必需证据
    post_snippet = (
        f"岗位 {post_code}"
        f"{('（' + post_name + '）') if post_name else ''}"
        f"声明必需证书：{cert_type}"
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

    # 2) employee 定岗证据
    emp_snippet = (
        f"员工 {emp_id}"
        f"{('（' + emp_name + '）') if emp_name else ''}"
        f"当前定岗 {post_code}"
        f"{('，归属 ' + dept_id) if dept_id else ''}"
    )
    emp_field_path = "employees[?emp_id=" + emp_id + "].post_code"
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

    return tuple(refs)


def _format_message(
    *,
    emp_id: str,
    emp_name: str,
    post_code: str,
    post_name: str,
    cert_type: str,
) -> str:
    """生成 Finding.message（中性化措辞，给医务科 / 信息科阅读）。"""

    label = f"{emp_id}（{emp_name}）" if emp_name else emp_id
    post_label = f"{post_code}（{post_name}）" if post_name else post_code
    return (
        f"员工 {label} 在岗 {post_label}，"
        f"但缺少该岗位必需证书：{cert_type}。"
        f"建议限期补证或调整岗位，详见证据链。"
    )


def _format_action(post_risk: str) -> str:
    """根据岗位风险等级给出建议整改动作。"""

    if post_risk in ("critical", "high"):
        return (
            "立即暂停相关设备 / 操作权限；限期 30 日内补齐证书或调整岗位；"
            "补证完成后重新登记 HOLDS 边。"
        )
    if post_risk == "medium":
        return (
            "限期 60 日内补齐证书或调整岗位；与员工 / 科室负责人书面沟通整改计划。"
        )
    return (
        "限期 90 日内补齐证书或调整岗位；纳入下一轮常规核查清单。"
    )


# ---------------------------------------------------------------------------
# 过滤工具（便于 RuleEngine 与 CLI 子命令复用）
# ---------------------------------------------------------------------------


def filter_findings(
    findings: Iterable[Finding],
    *,
    rule_id: Optional[str] = None,
    emp_id: Optional[str] = None,
    post_code: Optional[str] = None,
    dept_id: Optional[str] = None,
    severity: Optional[str] = None,
) -> List[Finding]:
    """按维度过滤 Finding 列表（AND 关系）。

    Parameters
    ----------
    findings:
        待过滤 Finding 列表。
    rule_id:
        按规则 ID 过滤（如 ``"R1"``）；``None`` 不过滤。
    emp_id:
        按员工 ID 过滤。
    post_code:
        按岗位代码过滤。
    dept_id:
        按科室 ID 过滤。
    severity:
        按风险等级过滤（如 ``"high"``）。

    Returns
    -------
    list[Finding]
        过滤后的 Finding 列表（保持输入顺序）。
    """

    out: List[Finding] = []
    for f in findings:
        if rule_id is not None and f.rule_id != rule_id:
            continue
        if emp_id is not None and f.emp_id != emp_id:
            continue
        if post_code is not None and f.post_code != post_code:
            continue
        if dept_id is not None and f.dept_id != dept_id:
            continue
        if severity is not None and f.severity != severity:
            continue
        out.append(f)
    return out


__all__ = [
    "detect",
    "filter_findings",
]