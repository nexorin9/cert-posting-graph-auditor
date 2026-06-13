"""R3 异常规则：证书类型与岗位需求错位（员工持有「岗位不需要」的证书）。

业务含义
--------

依据《中华人民共和国医师法》《护士条例》《放射诊疗管理规定》等法规，
医务人员必须在「与岗位匹配」的资格证书范围内从业。错位（持有非本岗位所需证书）
是飞检与等级评审中常见但容易被忽视的合规问题，常见场景：

1. **专业错位**：护士持有「ICU 专科护士证」但定岗在普通门诊；医师持有
   「麻醉药品印鉴卡」但实际不参与麻醉。
2. **级别错位**：低级别医师持有「执业医师证」但定岗在护士岗位；
   「执业助理医师证」持有者被安排在主治医师岗位。
3. **跨科室错位**：放射科技师持有「执业医师证」（疑似套证 / 系统错登）；
   检验科技师持有「执业护士证」。

判定口径
--------

R3 与 R1 / R2 的核心区别：

* **R1 是「缺」**：员工在岗但缺少岗位必需证书。
* **R2 是「过期」**：员工持有岗位必需证书但 lifecycle 异常。
* **R3 是「有但不对」**：员工持有的证书类型**不在当前岗位必需证书列表内**。

判定逻辑：

1. **基于 :class:`PostCertMatrix.required_for_post`**：调用此方法已自动并入
   ``alias_map.universal_certs``（如 ``FIRST_AID_CERT``），因此已被配置为
   「跨岗位通用」的证书不会触发 R3。
2. **错位 = held_types - required_types**：遍历员工 HOLDS 边中每张证书
   的 ``cert_type``，与 ``matrix.required_for_post(post_code)`` 做集合差。
3. **白名单（universal_certs）已由 matrix 处理**：本规则无需再额外判断白名单。
4. **与 R1 独立**：错位的证书不能同时是缺失证书（集合差已经做了这件事）。
5. **post_code 缺失 / 未知岗位**：跳过（无法判定必需证）。

severity 分档
------------

错位的严重程度取决于两个维度：

* **证书本身的风险范围**（错位后可能造成的最大损害）：
  ``ANESTHESIA`` / ``RADIATION_SAFETY`` / ``RADIO_OPERATOR`` / ``ICU_SPECIALTY``
  等「可独立执行高风险操作」的证书 → medium；其他 → low。
* **岗位的风险等级**（错位行为发生地的风险）：
  ``critical`` / ``high`` 岗位 → severity 升一档。

最终映射：

==========================  ============================  =================
错位证书风险类别             岗位 risk_level               severity
==========================  ============================  =================
高风险证书（可执行高危操作）  critical / high              high
高风险证书（可执行高危操作）  medium / low / 未知           medium
普通证书                     critical / high              medium
普通证书                     medium / low / 未知           low
==========================  ============================  =================

证据链
------

每条 Finding 至少 3 条 EvidenceRef：

1. **证书节点引用**（``certificates.yaml`` 行）：证书 PK / 类型 / 签发日期。
2. **员工节点引用**（``employees.yaml`` 行）：证书持有人 + 当前定岗。
3. **岗位节点引用**（``posts.yaml`` 行）：声明该岗位必需的 cert_type
   （提示该 cert_type 不在必需列表内，便于信息科 / 医务科反向核对）。

报告输出
--------

* 每张错位证书 1 条 Finding（即使某员工多张错位，也是多条 Finding）。
* ``missing_certs`` 保持空 tuple（与 R1 / R2 区分）。
* ``extra`` 字段保留 ``required_types``（该岗位实际必需证书集合，便于报告层
  显示「岗位需要 X / Y，员工实际持有 A / B」的对照）。

落地岗位
--------

* **医务科** — 主责：执业证 / 麻醉药品印鉴卡错位。
* **人事科** — 主责：大型设备上岗证、放射工作人员证错位。
* **信息科** — 协助：HIS 系统中「人员资质」字段与实际岗位不一致的回查。
* **放射防护组** — 主责：辐射防护 / 放射工作人员证错位。

约束
----

* 时间复杂度 O(N × K)，N = 员工数，K = 平均持证数（与 R1 同量级）。
* 单 Finding 实例 < 1 KB。
"""
from __future__ import annotations

import logging
from typing import Iterable, List, Optional, Set, Tuple

from cert_audit.engine.post_cert_matrix import PostCertMatrix
from cert_audit.graph.builder import GraphBuilder
from cert_audit.graph.nodes import NodeKind

from .finding import (
    EvidenceRef,
    Finding,
    RULE_R3_MISMATCH,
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

#: 「可执行高风险操作」的错位证书（影响最大，severity 起步 medium）
#: 依据《麻醉药品管理办法》《放射诊疗管理规定》《特种设备安全法》等：
#: - ANESTHESIA       : 麻醉药品处方权
#: - RADIATION_SAFETY : 辐射防护 / 放射工作人员证
#: - RADIO_OPERATOR   : 大型放射设备操作证
#: - ICU_SPECIALTY    : ICU 专科护士 / 医师
#: - BLOOD_TRANSFUSION: 输血科资质
_HIGH_RISK_CERT_TYPES = frozenset({
    "ANESTHESIA",
    "RADIATION_SAFETY",
    "RADIO_OPERATOR",
    "ICU_SPECIALTY",
    "BLOOD_TRANSFUSION",
})

#: 风险等级映射：高风险岗位
_HIGH_RISK_POSTS = frozenset({"critical", "high"})

#: severity 升档映射
_SEVERITY_UP = {
    SEVERITY_LOW: SEVERITY_MEDIUM,
    SEVERITY_MEDIUM: SEVERITY_HIGH,
    SEVERITY_HIGH: SEVERITY_HIGH,  # 已是最高
}


# ---------------------------------------------------------------------------
# 主入口：detect()
# ---------------------------------------------------------------------------


def detect(
    builder: GraphBuilder,
    matrix: PostCertMatrix,
    *,
    emp_id: Optional[str] = None,
    dept_id: Optional[str] = None,
    post_code: Optional[str] = None,
) -> List[Finding]:
    """扫描员工持有「岗位不需要」证书的情况。

    Parameters
    ----------
    builder:
        :class:`cert_audit.graph.builder.GraphBuilder` 实例（图谱已构建）。
    matrix:
        :class:`cert_audit.engine.post_cert_matrix.PostCertMatrix` 实例，
        提供 ``required_for_post(post_code)`` 反查。
    emp_id:
        可选过滤：仅扫描指定员工（``None`` 表示全部员工）。
    dept_id:
        可选过滤：仅扫描指定科室（``None`` 表示全部科室）。
    post_code:
        可选过滤：仅扫描指定岗位的员工（``None`` 表示全部岗位）。

    Returns
    -------
    list[Finding]
        Finding 列表。每张错位证书 1 条 Finding，已按
        ``(dept_id, post_code, emp_id, cert_type)`` 排序。

    Notes
    -----
    * 多个过滤参数同时传时按 AND 关系组合。
    * R3 不处理证书 lifecycle：错位的证书即使已过期（由 R2 报），仍在此处报
      「错位」（避免漏掉「错位且过期」的复合异常；但报告层可按 extra 字段
      联合提示）。
    """
    if builder is None:
        raise ValueError("detect(builder, matrix) 必须传入 builder")
    if matrix is None:
        raise ValueError("detect(builder, matrix) 必须传入 matrix")

    findings: List[Finding] = []

    # 1) 候选员工列表（按过滤器）
    emp_ids = _candidate_employees(
        builder, emp_id=emp_id, dept_id=dept_id, post_code=post_code
    )
    if not emp_ids:
        logger.info(
            "R3: 候选员工为空（emp_id=%s, dept_id=%s, post_code=%s），返回空列表",
            emp_id,
            dept_id,
            post_code,
        )
        return findings

    # 2) 对每名员工扫描错位证书
    for emp in sorted(emp_ids):
        emp_findings = _detect_for_employee(builder, matrix, emp)
        findings.extend(emp_findings)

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
        "R3 扫描完成：候选员工=%d，命中错位 Finding=%d",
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
    """对单名员工扫描其错位证书（持证类型不在当前岗位必需列表内）。"""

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
        logger.debug("R3: 员工 %s 无 post_code，跳过", emp_id)
        return []

    # 必需证书类型集合（已并入 universal_certs + 别名归一）
    required_types = set(matrix.required_for_post(emp_post))

    # post 节点行号 / 名称 / risk_level
    post_node = builder._node_index.get((NodeKind.POST, emp_post))  # noqa: SLF001
    post_line = None
    post_name = ""
    if post_node is not None:
        post_line = _row_line(post_node.payload)
        post_name = str(post_node.payload.get("post_name") or "").strip()
    post_risk = str(matrix.post_to_risk.get(emp_post) or "")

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

        # 已并入 universal_certs 的错位不在此处判 → required_for_post 已合并
        # 如果 cert_type 在必需列表 → 不是错位
        if cert_type in required_types:
            continue

        severity = _severity_for(cert_type, post_risk)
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
            required_types=sorted(required_types),
        )
        msg = _format_message(
            emp_id=emp_id,
            emp_name=emp_name,
            post_code=emp_post,
            post_name=post_name,
            cert_type=cert_type,
        )
        action = _format_action(cert_type)

        findings.append(
            Finding(
                rule_id=RULE_R3_MISMATCH,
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
                    "required_types": sorted(required_types),
                    "post_risk_level": post_risk,
                    "is_high_risk_cert": cert_type in _HIGH_RISK_CERT_TYPES,
                },
            )
        )

    return findings


def _severity_for(cert_type: str, post_risk: str) -> str:
    """根据错位证书风险类别与岗位风险等级计算 severity。

    映射表见模块 docstring。
    """
    is_high_risk_cert = cert_type in _HIGH_RISK_CERT_TYPES
    is_high_risk_post = post_risk in _HIGH_RISK_POSTS

    if is_high_risk_cert and is_high_risk_post:
        return SEVERITY_HIGH
    if is_high_risk_cert and not is_high_risk_post:
        return SEVERITY_MEDIUM
    if not is_high_risk_cert and is_high_risk_post:
        return _SEVERITY_UP[SEVERITY_LOW]
    # not high_risk_cert and not high_risk_post
    return SEVERITY_LOW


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
    required_types: List[str],
) -> Tuple[EvidenceRef, ...]:
    """构建 Finding 的证据链 tuple（证书 + 员工 + 岗位 三条）。"""

    refs: List[EvidenceRef] = []

    # 1) 证书节点引用
    cert_snippet = (
        f"证书 {cert_id} 类型为 {cert_type}，"
        f"持有人为员工 {emp_id}"
        f"{('（' + emp_name + '）') if emp_name else ''}。"
    )
    cert_field_path = f"certificates[?cert_id={cert_id}].cert_type"
    if cert_line is not None:
        cert_field_path = f"certificates[{cert_line}].cert_type"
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
        f"，持有证书 {cert_id}（{cert_type}）。"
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

    # 3) 岗位节点引用（说明该岗位必需证书列表，不含错位证书）
    req_zh = (
        "、".join(required_types) if required_types else "（该岗位未声明必需证书）"
    )
    post_snippet = (
        f"岗位 {post_code}"
        f"{('（' + post_name + '）') if post_name else ''}"
        f"声明必需证书为：{req_zh}；"
        f"员工持有的 {cert_type} 不在该必需列表内。"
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
        f"持有的证书 {cert_type} 不在该岗位必需证书列表内（错位）。"
        f"建议核对证书归属与岗位匹配，必要时调整岗位或调整持证范围。"
    )


def _format_action(cert_type: str) -> str:
    """根据错位证书风险类别给出建议整改动作。"""

    if cert_type in _HIGH_RISK_CERT_TYPES:
        return (
            "立即核对证书归属：若员工实际执行相关高风险操作，应调整岗位或补齐"
            "岗位必需证书；若员工实际未执行相关操作，应在 HIS 系统中将该证书"
            "移出当前员工持证集合，避免套证 / 越权。同步通知医务科 / 人事科"
            " / 放射防护组复核。"
        )
    return (
        "核对证书归属与岗位匹配：若员工实际从事相关业务，应调整岗位或补齐"
        "岗位必需证书；若员工实际不从事该业务，应在 HIS 系统中调整持证范围。"
        "30 日内完成整改并书面报备。"
    )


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
    is_high_risk_cert: Optional[bool] = None,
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
    is_high_risk_cert:
        按错位证书是否属于「高风险类」（ANESTHESIA / RADIATION_SAFETY /
        RADIO_OPERATOR / ICU_SPECIALTY / BLOOD_TRANSFUSION）过滤；
        ``None`` 不过滤。

    Returns
    -------
    list[Finding]
        过滤后的 Finding 列表（保持输入顺序）。
    """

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
        if is_high_risk_cert is not None:
            flag = (f.extra or {}).get("is_high_risk_cert") if f.extra else None
            if bool(flag) != bool(is_high_risk_cert):
                continue
        out.append(f)
    return out


__all__ = [
    "detect",
    "filter_findings",
    "_HIGH_RISK_CERT_TYPES",  # 公开给上层（如报告层）使用
]
