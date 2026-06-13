"""R4 异常规则：越权访问（设备访问日志 vs 证书范围 vs 岗位权限）。

业务含义
--------

依据《医疗机构信息安全等级保护基本要求》《医疗设备操作人员资质管理规定》《放射
诊疗管理规定》等，医院员工操作设备时必须满足：

1. **岗位匹配**：在岗岗位属于设备归属科室或具备操作该设备的岗位类型。
2. **持证匹配**：持有岗位声明的「设备操作相关证书」（如执业医师证、大型设备
   上岗证、辐射防护培训证、ICU 专科证等）。
3. **频次合理**：同一员工 / 设备的反复越权访问应升级为高风险（疑似套证 /
   系统错登 / 越权操作）。

R4 通过对照 ``equipment_access.csv`` 中实际访问记录与图谱中 OPERATES / HOLDS /
POSTED_AT 三类边，识别「岗位 → 设备类别 → 必需证书」三个口径中至少一项不满足
的访问，作为「越权访问 Finding」输出。

判定口径
--------

R4 与 R1 / R2 / R3 的核心区别：

* **R1 是「缺」**：员工在岗但缺少岗位必需证书（静态检查）。
* **R2 是「过期」**：员工持有岗位必需证书但 lifecycle 异常（静态检查）。
* **R3 是「错位」**：员工持有的证书类型不在岗位必需列表内（静态检查）。
* **R4 是「实际访问」**：员工的**设备访问日志**与持证 / 岗位**不一致**（动态
  检查）。即使静态层面「岗位 → 持证 → 设备类别」都对，但若 ``equipment_access``
  中存在该员工的访问记录且与岗位 / 持证不匹配 → R4 命中。

判定逻辑（按以下优先级逐步判定）：

1. **岗位 → 设备类别匹配**：员工当前 ``post_code`` 的 ``required_cert_types``
   是否包含设备类别所需证书？若包含 → **PASS**（岗位授权）。
2. **持证匹配**：员工 HOLDS 边的 ``cert_type`` 集合是否覆盖设备类别所需证书？
   若覆盖 → **PASS**（个人持证授权）。
3. 否则 → **Finding**（越权访问）。

设备类别 → 必需证书映射（内置常量 ``_EQUIPMENT_CATEGORY_REQUIRED_CERTS``）：

=================  ==================================================
设备类别 (EQ_<CAT>)   必需证书类型
=================  ==================================================
CT / MR            ``RADIO_OPERATOR`` + ``MEDICAL_EQUIP_LICENSE``
US                  ``MEDICAL_EQUIP_LICENSE``
BLOOD               ``BLOOD_TRANSFUSION``
ICU                 ``ICU_SPECIALTY``
其他 / 未识别        ``MEDICAL_EQUIP_LICENSE``（默认兜底）
=================  ==================================================

注：依据 ``posts.yaml`` 中放射科技师 / 超声科技师 / 输血科技师 / ICU 护士的
``required_cert_types``，与 R3 高风险证书分类（ANESTHESIA /
RADIATION_SAFETY / RADIO_OPERATOR / ICU_SPECIALTY / BLOOD_TRANSFUSION）保持
口径一致。

severity 分档
------------

越权访问严重程度取决于三个维度：

* **设备类别风险**（CT / MR / ICU / BLOOD = high_risk；US = medium_risk；其他
  / 未识别 = low_risk）
* **操作类型风险**（``operate`` / ``export`` = high_risk_op；``login`` /
  ``maintain`` = low_risk_op）
* **频次风险**（同一 ``(emp_id, equipment_id)`` 对的越权记录 ≥
  ``REPEAT_THRESHOLD``（默认 3）= 升级为 high）

==========================  ============================  =================
设备类别                    操作类型                       severity
==========================  ============================  =================
high_risk 设备              high_risk_op                    high
high_risk 设备              low_risk_op                     medium
medium_risk 设备            high_risk_op                    medium
medium_risk 设备            low_risk_op                     low
low_risk 设备               任意                            low
==========================  ============================  =================

频次升级：若 ``count >= REPEAT_THRESHOLD``，severity 在原档基础上再升一档
（low → medium → high → high）。

证据链
------

每条 Finding 至少 3 条 EvidenceRef：

1. **设备访问记录引用**（``equipment_access.csv`` 行）：access_id + 时间戳 +
   操作类型 + 结果（success / denied / error）。
2. **员工节点引用**（``employees.yaml`` 行）：员工 + 当前定岗 + 持证集合
   （便于阅读时直接看到「员工实际持有什么证」）。
3. **设备节点引用**（``equipment_access.csv`` 设备 ID + 归属科室）：设备编号
   + 类别 + 归属科室。

若该员工有多次越权记录，``extra.repeat_count`` 包含总访问次数，便于报告层
聚合展示「反复越权」。

报告输出
--------

* 每条越权访问 1 条 Finding（即使同一员工同一设备多次访问，按 (emp, equip,
  op_type) 聚合 + 1 条 Finding，``extra.repeat_count`` 与 ``extra.access_ids``
  保存明细；与 R1「每张缺失证 1 条 Finding」的口径不同）。
* ``missing_certs`` 保持空 tuple（与 R1 / R2 / R3 区分）。
* ``cert_type`` 字段保存「设备类别所需证书集合」拼接（便于列表展示）。
* ``cert_id`` 字段保持空（R4 不指向具体证书节点）。

落地岗位
--------

* **医务科** — 主责：执业医师 / 护士越权操作设备（尤其麻醉 / 输血）。
* **人事科** — 主责：大型设备上岗证越权（CT / MR / 输血）。
* **信息科** — 主责：HIS 系统设备访问日志的异常监控与定期复核。
* **放射防护组** — 主责：辐射设备越权（CT / MR / 核医学）。
* **设备科 / 后勤** — 协助：与设备维护记录交叉核对。

约束
----

* 时间复杂度 O(M × K)，M = 设备访问日志行数，K = 设备类别所需证书数（K 通常
  ≤ 2），整体 O(M)。
* 单 Finding 实例 < 2 KB（含 access_ids 列表，单 (emp, eq, op) 聚合后）。
* ``equipment_id`` 未在图谱中 → 自动补建 Equipment 节点（与 GraphBuilder 一致），
  不阻断扫描。
"""
from __future__ import annotations

import logging
from collections import defaultdict
from typing import Iterable, List, Optional, Set, Tuple

import pandas as pd

from cert_audit.engine.post_cert_matrix import PostCertMatrix
from cert_audit.graph.builder import GraphBuilder
from cert_audit.graph.nodes import NodeKind

from .finding import (
    EvidenceRef,
    Finding,
    RULE_R4_UNAUTHORIZED,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SOURCE_EQUIPMENT_ACCESS,
    SOURCE_EMPLOYEES,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------


#: 设备类别 → 必需证书类型映射（与 posts.yaml 中放射 / 超声 / 输血 / ICU 岗位口径一致）
_EQUIPMENT_CATEGORY_REQUIRED_CERTS: dict[str, frozenset[str]] = {
    # CT / MR 共用：放射科技师 / 放射科医师的 required_cert_types
    "CT": frozenset({"RADIO_OPERATOR", "MEDICAL_EQUIP_LICENSE"}),
    "MR": frozenset({"RADIO_OPERATOR", "MEDICAL_EQUIP_LICENSE"}),
    # 超声：超声科技师的 required_cert_types
    "US": frozenset({"MEDICAL_EQUIP_LICENSE"}),
    # 输血：输血科技师的 required_cert_types
    "BLOOD": frozenset({"BLOOD_TRANSFUSION"}),
    # ICU：ICU 护士 / 主治医师的 required_cert_types 中 ICU 专科部分
    "ICU": frozenset({"ICU_SPECIALTY"}),
}

#: 设备类别风险等级（影响 severity 分档）
_EQUIPMENT_CATEGORY_RISK: dict[str, str] = {
    "CT": "high",
    "MR": "high",
    "BLOOD": "high",
    "ICU": "high",
    "US": "medium",
}

#: 默认设备类别风险（未识别的 EQ_<CAT>_<SEQ>，如 EQ_XRAY_001）
_DEFAULT_EQUIPMENT_RISK = "low"

#: 默认设备类别所需证书（未识别时兜底为 MEDICAL_EQUIP_LICENSE）
_DEFAULT_REQUIRED_CERTS = frozenset({"MEDICAL_EQUIP_LICENSE"})

#: 高风险操作类型（影响 severity 分档）
_HIGH_RISK_OP_TYPES = frozenset({"operate", "export"})
_LOW_RISK_OP_TYPES = frozenset({"login", "maintain"})

#: 同一 (emp_id, equipment_id, op_type) 越权访问次数阈值：超过则升级 severity 一档
REPEAT_THRESHOLD = 3

#: severity 升档映射
_SEVERITY_UP = {
    SEVERITY_LOW: SEVERITY_MEDIUM,
    SEVERITY_MEDIUM: SEVERITY_HIGH,
    SEVERITY_HIGH: SEVERITY_HIGH,  # 已是最高
}


# ---------------------------------------------------------------------------
# 设备类别解析（与 GraphBuilder._parse_equipment_category 口径一致）
# ---------------------------------------------------------------------------


def _parse_equipment_category(equipment_id: str) -> str:
    """从设备编号 ``EQ_<CAT>_<SEQ>`` 解析类别（如 ``"MR"``）。

    未匹配 ``EQ_<UPPER>_<DIGITS>`` 格式时返回空串。"""
    if not equipment_id:
        return ""
    parts = str(equipment_id).strip().split("_")
    if len(parts) < 3 or parts[0] != "EQ":
        return ""
    cat = parts[1].strip().upper()
    return cat


# ---------------------------------------------------------------------------
# 主入口：detect()
# ---------------------------------------------------------------------------


def detect(
    builder: GraphBuilder,
    matrix: PostCertMatrix,
    *,
    access_df: Optional[pd.DataFrame] = None,
    emp_id: Optional[str] = None,
    dept_id: Optional[str] = None,
    repeat_threshold: int = REPEAT_THRESHOLD,
) -> List[Finding]:
    """扫描设备访问日志，识别越权访问（岗位 / 持证与设备类别不匹配）。

    Parameters
    ----------
    builder:
        :class:`cert_audit.graph.builder.GraphBuilder` 实例（OPERATES /
        HOLDS / POSTED_AT 边已构建）。
    matrix:
        :class:`cert_audit.engine.post_cert_matrix.PostCertMatrix` 实例，
        提供 ``required_for_post(post_code)`` 反查岗位必需证书。
    access_df:
        设备访问日志（``equipment_access.csv`` 已加载的 DataFrame）。
        若为 ``None``，自动从 ``builder._dataset.equipment_access`` 取
        （仅在 ``builder._dataset`` 存在时可用）。
    emp_id:
        可选过滤：仅扫描指定员工（``None`` 表示全部员工）。
    dept_id:
        可选过滤：仅扫描指定科室（``None`` 表示全部科室）。
    repeat_threshold:
        同一 ``(emp_id, equipment_id, op_type)`` 越权访问次数阈值；超过此
        阈值则 severity 在原档基础上再升一档。默认 :data:`REPEAT_THRESHOLD` = 3。

    Returns
    -------
    list[Finding]
        Finding 列表。已按 ``(dept_id, emp_id, equipment_id, op_type)`` 排序。

    Notes
    -----
    * 单条 Finding 聚合同一 ``(emp_id, equipment_id, op_type)`` 下的全部越权
      记录：``extra.repeat_count`` + ``extra.access_ids`` 保存明细。
    * ``equipment_id`` 不在图谱中时，自动补建 Equipment 节点（与
      :class:`GraphBuilder` 一致，不阻断扫描）。
    * 设备类别未在 :data:`_EQUIPMENT_CATEGORY_REQUIRED_CERTS` 中 → 兜底为
      ``MEDICAL_EQUIP_LICENSE``，便于后续扩展。
    """
    if builder is None:
        raise ValueError("detect(builder, matrix) 必须传入 builder")
    if matrix is None:
        raise ValueError("detect(builder, matrix) 必须传入 matrix")
    if repeat_threshold is None or repeat_threshold < 1:
        raise ValueError(
            f"repeat_threshold 必须为正整数，得到 {repeat_threshold!r}"
        )

    # 1) 取 access_df（优先入参，回退 builder._dataset）
    if access_df is None:
        access_df = getattr(builder._dataset, "equipment_access", None)  # noqa: SLF001
        if access_df is None:
            logger.warning("R4: access_df 为空且 builder._dataset 无 equipment_access，返回空列表")
            return []

    if access_df.empty:
        logger.info("R4: access_df 为空 DataFrame，返回空列表")
        return []

    # 2) 按 (emp_id, equipment_id, op_type) 聚合访问记录
    grouped = _group_access(access_df)

    # 3) 对每组判定是否越权，生成 Finding
    findings: List[Finding] = []
    for (emp, eq, op_type), records in sorted(grouped.items()):
        # 过滤器（emp_id / dept_id）
        if emp_id is not None and emp != emp_id:
            continue
        if dept_id is not None:
            emp_node = builder._node_index.get((NodeKind.EMPLOYEE, emp))  # noqa: SLF001
            if emp_node is None:
                continue
            if str(emp_node.payload.get("dept_id") or "") != str(dept_id):
                continue

        authorized, missing = _is_authorized(builder, matrix, emp, eq)
        if authorized:
            continue

        finding = _build_finding(
            builder=builder,
            matrix=matrix,
            emp_id=emp,
            equipment_id=eq,
            op_type=op_type,
            records=records,
            missing=missing,
            repeat_threshold=repeat_threshold,
        )
        findings.append(finding)

    # 4) 排序：dept_id → emp_id → equipment_id → op_type
    findings.sort(
        key=lambda f: (
            str(f.dept_id or ""),
            str(f.emp_id or ""),
            str(f.extra.get("equipment_id") or ""),
            str(f.extra.get("op_type") or ""),
        )
    )

    logger.info(
        "R4 扫描完成：access_df 行数=%d，命中越权 Finding=%d（repeat_threshold=%d）",
        len(access_df),
        len(findings),
        repeat_threshold,
    )
    return findings


# ---------------------------------------------------------------------------
# 内部辅助
# ---------------------------------------------------------------------------


def _group_access(
    access_df: pd.DataFrame,
) -> dict[Tuple[str, str, str], List[dict]]:
    """按 ``(emp_id, equipment_id, op_type)`` 聚合访问记录。

    返回 ``{(emp, eq, op_type): [record_dict, ...]}``。每个 record_dict 含
    ``access_id`` / ``timestamp`` / ``result`` / ``remark``。
    """

    required_cols = {"emp_id", "equipment_id", "op_type", "access_id"}
    missing_cols = required_cols - set(access_df.columns)
    if missing_cols:
        raise ValueError(
            f"access_df 缺少必需列 {sorted(missing_cols)}；"
            f"实际列 = {list(access_df.columns)}"
        )

    grouped: dict[Tuple[str, str, str], List[dict]] = defaultdict(list)
    for _, row in access_df.iterrows():
        emp = str(row.get("emp_id") or "").strip()
        eq = str(row.get("equipment_id") or "").strip()
        op = str(row.get("op_type") or "").strip()
        if not emp or not eq or not op:
            continue
        ts_raw = row.get("timestamp")
        ts_str = ""
        if ts_raw is not None and not (isinstance(ts_raw, float) and pd.isna(ts_raw)):
            try:
                ts_str = pd.Timestamp(ts_raw).isoformat()
            except Exception:
                ts_str = str(ts_raw)
        grouped[(emp, eq, op)].append(
            {
                "access_id": str(row.get("access_id") or ""),
                "timestamp": ts_str,
                "result": str(row.get("result") or ""),
                "remark": str(row.get("remark") or "")[:100],
            }
        )
    return grouped


def _is_authorized(
    builder: GraphBuilder,
    matrix: PostCertMatrix,
    emp_id: str,
    equipment_id: str,
) -> Tuple[bool, Set[str]]:
    """判定员工是否有权访问设备。

    返回 ``(authorized, missing_certs)``：

    * ``authorized=True`` — 岗位授权或持证授权
    * ``missing_certs`` — 设备类别所需但员工缺失的证书集合（仅在
      ``authorized=False`` 时非空）

    优先级：

    1. **岗位授权**：员工当前 ``post_code`` 的 ``required_for_post`` 包含
       设备类别所需全部证书 → 授权通过。
    2. **持证授权**：员工 HOLDS 边的 ``cert_type`` 集合包含设备类别所需全部
       证书 → 授权通过。
    3. 否则 → 不授权，``missing_certs`` = 设备类别所需 - (岗位必需 ∪ 持证集合)
    """

    # 设备类别 → 必需证书集合
    cat = _parse_equipment_category(equipment_id)
    required = _EQUIPMENT_CATEGORY_REQUIRED_CERTS.get(cat, _DEFAULT_REQUIRED_CERTS)

    # 员工节点
    emp_node = builder._node_index.get((NodeKind.EMPLOYEE, emp_id))  # noqa: SLF001
    if emp_node is None:
        # 访问日志中有员工，但图谱无此员工节点（数据异常）→ 不授权
        return False, set(required)

    # 员工当前岗位
    post_code = str(emp_node.payload.get("post_code") or "").strip()

    # 员工持证集合
    held_types: Set[str] = set()
    for cert_id in builder.neighbors(emp_id, kind=NodeKind.CERTIFICATE):
        cnode = builder._node_index.get((NodeKind.CERTIFICATE, cert_id))  # noqa: SLF001
        if cnode is None:
            continue
        ct = str(cnode.payload.get("cert_type") or "").strip().upper()
        if ct:
            held_types.add(ct)

    # 1) 岗位授权
    if post_code:
        post_required = set(matrix.required_for_post(post_code))
        if required.issubset(post_required):
            return True, set()

    # 2) 持证授权
    if required.issubset(held_types):
        return True, set()

    # 3) 计算 missing（用于报告展示 + extra）
    combined = (set(matrix.required_for_post(post_code)) if post_code else set()) | held_types
    missing = set(required) - combined
    if not missing:
        # 兜底：combined 已覆盖 required 但两个分支都未触发（理论上不会发生）
        return True, set()
    return False, missing


def _severity_for(
    *,
    category: str,
    op_type: str,
    repeat_count: int,
    repeat_threshold: int,
) -> str:
    """根据设备类别 / 操作类型 / 频次计算 severity（与模块 docstring 一致）。"""

    cat_risk = _EQUIPMENT_CATEGORY_RISK.get(category, _DEFAULT_EQUIPMENT_RISK)
    op_high = op_type in _HIGH_RISK_OP_TYPES

    # 基础 severity 表
    if cat_risk == "high" and op_high:
        base = SEVERITY_HIGH
    elif cat_risk == "high" and not op_high:
        base = SEVERITY_MEDIUM
    elif cat_risk == "medium" and op_high:
        base = SEVERITY_MEDIUM
    elif cat_risk == "medium" and not op_high:
        base = SEVERITY_LOW
    else:  # cat_risk == "low" 或其他
        base = SEVERITY_LOW

    # 频次升级
    if repeat_count >= repeat_threshold:
        base = _SEVERITY_UP[base]

    return base


def _row_line(payload: dict) -> Optional[int]:
    """从 payload 提取 ``row_index``，转 1-based 行号；不存在返回 ``None``。"""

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
    equipment_id: str,
    equipment_dept: Optional[str],
    category: str,
    op_type: str,
    records: List[dict],
) -> Tuple[EvidenceRef, ...]:
    """构建 Finding 的证据链 tuple（设备访问记录 + 员工 + 设备 三条）。"""

    refs: List[EvidenceRef] = []

    # 1) 设备访问记录引用（第一条 + 频次提示）
    first = records[0] if records else {}
    access_id = str(first.get("access_id") or "")
    first_ts = str(first.get("timestamp") or "")
    result_zh = _result_zh(str(first.get("result") or ""))
    if len(records) == 1:
        access_snippet = (
            f"设备访问记录 {access_id}：员工 {emp_id}"
            f"{('（' + emp_name + '）') if emp_name else ''}"
            f"于 {first_ts} 操作 {equipment_id}（{category} 类别），"
            f"op_type={op_type}，result={result_zh}。"
        )
    else:
        access_snippet = (
            f"设备访问记录 {access_id}（共 {len(records)} 次）：员工 {emp_id}"
            f"{('（' + emp_name + '）') if emp_name else ''}"
            f"在 {first_ts} 首次操作 {equipment_id}（{category} 类别），"
            f"op_type={op_type}，result={result_zh}；"
            f"反复访问共计 {len(records)} 条记录。"
        )
    refs.append(
        EvidenceRef(
            source_path=SOURCE_EQUIPMENT_ACCESS,
            line_no=None,  # 多条记录聚合无单一 line_no，由 access_ids 列表保留
            snippet=access_snippet,
            field_path=(
                f"equipment_access[?access_id={access_id}]"
                if access_id
                else f"equipment_access[?emp_id={emp_id}&equipment_id={equipment_id}]"
            ),
        )
    )

    # 2) 员工节点引用（含岗位 + 持证概览）
    emp_snippet = (
        f"员工 {emp_id}"
        f"{('（' + emp_name + '）') if emp_name else ''}"
        f"当前定岗 {post_code or '（未定岗）'}"
        f"{('，归属 ' + dept_id) if dept_id else ''}，"
        f"操作设备 {equipment_id}（{category}）{op_type}。"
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

    # 3) 设备节点引用（设备编号 + 类别 + 归属科室）
    eq_snippet = (
        f"设备 {equipment_id}（类别 {category or '未识别'}）"
        f"{('归属科室 ' + equipment_dept) if equipment_dept else '（无主设备）'}；"
        f"操作 op_type={op_type}。"
    )
    refs.append(
        EvidenceRef(
            source_path=SOURCE_EQUIPMENT_ACCESS,  # 设备主信息来自访问日志（line_no=None）
            line_no=None,
            snippet=eq_snippet,
            field_path=f"equipment_access[?equipment_id={equipment_id}]",
        )
    )

    return tuple(refs)


def _result_zh(result: str) -> str:
    """``equipment_access.result`` → 中文展示。"""

    return {
        "success": "成功",
        "denied": "拒绝",
        "error": "异常",
    }.get(result, result or "未知")


def _build_finding(
    *,
    builder: GraphBuilder,
    matrix: PostCertMatrix,
    emp_id: str,
    equipment_id: str,
    op_type: str,
    records: List[dict],
    missing: Set[str],
    repeat_threshold: int,
) -> Finding:
    """组装单条越权访问 Finding（含 evidence + severity + extra）。"""

    # 员工节点（payload）
    emp_node = builder._node_index.get((NodeKind.EMPLOYEE, emp_id))  # noqa: SLF001
    emp_payload = (emp_node.payload if emp_node is not None else {}) or {}
    emp_name = str(emp_payload.get("name") or "")
    emp_dept = str(emp_payload.get("dept_id") or "") or None
    emp_post = str(emp_payload.get("post_code") or "")
    emp_line = _row_line(emp_payload)

    # 设备节点（payload）；不存在时自动补建（与 GraphBuilder 口径一致）
    eq_node = builder._node_index.get((NodeKind.EQUIPMENT, equipment_id))  # noqa: SLF001
    if eq_node is None:
        cat = _parse_equipment_category(equipment_id)
        eq_payload = {
            "equipment_category": cat,
            "dept_id": None,
        }
        equipment_dept_str: Optional[str] = None
    else:
        eq_payload = dict(eq_node.payload or {})
        equipment_dept_str = eq_payload.get("dept_id")

    category = str(eq_payload.get("equipment_category") or _parse_equipment_category(equipment_id) or "")
    repeat_count = len(records)
    severity = _severity_for(
        category=category,
        op_type=op_type,
        repeat_count=repeat_count,
        repeat_threshold=repeat_threshold,
    )

    # 证据链
    evidence = _build_evidence(
        emp_id=emp_id,
        emp_name=emp_name,
        emp_line=emp_line,
        dept_id=emp_dept,
        post_code=emp_post,
        equipment_id=equipment_id,
        equipment_dept=equipment_dept_str,
        category=category,
        op_type=op_type,
        records=records,
    )

    # message + action
    missing_list = sorted(missing) if missing else sorted(
        _EQUIPMENT_CATEGORY_REQUIRED_CERTS.get(category, _DEFAULT_REQUIRED_CERTS)
    )
    msg = _format_message(
        emp_id=emp_id,
        emp_name=emp_name,
        post_code=emp_post,
        equipment_id=equipment_id,
        category=category,
        op_type=op_type,
        repeat_count=repeat_count,
        missing=missing_list,
    )
    action = _format_action(category, op_type, repeat_count, repeat_threshold)

    # extra：保留报告层 / 评分层所需的元数据
    extra = {
        "equipment_id": equipment_id,
        "equipment_category": category,
        "equipment_dept": equipment_dept_str,
        "op_type": op_type,
        "repeat_count": repeat_count,
        "repeat_threshold": repeat_threshold,
        "missing_certs": missing_list,
        "access_ids": [str(r.get("access_id") or "") for r in records if r.get("access_id")],
        "first_timestamp": str(records[0].get("timestamp") or "") if records else "",
        "results": [str(r.get("result") or "") for r in records],
        "is_high_risk_equipment": category in {"CT", "MR", "BLOOD", "ICU"},
        "is_high_risk_op": op_type in _HIGH_RISK_OP_TYPES,
    }

    # cert_type 字段保存设备类别所需证书集合拼接（便于列表展示「缺什么证」）
    cert_type_field = "+".join(missing_list) if missing_list else ""

    return Finding(
        rule_id=RULE_R4_UNAUTHORIZED,
        severity=severity,
        emp_id=emp_id,
        post_code=emp_post or None,
        dept_id=emp_dept,
        cert_type=cert_type_field,
        cert_id=None,
        message=msg,
        evidence_refs=evidence,
        suggested_action=action,
        missing_certs=(),
        extra=extra,
    )


def _format_message(
    *,
    emp_id: str,
    emp_name: str,
    post_code: str,
    equipment_id: str,
    category: str,
    op_type: str,
    repeat_count: int,
    missing: List[str],
) -> str:
    """生成 Finding.message（中性化措辞，给信息科 / 医务科阅读）。"""

    label = f"{emp_id}（{emp_name}）" if emp_name else emp_id
    post_label = (
        f"{post_code}"
        if post_code
        else "（未定岗）"
    )
    missing_zh = "、".join(missing) if missing else "（设备类别所需证书）"
    if repeat_count > 1:
        return (
            f"员工 {label} 在岗 {post_label}，"
            f"对设备 {equipment_id}（{category or '未识别'} 类别）"
            f"存在 {repeat_count} 次 op_type={op_type} 的访问记录，"
            f"但其岗位 / 持证范围未覆盖设备类别所需证书：{missing_zh}。"
            f"建议核对岗位授权与持证范围，必要时调整岗位或停用访问权限。"
        )
    return (
        f"员工 {label} 在岗 {post_label}，"
        f"对设备 {equipment_id}（{category or '未识别'} 类别）"
        f"有 op_type={op_type} 的访问记录，"
        f"但其岗位 / 持证范围未覆盖设备类别所需证书：{missing_zh}。"
        f"建议核对岗位授权与持证范围，必要时调整岗位或停用访问权限。"
    )


def _format_action(
    category: str,
    op_type: str,
    repeat_count: int,
    repeat_threshold: int,
) -> str:
    """根据设备类别 / 操作类型 / 频次给出建议整改动作。"""

    base = (
        "立即核对员工岗位授权与设备操作权限：若员工实际从事相关业务，"
        "应调整岗位 / 补齐必需证书；若员工实际不从事该业务，应停用其"
        "设备访问账号并在 HIS / 设备主控系统中调整权限。"
        "同步通知医务科 / 信息科 / 人事科复核。"
    )
    if repeat_count >= repeat_threshold:
        base = (
            "【反复越权】" + base
            + " 30 日内完成整改并书面报备；"
            "若无法证明合规授权，按院方规定追究相关人员责任。"
        )
    if category in {"CT", "MR"} and op_type in _HIGH_RISK_OP_TYPES:
        base += " 涉及放射设备操作，需同步通知放射防护组。"
    if category == "BLOOD" and op_type in _HIGH_RISK_OP_TYPES:
        base += " 涉及输血设备，需同步通知输血科 / 医务科。"
    if category == "ICU" and op_type in _HIGH_RISK_OP_TYPES:
        base += " 涉及 ICU 专科设备，需同步通知重症医学科。"
    return base


# ---------------------------------------------------------------------------
# 过滤工具（便于 RuleEngine 与 CLI 子命令复用）
# ---------------------------------------------------------------------------


def filter_findings(
    findings: Iterable[Finding],
    *,
    emp_id: Optional[str] = None,
    dept_id: Optional[str] = None,
    severity: Optional[str] = None,
    equipment_category: Optional[str] = None,
    op_type: Optional[str] = None,
    is_repeated: Optional[bool] = None,
) -> List[Finding]:
    """按维度过滤 Finding 列表（AND 关系）。

    Parameters
    ----------
    findings:
        待过滤 Finding 列表。
    emp_id:
        按员工 ID 过滤。
    dept_id:
        按科室 ID 过滤。
    severity:
        按风险等级过滤（如 ``"high"``）。
    equipment_category:
        按设备类别过滤（如 ``"CT"`` / ``"MR"`` / ``"ICU"`` / ``"BLOOD"`` /
        ``"US"``）。
    op_type:
        按操作类型过滤（``"operate"`` / ``"export"`` / ``"login"`` /
        ``"maintain"``）。
    is_repeated:
        按是否反复越权过滤（``repeat_count >= repeat_threshold``）；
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
        if dept_id is not None and f.dept_id != dept_id:
            continue
        if severity is not None and f.severity != severity:
            continue
        if equipment_category is not None:
            cat = (f.extra or {}).get("equipment_category")
            if cat != equipment_category:
                continue
        if op_type is not None:
            op = (f.extra or {}).get("op_type")
            if op != op_type:
                continue
        if is_repeated is not None:
            rc = (f.extra or {}).get("repeat_count") or 0
            rth = (f.extra or {}).get("repeat_threshold") or 1
            actual = bool(rc >= rth)
            if actual != bool(is_repeated):
                continue
        out.append(f)
    return out


__all__ = [
    "detect",
    "filter_findings",
    "REPEAT_THRESHOLD",
    "_EQUIPMENT_CATEGORY_REQUIRED_CERTS",
    "_EQUIPMENT_CATEGORY_RISK",
    "_parse_equipment_category",
]
