"""R5 异常规则：证书编号冲突 / 互斥证书。

业务含义
--------

依据《医疗机构信息安全等级保护基本要求》《医疗人员资质管理办法》《护士条例》
等，医院员工证书台账（``certificates.yaml``）中常出现两类"应当被整改"的口径
异常，**与 R1 / R2 / R3 / R4 的「单证 / 单员工」判定独立**：

1. **证书编号冲突**（cert_no 冲突）
   * 同一 ``cert_no``（如 ``"CN00100020"``）被 **多张 ``cert_id`` 同时引用**，
     且可能分散在 **不同员工** 之间。
   * 业务上可能原因：录入错误（同一证号被重复登记）、借证（一名员工使用他人证
     号执业）、系统迁移遗留（同一历史证号在新旧系统并存）。
   * 风险等级 **高（high）**：编号冲突直接破坏证书作为「唯一身份锚」的可信度，
     飞检与等级评审中通常列为**重大缺陷项**。

2. **互斥证书**（同一员工持有互斥的 cert_type 集合）
   * 互斥证书定义：如「执业医师证（PRACTICE_LICENSE）」与「执业助理医师证
     （PRACTICE_ASSISTANT）」互斥（按职称晋升路径只能持其一）；「麻醉师执业证
     （ANESTHESIA）」与「麻醉护士证（MUTEX_PLACEHOLDER）」互斥；具体互斥规则
     由 ``config/audit_config.yaml`` 的 ``cert_mutex_rules`` 段读取（见 T21）。
   * 业务上可能原因：调岗 / 离职后证书未清理、跨院调入证书重复登记、录入错误。
   * 风险等级 **中（medium）**：互斥证书通常意味着岗位变动后档案未清理，但未必
     反映「当下执业风险」，故按 medium 处理。

判定口径
--------

R5 与 R1 / R2 / R3 / R4 的核心区别：

* **R1 / R2 / R3 / R4 是「单证 / 单员工」的证书状态判定**（缺 / 过期 / 错位 /
  越权），判定入口是 (员工, 岗位, 证书) 三元组。
* **R5 是「证书集合层」的结构性判定**：cert_no 冲突（**证书编号层面**）+
  互斥证书（**员工持证集合层面**）。判定入口是 ``cert_no`` 集合 / (员工,
  cert_type 集合)。

判定逻辑：

1. **cert_no 冲突**：扫描 ``Dataset.certificates`` 中所有 ``cert_no``，找出
   ``len(certs_with_same_no) >= 2`` 的分组。每组生成 **多条 Finding**：

   * 默认策略：每张被冲突的 ``cert_id`` 各生成一条 Finding（``emp_id`` 为该
     ``cert_id`` 对应的持有人），便于整改时按人/按证落实；``extra.conflict_cert_ids``
     列出全部冲突 ``cert_id``，``extra.conflict_emp_ids`` 列出全部冲突持有人。
   * 可选 ``merge_per_cert_no=True``：每个冲突 ``cert_no`` 生成一条聚合 Finding
     （``emp_id=None``），便于「按编号一次性整改」。

2. **互斥证书**：扫描每名员工持有的 ``cert_type`` 集合，与 ``mutex_rules``
   中每条 ``(type_a, type_b)`` 规则对照：若员工同时持有 ``type_a`` 与
   ``type_b`` → 生成一条 Finding（``emp_id`` 为该员工，``cert_type`` 为
   ``"type_a|type_b"``），``extra.mutex_pair`` = (type_a, type_b)，
   ``extra.mutex_rule`` = 规则名。

severity 分档
------------

* **cert_no 冲突**：固定 **high**（不区分 lifecycle / 风险等级）；若所有冲突
  ``cert_id`` 的 ``status`` 都是 EXPIRED，可降一档为 medium（**业务上仍需整
  改**，但风险略低）。
* **互斥证书**：固定 **medium**（与岗位风险无关，结构性问题）。

证据链
------

* **cert_no 冲突 Finding**：每条 Finding 至少 2 条 EvidenceRef：

  1. ``certificates.yaml`` 行（自己的 ``cert_id``）：冲突编号 + 持证员工 + 类型。
  2. ``certificates.yaml`` 其他冲突 ``cert_id`` 行（聚合时 ``line_no=None``）。

* **互斥证书 Finding**：每条 Finding 至少 2 条 EvidenceRef：

  1. 第一张互斥证书的 ``certificates.yaml`` 行。
  2. 第二张互斥证书的 ``certificates.yaml`` 行。

报告输出
--------

* **cert_no 冲突**：默认每张冲突 ``cert_id`` 一条 Finding；
  ``merge_per_cert_no=True`` 时每冲突编号聚合 1 条 Finding（``emp_id=None``）。
* **互斥证书**：每对互斥 cert_type 1 条 Finding（同一员工可能触发多条）。
* ``missing_certs`` 保持空 tuple（与 R1 区分）。
* ``cert_id`` 字段：cert_no 冲突时为该 Finding 对应的 ``cert_id``；互斥证书时为
  ``None``（互斥是集合层判定，无单一证书）。
* ``cert_type`` 字段：cert_no 冲突时为该 ``cert_id`` 的 ``cert_type``；互斥证书
  时为 ``"type_a|type_b"`` 拼接。

落地岗位
--------

* **医务科** — 主责：执业医师 / 护士证书编号冲突与互斥的最终复核与整改通知。
* **人事科** — 主责：员工档案中证书编号唯一性约束（防止再次冲突）。
* **信息科** — 主责：``certificates.yaml`` 数据完整性约束（``cert_no`` 唯一
  索引）与互斥规则的配置化。
* **医保办 / 病案室** — 协助：交叉核对员工档案中证书登记一致性。

约束
----

* 时间复杂度：cert_no 冲突扫描 O(N)（N 为证书总数）；互斥扫描 O(M × R)（M
  为员工总数，R 为互斥规则数，R 通常 ≤ 10）。
* 单 Finding 实例 < 2 KB（不含 ``conflict_cert_ids`` 列表，明细控制在 20 个以内）。
* **未来扩展**：T21 落地后 ``mutex_rules`` 将从 ``audit_config.yaml`` 读取；
  本模块对外暴露 ``MutexRule`` 数据类 + ``detect(... mutex_rules=None)`` 接
  口签名，便于配置层注入。

设计取舍
--------

* **为何 cert_no 冲突每张 cert_id 一条 Finding**：飞检 / 等级评审整改要求
  「逐人逐证」追溯，每张冲突证都要有整改负责人；聚合模式作为可选保留。
* **为何 cert_no 冲突使用 high 而非 medium**：cert_no 唯一性是证书系统
  「基础设施级」约束；破坏该约束 = 整个证书台账的可信度受到质疑。
* **为何互斥证书不按岗位风险分档**：互斥规则表达的是「制度层不允许并存」，
  与岗位风险无关；分档反而模糊整改语义。
* **为何不在 R5 内做 cert_type 拼写归一**：与 R3 / post_cert_matrix 复用
  ``PostCertMatrix`` 的归一化口径即可，R5 不重新引入别名层。
"""
from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from typing import (
    Any,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
)

from cert_audit.graph.builder import GraphBuilder
from cert_audit.graph.nodes import NodeKind

from .finding import (
    EvidenceRef,
    Finding,
    RULE_R5_CONFLICT,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    SOURCE_CERTIFICATES,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# 互斥规则数据类
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MutexRule:
    """互斥证书规则（同一员工不得同时持有）。

    Attributes
    ----------
    name:
        规则名（中文简短描述，如 ``"执业医师 vs 执业助理医师"``）；用于
        ``extra.mutex_rule`` 与报告层引用。
    type_a:
        互斥证书类型 A（已自动 upper + strip）。
    type_b:
        互斥证书类型 B（已自动 upper + strip）。
    """

    name: str
    type_a: str
    type_b: str

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("MutexRule.name 必须非空")
        if not self.type_a or not self.type_b:
            raise ValueError(
                f"MutexRule.type_a / type_b 必须非空：{self.type_a!r} / {self.type_b!r}"
            )
        if self.type_a == self.type_b:
            raise ValueError(
                f"MutexRule.type_a 与 type_b 不可相同：{self.type_a!r}"
            )

    def matches(self, held_types: Iterable[str]) -> bool:
        """判定 ``held_types`` 是否同时含 ``type_a`` 与 ``type_b``。"""

        held = {str(t or "").strip().upper() for t in held_types if t}
        return self.type_a in held and self.type_b in held

    def to_dict(self) -> dict:
        """转 dict（便于 YAML / JSON 序列化）。"""

        return {"name": self.name, "type_a": self.type_a, "type_b": self.type_b}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "MutexRule":
        """从 dict 构造；自动归一化（upper + strip）。"""

        if not isinstance(data, Mapping):
            raise TypeError(f"MutexRule.from_dict 需要 Mapping，得到 {type(data).__name__}")
        name = str(data.get("name") or "").strip()
        a = str(data.get("type_a") or "").strip().upper()
        b = str(data.get("type_b") or "").strip().upper()
        return cls(name=name, type_a=a, type_b=b)


#: 默认互斥规则集合（T21 配置加载器落地前使用；可被外部 ``mutex_rules=`` 覆盖）
#:
#: 设计动机：内置一组「行业常识」互斥规则，避免空配置导致 R5 互斥部分失活；
#: 同时保留 T21 配置层覆盖能力。
DEFAULT_MUTEX_RULES: Tuple[MutexRule, ...] = (
    MutexRule(
        name="执业医师 vs 执业助理医师",
        type_a="PRACTICE_LICENSE",
        type_b="PRACTICE_ASSISTANT",
    ),
    MutexRule(
        name="执业药师 vs 执业助理药师",
        type_a="PHARMACIST_LICENSE",
        type_b="PHARMACIST_ASSISTANT",
    ),
    MutexRule(
        name="执业医师 vs 执业药师",
        type_a="PRACTICE_LICENSE",
        type_b="PHARMACIST_LICENSE",
    ),
)


# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------


#: ``cert_no`` 字段名（与 ``Dataset.certificates`` 一致）
_COL_CERT_NO = "cert_no"
#: ``cert_id`` 字段名
_COL_CERT_ID = "cert_id"
#: ``emp_id`` 字段名
_COL_EMP_ID = "emp_id"
#: ``cert_type`` 字段名
_COL_CERT_TYPE = "cert_type"
#: ``status`` 字段名（生命周期状态：valid / expiring_soon / expired / invalid_date）
_COL_STATUS = "status"


# ---------------------------------------------------------------------------
# 主入口：detect()
# ---------------------------------------------------------------------------


def detect(
    builder: GraphBuilder,
    *,
    cert_df: Optional[Any] = None,
    mutex_rules: Optional[Sequence[MutexRule]] = None,
    merge_per_cert_no: bool = False,
    emp_id: Optional[str] = None,
    dept_id: Optional[str] = None,
) -> List[Finding]:
    """扫描证书台账，识别 cert_no 冲突 + 互斥证书。

    Parameters
    ----------
    builder:
        :class:`cert_audit.graph.builder.GraphBuilder` 实例（HOLDS 边 + CERTIFICATE
        节点已构建）。
    cert_df:
        证书 DataFrame；``None`` 时自动从 ``builder._dataset.certificates`` 取
        （与 R4 的 ``access_df`` 处理一致）。
    mutex_rules:
        互斥规则列表；``None`` 时使用 :data:`DEFAULT_MUTEX_RULES`。
    merge_per_cert_no:
        ``True`` 时每个冲突 ``cert_no`` 聚合为 1 条 Finding（``emp_id=None``）；
        默认 ``False``，即每张冲突 ``cert_id`` 各生成 1 条 Finding。
    emp_id:
        可选过滤：仅处理指定员工（``None`` 表示全部）。
    dept_id:
        可选过滤：仅处理指定科室下的员工（``None`` 表示全部科室）。

    Returns
    -------
    list[Finding]
        Finding 列表（已排序：cert_no 冲突在前 + 互斥在后；同类内按
        ``(dept_id, emp_id, cert_id)`` 稳定排序）。

    Notes
    -----
    * **两类 Finding 互不重复**：cert_no 冲突与互斥证书是独立判定维度，同一
      Finding 不会既属冲突又属互斥。
    * **mock 数据集集成**：默认 mock 数据中 cert_no 冲突为 3 个分组（每组 2 张
      ``cert_id``），互斥证书在默认 ``DEFAULT_MUTEX_RULES`` 下若无员工同时持
      有 ``PRACTICE_LICENSE`` + ``PRACTICE_ASSISTANT`` 等组合，则触发数为 0
      （属正常行为，可通过 ``mutex_rules=...`` 注入自定义规则触发）。
    * **空 / 异常输入**：``cert_df`` 为 ``None`` 且 ``builder._dataset`` 无证书
      → 返回空列表；缺必需列 → ``ValueError``。
    """

    if builder is None:
        raise ValueError("detect(builder) 必须传入 builder")

    # 1) 取 cert_df
    if cert_df is None:
        cert_df = getattr(builder._dataset, "certificates", None)  # noqa: SLF001
        if cert_df is None:
            logger.warning("R5: cert_df 为空且 builder._dataset 无 certificates，返回空列表")
            return []

    if len(cert_df) == 0:
        logger.info("R5: cert_df 为空 DataFrame，返回空列表")
        return []

    # 必需列校验
    required = {_COL_CERT_ID, _COL_CERT_NO, _COL_EMP_ID, _COL_CERT_TYPE}
    missing_cols = required - set(cert_df.columns)
    if missing_cols:
        raise ValueError(
            f"cert_df 缺少必需列 {sorted(missing_cols)}；实际列 = {list(cert_df.columns)}"
        )

    # 2) emp_id / dept_id 过滤器
    emp_filter: Optional[set] = None
    if emp_id is not None:
        emp_filter = {emp_id}
    if dept_id is not None:
        # 借 builder._node_index 拿到当前 dept_id 下的员工集合
        dept_emps = _employees_in_dept(builder, dept_id)
        emp_filter = dept_emps if emp_filter is None else (emp_filter & dept_emps)
        if not emp_filter:
            logger.info(
                "R5: dept_id=%s 下无员工匹配 emp_filter，返回空列表", dept_id
            )
            return []

    # 3) cert_no 冲突扫描
    conflict_findings = _detect_cert_no_conflicts(
        builder=builder,
        cert_df=cert_df,
        merge_per_cert_no=merge_per_cert_no,
        emp_filter=emp_filter,
    )

    # 4) 互斥证书扫描
    if mutex_rules is None:
        effective_mutex_rules: List[MutexRule] = list(DEFAULT_MUTEX_RULES)
    else:
        # 显式传入空列表 → 禁用互斥扫描；传入非空 → 仅用传入规则
        effective_mutex_rules = list(mutex_rules)
    mutex_findings = _detect_mutex_certs(
        builder=builder,
        cert_df=cert_df,
        mutex_rules=effective_mutex_rules,
        emp_filter=emp_filter,
    )

    # 5) 汇总 + 排序
    all_findings = conflict_findings + mutex_findings
    all_findings.sort(
        key=lambda f: (
            str(f.rule_id or ""),
            str(f.dept_id or ""),
            str(f.emp_id or ""),
            str(f.cert_id or ""),
            str(f.cert_type or ""),
        )
    )

    logger.info(
        "R5 扫描完成：cert_df 行数=%d，conflict=%d，mutex=%d，total=%d",
        len(cert_df),
        len(conflict_findings),
        len(mutex_findings),
        len(all_findings),
    )
    return all_findings


# ---------------------------------------------------------------------------
# cert_no 冲突扫描
# ---------------------------------------------------------------------------


def _detect_cert_no_conflicts(
    *,
    builder: GraphBuilder,
    cert_df: Any,
    merge_per_cert_no: bool,
    emp_filter: Optional[set],
) -> List[Finding]:
    """扫描 ``cert_no`` 冲突，按 ``merge_per_cert_no`` 策略生成 Finding。"""

    # 1) 按 cert_no 分组（仅保留 size >= 2 的分组）
    no_to_records: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for _, row in cert_df.iterrows():
        no = str(row.get(_COL_CERT_NO) or "").strip()
        if not no:
            continue
        cert_id = str(row.get(_COL_CERT_ID) or "").strip()
        emp_id = str(row.get(_COL_EMP_ID) or "").strip()
        cert_type = str(row.get(_COL_CERT_TYPE) or "").strip()
        status = str(row.get(_COL_STATUS) or "").strip()
        if emp_filter is not None and emp_id and emp_id not in emp_filter:
            continue
        # 优先从 builder 的 Certificate 节点 payload 取 row_index
        # （GraphBuilder 在构造期把 cert_df 的 idx 写入 payload["row_index"]，
        # 与 R1-R4 的 evidence line_no 口径保持一致）
        line_no: Optional[int] = None
        if cert_id and builder is not None:
            cert_node = builder._node_index.get((NodeKind.CERTIFICATE, cert_id))  # noqa: SLF001
            if cert_node is not None:
                raw_idx = (cert_node.payload or {}).get("row_index")
                if isinstance(raw_idx, int) and raw_idx >= 0:
                    line_no = raw_idx + 1  # 1-based 行号
        no_to_records[no].append(
            {
                "cert_id": cert_id,
                "emp_id": emp_id,
                "cert_type": cert_type,
                "status": status,
                "row_index": line_no if line_no is not None else -1,
            }
        )

    conflict_groups: List[Tuple[str, List[Dict[str, Any]]]] = [
        (no, recs) for no, recs in no_to_records.items() if len(recs) >= 2
    ]
    if not conflict_groups:
        return []

    # 2) 按策略生成 Finding
    findings: List[Finding] = []
    for cert_no, recs in sorted(conflict_groups):
        if merge_per_cert_no:
            findings.append(
                _build_conflict_finding_merged(
                    builder=builder, cert_no=cert_no, records=recs
                )
            )
        else:
            for rec in recs:
                findings.append(
                    _build_conflict_finding_per_cert(
                        builder=builder,
                        cert_no=cert_no,
                        my_record=rec,
                        other_records=[r for r in recs if r["cert_id"] != rec["cert_id"]],
                    )
                )
    return findings


def _build_conflict_finding_per_cert(
    *,
    builder: GraphBuilder,
    cert_no: str,
    my_record: Dict[str, Any],
    other_records: List[Dict[str, Any]],
) -> Finding:
    """每张冲突 cert_id 1 条 Finding。"""

    cert_id = my_record["cert_id"]
    emp_id = my_record["emp_id"]
    cert_type = my_record["cert_type"]
    status = my_record["status"]

    # severity: 基础 high；若所有冲突证书 status=expired → 降一档为 medium
    all_statuses = [my_record["status"]] + [r.get("status", "") for r in other_records]
    severity = _severity_for_conflict(all_statuses)

    # 证据链：自己的 cert 行 + 其他冲突 cert 行（聚合时行号齐全）
    evidence = _build_conflict_evidence(
        cert_no=cert_no,
        my_record=my_record,
        other_records=other_records,
    )

    # message + action
    msg = _format_conflict_message_per_cert(
        cert_no=cert_no, my_record=my_record, other_records=other_records
    )
    action = _format_conflict_action(cert_no, severity)

    # emp / dept / post 上下文
    emp_dept: Optional[str] = None
    emp_post: Optional[str] = None
    if emp_id:
        emp_node = builder._node_index.get((NodeKind.EMPLOYEE, emp_id))  # noqa: SLF001
        if emp_node is not None:
            emp_dept = str(emp_node.payload.get("dept_id") or "") or None
            emp_post = str(emp_node.payload.get("post_code") or "") or None

    extra = {
        "conflict_type": "cert_no",
        "conflict_cert_no": cert_no,
        "conflict_cert_ids": [r["cert_id"] for r in [my_record] + other_records if r.get("cert_id")],
        "conflict_emp_ids": [r["emp_id"] for r in [my_record] + other_records if r.get("emp_id")],
        "conflict_cert_types": sorted(
            {r["cert_type"] for r in [my_record] + other_records if r.get("cert_type")}
        ),
        "my_cert_status": status,
        "all_cert_statuses": all_statuses,
        "merge_strategy": "per_cert",
    }

    return Finding(
        rule_id=RULE_R5_CONFLICT,
        severity=severity,
        emp_id=emp_id or None,
        post_code=emp_post,
        dept_id=emp_dept,
        cert_type=cert_type or None,
        cert_id=cert_id or None,
        message=msg,
        evidence_refs=evidence,
        suggested_action=action,
        missing_certs=(),
        extra=extra,
    )


def _build_conflict_finding_merged(
    *,
    builder: GraphBuilder,
    cert_no: str,
    records: List[Dict[str, Any]],
) -> Finding:
    """每个冲突 cert_no 聚合 1 条 Finding（``emp_id=None``）。"""

    severity = _severity_for_conflict([r.get("status", "") for r in records])

    evidence = _build_conflict_evidence(
        cert_no=cert_no,
        my_record=None,
        other_records=records,
    )

    msg = _format_conflict_message_merged(cert_no=cert_no, records=records)
    action = _format_conflict_action(cert_no, severity)

    extra = {
        "conflict_type": "cert_no",
        "conflict_cert_no": cert_no,
        "conflict_cert_ids": [r["cert_id"] for r in records if r.get("cert_id")],
        "conflict_emp_ids": sorted(
            {r["emp_id"] for r in records if r.get("emp_id")}
        ),
        "conflict_cert_types": sorted(
            {r["cert_type"] for r in records if r.get("cert_type")}
        ),
        "all_cert_statuses": [r.get("status", "") for r in records],
        "merge_strategy": "per_cert_no",
    }

    return Finding(
        rule_id=RULE_R5_CONFLICT,
        severity=severity,
        emp_id=None,
        post_code=None,
        dept_id=None,
        cert_type=None,
        cert_id=None,
        message=msg,
        evidence_refs=evidence,
        suggested_action=action,
        missing_certs=(),
        extra=extra,
    )


def _build_conflict_evidence(
    *,
    cert_no: str,
    my_record: Optional[Dict[str, Any]],
    other_records: List[Dict[str, Any]],
) -> Tuple[EvidenceRef, ...]:
    """构建 cert_no 冲突 Finding 的证据链。"""

    refs: List[EvidenceRef] = []

    # 1) 自己的证书行
    if my_record is not None:
        refs.append(
            EvidenceRef(
                source_path=SOURCE_CERTIFICATES,
                line_no=_row_line(my_record),
                snippet=_format_cert_snippet(my_record, cert_no),
                field_path=(
                    f"certificates[?cert_id={my_record.get('cert_id','')}].cert_no"
                    if my_record.get("cert_id")
                    else "certificates[?].cert_no"
                ),
            )
        )

    # 2) 其他冲突证书行（按 cert_id 列出）
    for other in other_records:
        if not other.get("cert_id"):
            continue
        refs.append(
            EvidenceRef(
                source_path=SOURCE_CERTIFICATES,
                line_no=_row_line(other),
                snippet=_format_cert_snippet(other, cert_no),
                field_path=(
                    f"certificates[?cert_id={other['cert_id']}].cert_no"
                ),
            )
        )

    return tuple(refs)


def _format_cert_snippet(rec: Dict[str, Any], cert_no: str) -> str:
    """生成单张冲突证书的中文 snippet。"""

    parts: List[str] = []
    if rec.get("cert_id"):
        parts.append(f"证书 {rec['cert_id']}")
    if rec.get("emp_id"):
        emp_label = rec["emp_id"]
        parts.append(f"持有人 {emp_label}")
    if rec.get("cert_type"):
        parts.append(f"类型 {rec['cert_type']}")
    if rec.get("status"):
        parts.append(f"状态 {rec['status']}")
    parts.append(f"证书编号 {cert_no}")
    return "，".join(parts) + "。"


def _format_conflict_message_per_cert(
    *,
    cert_no: str,
    my_record: Dict[str, Any],
    other_records: List[Dict[str, Any]],
) -> str:
    """每张 cert_id 1 条 Finding 的 message（中性化措辞）。"""

    mine = f"{my_record.get('cert_id', '')}（{my_record.get('cert_type', '')}，持有人 {my_record.get('emp_id', '')}）"
    others = "、".join(
        [
            f"{r.get('cert_id', '')}（{r.get('cert_type', '')}，持有人 {r.get('emp_id', '')}）"
            for r in other_records
            if r.get("cert_id")
        ]
    )
    return (
        f"证书编号 {cert_no} 被多张证书同时引用：当前证书 {mine} 与 "
        f"{others} 共用同一证书编号。可能为录入错误、借证或系统迁移遗留，"
        f"建议立即核对证书原件与员工执业情况，按实际持有情况整改。"
    )


def _format_conflict_message_merged(
    *, cert_no: str, records: List[Dict[str, Any]]
) -> str:
    """每个 cert_no 聚合 1 条 Finding 的 message。"""

    rec_labels = "、".join(
        [
            f"{r.get('cert_id', '')}（{r.get('cert_type', '')}，持有人 {r.get('emp_id', '')}）"
            for r in records
            if r.get("cert_id")
        ]
    )
    return (
        f"证书编号 {cert_no} 被 {len(records)} 张证书同时引用：{rec_labels}。"
        f"可能为录入错误、借证或系统迁移遗留，建议立即核对证书原件与员工执业情况，"
        f"按实际持有情况整改。"
    )


def _format_conflict_action(cert_no: str, severity: str) -> str:
    """cert_no 冲突的整改动作。"""

    base = (
        f"立即核对证书编号 {cert_no} 对应的纸质 / 电子证书原件，"
        f"确认实际持有人与持证范围；"
        f"若为录入错误，由人事科 / 信息科合并或删除重复 cert_id；"
        f"若为借证 / 跨院调入遗留，由医务科介入核实执业资格，"
        f"必要时暂停相关人员业务权限并书面报备。"
    )
    if severity == SEVERITY_HIGH:
        return base + " 30 日内完成整改，重大问题 7 日内书面报院领导。"
    return base + " 60 日内完成整改。"


def _severity_for_conflict(statuses: List[str]) -> str:
    """cert_no 冲突 severity 判定（基础 high；若所有冲突证书 status=expired → medium）。"""

    if not statuses:
        return SEVERITY_HIGH
    # 所有证书 status 都为 expired 才降档
    non_empty = [s for s in statuses if s]
    if non_empty and all(s == "expired" for s in non_empty):
        return SEVERITY_MEDIUM
    return SEVERITY_HIGH


# ---------------------------------------------------------------------------
# 互斥证书扫描
# ---------------------------------------------------------------------------


def _detect_mutex_certs(
    *,
    builder: GraphBuilder,
    cert_df: Any,
    mutex_rules: List[MutexRule],
    emp_filter: Optional[set],
) -> List[Finding]:
    """扫描每名员工持有的 cert_type 集合，识别互斥证书。"""

    if not mutex_rules:
        return []

    # 1) 按 emp_id 分组 cert_type 集合
    emp_to_types: Dict[str, set] = defaultdict(set)
    emp_to_certs: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for _, row in cert_df.iterrows():
        emp_id = str(row.get(_COL_EMP_ID) or "").strip()
        cert_type = str(row.get(_COL_CERT_TYPE) or "").strip().upper()
        cert_id = str(row.get(_COL_CERT_ID) or "").strip()
        if not emp_id or not cert_type:
            continue
        if emp_filter is not None and emp_id not in emp_filter:
            continue
        # 优先从 builder 取 row_index
        line_no: Optional[int] = None
        if cert_id and builder is not None:
            cert_node = builder._node_index.get((NodeKind.CERTIFICATE, cert_id))  # noqa: SLF001
            if cert_node is not None:
                raw_idx = (cert_node.payload or {}).get("row_index")
                if isinstance(raw_idx, int) and raw_idx >= 0:
                    line_no = raw_idx + 1
        emp_to_types[emp_id].add(cert_type)
        emp_to_certs[emp_id].append(
            {
                "cert_id": cert_id,
                "cert_type": cert_type,
                "row_index": line_no if line_no is not None else -1,
            }
        )

    findings: List[Finding] = []
    for emp_id, held_types in emp_to_types.items():
        # 2) 检查每条互斥规则
        for rule in mutex_rules:
            if not rule.matches(held_types):
                continue
            # 3) 生成 Finding
            findings.append(
                _build_mutex_finding(
                    builder=builder,
                    emp_id=emp_id,
                    rule=rule,
                    held_certs=emp_to_certs[emp_id],
                )
            )
    return findings


def _build_mutex_finding(
    *,
    builder: GraphBuilder,
    emp_id: str,
    rule: MutexRule,
    held_certs: List[Dict[str, Any]],
) -> Finding:
    """互斥证书 Finding。"""

    # 取员工节点上下文
    emp_node = builder._node_index.get((NodeKind.EMPLOYEE, emp_id))  # noqa: SLF001
    emp_dept: Optional[str] = None
    emp_post: Optional[str] = None
    emp_name: Optional[str] = None
    if emp_node is not None:
        emp_dept = str(emp_node.payload.get("dept_id") or "") or None
        emp_post = str(emp_node.payload.get("post_code") or "") or None
        emp_name = str(emp_node.payload.get("name") or "") or None

    # 找到互斥的两张证书记录（按 cert_type 匹配）
    cert_a = next((c for c in held_certs if c["cert_type"] == rule.type_a), None)
    cert_b = next((c for c in held_certs if c["cert_type"] == rule.type_b), None)

    # 证据链：两张互斥证书行
    evidence = _build_mutex_evidence(
        cert_a=cert_a, cert_b=cert_b, rule=rule, emp_id=emp_id
    )

    msg = _format_mutex_message(
        emp_id=emp_id, emp_name=emp_name, rule=rule, cert_a=cert_a, cert_b=cert_b
    )
    action = _format_mutex_action(rule)

    extra = {
        "conflict_type": "mutex",
        "mutex_pair": (rule.type_a, rule.type_b),
        "mutex_rule": rule.name,
        "mutex_cert_a_id": cert_a["cert_id"] if cert_a else None,
        "mutex_cert_b_id": cert_b["cert_id"] if cert_b else None,
    }

    cert_type_field = f"{rule.type_a}|{rule.type_b}"

    return Finding(
        rule_id=RULE_R5_CONFLICT,
        severity=SEVERITY_MEDIUM,
        emp_id=emp_id,
        post_code=emp_post,
        dept_id=emp_dept,
        cert_type=cert_type_field,
        cert_id=None,
        message=msg,
        evidence_refs=evidence,
        suggested_action=action,
        missing_certs=(),
        extra=extra,
    )


def _build_mutex_evidence(
    *,
    cert_a: Optional[Dict[str, Any]],
    cert_b: Optional[Dict[str, Any]],
    rule: MutexRule,
    emp_id: str,
) -> Tuple[EvidenceRef, ...]:
    """互斥证书 Finding 的证据链。"""

    refs: List[EvidenceRef] = []

    for label, rec in (("证书A", cert_a), ("证书B", cert_b)):
        if rec is None or not rec.get("cert_id"):
            continue
        refs.append(
            EvidenceRef(
                source_path=SOURCE_CERTIFICATES,
                line_no=_row_line(rec),
                snippet=(
                    f"{label}：员工 {emp_id} 持有证书 {rec['cert_id']}，"
                    f"类型 {rec['cert_type']}（属于互斥规则「{rule.name}」）。"
                ),
                field_path=(
                    f"certificates[?cert_id={rec['cert_id']}].cert_type"
                ),
            )
        )

    return tuple(refs)


def _format_mutex_message(
    *,
    emp_id: str,
    emp_name: Optional[str],
    rule: MutexRule,
    cert_a: Optional[Dict[str, Any]],
    cert_b: Optional[Dict[str, Any]],
) -> str:
    """互斥证书 message。"""

    label = f"{emp_id}（{emp_name}）" if emp_name else emp_id
    a_str = f"{cert_a['cert_id']}（{rule.type_a}）" if cert_a else f"（{rule.type_a}）"
    b_str = f"{cert_b['cert_id']}（{rule.type_b}）" if cert_b else f"（{rule.type_b}）"
    return (
        f"员工 {label} 同时持有互斥的两类证书：{a_str} 与 {b_str}。"
        f"互斥规则「{rule.name}」要求同一员工不得同时持有上述两类证书，"
        f"可能为调岗 / 离职后证书未清理、跨院调入证书重复登记或录入错误。"
        f"建议立即由人事科 / 医务科复核员工执业情况，保留实际执业所需证书，"
        f"清理无效证书登记。"
    )


def _format_mutex_action(rule: MutexRule) -> str:
    """互斥证书整改动作。"""

    return (
        f"立即由人事科 / 医务科复核员工档案，确认「{rule.name}」规则下"
        f"员工实际应当持有的证书类型，"
        f"保留正确证书并清理另一张证书的登记记录；"
        f"若证书实际有效，由信息科修正 certificates.yaml；"
        f"若证书已无效，按院方规定收回并备案。"
        f"60 日内完成整改并书面报备。"
    )


# ---------------------------------------------------------------------------
# 通用辅助
# ---------------------------------------------------------------------------


def _row_line(rec: Mapping[str, Any]) -> Optional[int]:
    """从 record 提取 ``row_index``，转 1-based 行号。"""

    raw = rec.get("row_index")
    if isinstance(raw, int) and raw >= 0:
        return raw + 1
    return None


def _employees_in_dept(builder: GraphBuilder, dept_id: str) -> set:
    """返回 ``dept_id`` 下所有员工的 ``emp_id`` 集合。"""

    out: set = set()
    # 通过入边 BELONGS_TO 反查员工
    for emp_id, data in builder.graph.nodes(data=True):
        if data.get("kind") != NodeKind.EMPLOYEE:
            continue
        emp_node = builder._node_index.get((NodeKind.EMPLOYEE, emp_id))  # noqa: SLF001
        if emp_node is None:
            continue
        if str(emp_node.payload.get("dept_id") or "") == dept_id:
            out.add(emp_id)
    return out


# ---------------------------------------------------------------------------
# 过滤工具
# ---------------------------------------------------------------------------


def filter_findings(
    findings: Iterable[Finding],
    *,
    emp_id: Optional[str] = None,
    dept_id: Optional[str] = None,
    severity: Optional[str] = None,
    conflict_type: Optional[str] = None,
    cert_no: Optional[str] = None,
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
    conflict_type:
        按冲突类型过滤：``"cert_no"`` 或 ``"mutex"``。
    cert_no:
        按冲突证书编号过滤（仅 ``conflict_type="cert_no"`` 时生效）。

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
        if conflict_type is not None:
            ct = (f.extra or {}).get("conflict_type")
            if ct != conflict_type:
                continue
            if cert_no is not None and ct == "cert_no":
                if (f.extra or {}).get("conflict_cert_no") != cert_no:
                    continue
        out.append(f)
    return out


__all__ = [
    "detect",
    "filter_findings",
    "MutexRule",
    "DEFAULT_MUTEX_RULES",
]
