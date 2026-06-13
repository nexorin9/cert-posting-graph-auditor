"""图谱边定义：5 类边 + 边数据类 + 序列化辅助。

设计目标
--------

1. **5 类边** 对应 5 类节点之间的「业务关系」，与院方日常管理动作同构：

   - ``POSTED_AT``    — 员工 → 岗位（"XX 医生定岗在急诊科"）
   - ``HOLDS``        — 员工 → 证书（"XX 持有执业医师证"）
   - ``OPERATES``     — 员工 → 设备（"XX 操作了 CT 机"，也可直接由设备访问
                          日志边触发，作为「能力声明」存在）
   - ``REQUIRES``     — 岗位 → 证书类型（"急诊科主治岗要求持有急救证 +
                          执业医师证"）
   - ``BELONGS_TO``   — 科室 → 设备 / 员工（"该 CT 机归属放射科" /
                          "该医生归属急诊科"）

   命名上沿用院方说法（"定岗 / 持证 / 操作 / 需要 / 归属"），避免"subject /
   predicate / object" 等 RDF 风格的术语。

2. **from_kind / to_kind 强制校验**：构造边时若 ``from_kind`` /
   ``to_kind`` 与 :class:`EdgeKind` 的合法端点对不匹配，直接抛错。

3. **payload 字段**：每条边携带来源信息（如 ``source_path`` /
   ``line_no``），便于 :mod:`cert_audit.engine.evidence` 阶段做证据链
   反向追溯。

4. **可序列化**：:meth:`to_dict` / :meth:`from_dict` 双向方法，``payload``
   仅保留 JSON 兼容类型。

模块导出
--------

公开 API：

* :class:`EdgeKind` — 边种类枚举（5 类）
* :class:`GraphEdge` — 边数据类（frozen）
* :func:`make_posted_at` / :func:`make_holds` / :func:`make_operates` /
  :func:`make_requires` / :func:`make_belongs_to` — 5 类工厂
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, ClassVar, Dict, FrozenSet, Optional, Tuple

from .nodes import NodeKind


# ---------------------------------------------------------------------------
# 枚举与合法端点约束
# ---------------------------------------------------------------------------


class EdgeKind(str, enum.Enum):
    """图谱边种类枚举（5 类）。"""

    POSTED_AT = "posted_at"     # 员工 → 岗位
    HOLDS = "holds"             # 员工 → 证书
    OPERATES = "operates"       # 员工 → 设备
    REQUIRES = "requires"       # 岗位 → 证书
    BELONGS_TO = "belongs_to"   # 科室 → 设备（或 员工 → 科室，但本项目用前者）


# 边 → 合法 (from_kind, to_kind) 集合。构造时校验，避免类型错配。
EDGE_ENDPOINT_RULES: Dict[EdgeKind, FrozenSet[Tuple[NodeKind, NodeKind]]] = {
    EdgeKind.POSTED_AT: frozenset(
        {(NodeKind.EMPLOYEE, NodeKind.POST)}
    ),
    EdgeKind.HOLDS: frozenset(
        {(NodeKind.EMPLOYEE, NodeKind.CERTIFICATE)}
    ),
    EdgeKind.OPERATES: frozenset(
        {(NodeKind.EMPLOYEE, NodeKind.EQUIPMENT)}
    ),
    EdgeKind.REQUIRES: frozenset(
        {(NodeKind.POST, NodeKind.CERTIFICATE)}
    ),
    EdgeKind.BELONGS_TO: frozenset(
        {
            (NodeKind.DEPARTMENT, NodeKind.EQUIPMENT),
            (NodeKind.DEPARTMENT, NodeKind.EMPLOYEE),
        }
    ),
}


# ---------------------------------------------------------------------------
# 数据类
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GraphEdge:
    """图谱边统一数据类（frozen）。

    Attributes
    ----------
    kind:
        边种类，对应 :class:`EdgeKind` 枚举。
    source:
        起点节点 ID（即 MultiDiGraph 中 ``G.add_edge(u, v)`` 的 ``u``）。
    target:
        终点节点 ID（即 ``v``）。
    from_kind / to_kind:
        起 / 终节点的 :class:`NodeKind`，用于在构造期校验端点类型；
        序列化到 JSON 时一并输出，便于 :class:`cert_audit.reports.html_report`
        在 ECharts 渲染时按端点类型着色。
    payload:
        附加字段字典（仅 JSON 兼容类型），常见字段：

        * ``source_path`` — 源数据文件路径（如 ``"data/mock/employees.yaml"``）
        * ``line_no``     — 源数据行号（YAML 列表索引 + 1）
        * ``start_date`` / ``end_date`` — 关系有效期（如员工定岗起始日）
        * ``note``        — 备注（如"由 R4 规则推断的潜在越权访问"）
        * ``weight``      — 边权重（如设备访问频次）

    Raises
    ------
    ValueError
        ``(from_kind, to_kind)`` 不在 :data:`EDGE_ENDPOINT_RULES` 允许集合
        内；``source == target`` 自环；``payload`` 字段数超 ``_MAX_PAYLOAD_KEYS``。
    """

    kind: EdgeKind
    source: str
    target: str
    from_kind: NodeKind
    to_kind: NodeKind
    payload: Dict[str, Any] = field(default_factory=dict)

    _MAX_PAYLOAD_KEYS: ClassVar[int] = 32

    # ------------------------------------------------------------------ post

    def __post_init__(self) -> None:
        allowed = EDGE_ENDPOINT_RULES.get(self.kind, frozenset())
        if (self.from_kind, self.to_kind) not in allowed:
            raise ValueError(
                f"边 {self.kind.value} 端点类型非法: "
                f"({self.from_kind.value} → {self.to_kind.value})；"
                f"允许集合 = {sorted((a.value, b.value) for a, b in allowed)}"
            )
        if not self.source or not isinstance(self.source, str):
            raise ValueError(f"source 必须为非空字符串: {self.source!r}")
        if not self.target or not isinstance(self.target, str):
            raise ValueError(f"target 必须为非空字符串: {self.target!r}")
        if self.source == self.target:
            raise ValueError(
                f"边 {self.kind.value} 不允许自环 (source == target == {self.source!r})"
            )
        if len(self.payload) > self._MAX_PAYLOAD_KEYS:
            raise ValueError(
                f"GraphEdge.payload 字段数 {len(self.payload)} 超过上限 "
                f"{self._MAX_PAYLOAD_KEYS}（疑似注入攻击）"
            )

    # ------------------------------------------------------------------ util

    def to_dict(self) -> Dict[str, Any]:
        """序列化为 JSON 兼容字典。"""

        return {
            "kind": self.kind.value,
            "source": self.source,
            "target": self.target,
            "from_kind": self.from_kind.value,
            "to_kind": self.to_kind.value,
            "payload": dict(self.payload),
        }

    # ------------------------------------------------------------------ class

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GraphEdge":
        """从字典反序列化（``__post_init__`` 会自动校验端点类型）。"""

        if not isinstance(data, dict):
            raise ValueError(f"GraphEdge.from_dict 期望 dict，得到 {type(data).__name__}")

        try:
            kind = EdgeKind(data["kind"])
        except (KeyError, ValueError) as exc:
            raise ValueError(f"未知 / 缺失 EdgeKind: {data.get('kind')!r}") from exc

        source = data.get("source")
        target = data.get("target")
        if not isinstance(source, str) or not source:
            raise ValueError(f"source 必须为非空字符串: {source!r}")
        if not isinstance(target, str) or not target:
            raise ValueError(f"target 必须为非空字符串: {target!r}")

        try:
            from_kind = NodeKind(data["from_kind"])
            to_kind = NodeKind(data["to_kind"])
        except (KeyError, ValueError) as exc:
            raise ValueError(
                f"from_kind / to_kind 缺失或非法: "
                f"{data.get('from_kind')!r} → {data.get('to_kind')!r}"
            ) from exc

        payload_raw = data.get("payload") or {}
        if not isinstance(payload_raw, dict):
            raise ValueError(
                f"GraphEdge.payload 必须为 dict，得到 {type(payload_raw).__name__}"
            )

        return cls(
            kind=kind,
            source=source,
            target=target,
            from_kind=from_kind,
            to_kind=to_kind,
            payload=dict(payload_raw),
        )

    # ------------------------------------------------------------------ str

    def __str__(self) -> str:  # pragma: no cover - 仅用于日志/调试
        return (
            f"GraphEdge({self.kind.value}: "
            f"{self.from_kind.value}:{self.source} → "
            f"{self.to_kind.value}:{self.target})"
        )


# ---------------------------------------------------------------------------
# 工厂辅助（按 kind 构造最小 payload，避免上层到处拼 dict）
# ---------------------------------------------------------------------------


def make_posted_at(
    emp_id: str,
    post_code: str,
    *,
    dept_id: Optional[str] = None,
    start_date: Optional[str] = None,
    source_path: Optional[str] = None,
    line_no: Optional[int] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> GraphEdge:
    """员工 → 岗位（定岗关系）。"""

    payload: Dict[str, Any] = {}
    if dept_id is not None:
        payload["dept_id"] = dept_id
    if start_date is not None:
        payload["start_date"] = start_date
    if source_path is not None:
        payload["source_path"] = source_path
    if line_no is not None:
        payload["line_no"] = line_no
    if extra:
        payload.update(extra)
    return GraphEdge(
        kind=EdgeKind.POSTED_AT,
        source=emp_id,
        target=post_code,
        from_kind=NodeKind.EMPLOYEE,
        to_kind=NodeKind.POST,
        payload=payload,
    )


def make_holds(
    emp_id: str,
    cert_id: str,
    *,
    cert_type: Optional[str] = None,
    source_path: Optional[str] = None,
    line_no: Optional[int] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> GraphEdge:
    """员工 → 证书（持证关系）。"""

    payload: Dict[str, Any] = {}
    if cert_type is not None:
        payload["cert_type"] = cert_type
    if source_path is not None:
        payload["source_path"] = source_path
    if line_no is not None:
        payload["line_no"] = line_no
    if extra:
        payload.update(extra)
    return GraphEdge(
        kind=EdgeKind.HOLDS,
        source=emp_id,
        target=cert_id,
        from_kind=NodeKind.EMPLOYEE,
        to_kind=NodeKind.CERTIFICATE,
        payload=payload,
    )


def make_operates(
    emp_id: str,
    equipment_id: str,
    *,
    cert_type: Optional[str] = None,
    weight: Optional[int] = None,
    source_path: Optional[str] = None,
    line_no: Optional[int] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> GraphEdge:
    """员工 → 设备（操作 / 能力关系）。

    该边可表达两种语义：

    * **能力声明**：由岗位 → 必需证书推导（payload 含 ``cert_type``）
    * **实际访问**：由 ``equipment_access.csv`` 聚合（payload 含 ``weight``）
    """

    payload: Dict[str, Any] = {}
    if cert_type is not None:
        payload["cert_type"] = cert_type
    if weight is not None:
        payload["weight"] = weight
    if source_path is not None:
        payload["source_path"] = source_path
    if line_no is not None:
        payload["line_no"] = line_no
    if extra:
        payload.update(extra)
    return GraphEdge(
        kind=EdgeKind.OPERATES,
        source=emp_id,
        target=equipment_id,
        from_kind=NodeKind.EMPLOYEE,
        to_kind=NodeKind.EQUIPMENT,
        payload=payload,
    )


def make_requires(
    post_code: str,
    cert_id: str,
    *,
    cert_type: Optional[str] = None,
    source_path: Optional[str] = None,
    line_no: Optional[int] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> GraphEdge:
    """岗位 → 证书（"岗位要求该证书"声明）。

    注意：该边的起点是岗位而非员工，便于 R1 / R3 规则层反向追溯
    「为什么这张证是必需的」。
    """

    payload: Dict[str, Any] = {}
    if cert_type is not None:
        payload["cert_type"] = cert_type
    if source_path is not None:
        payload["source_path"] = source_path
    if line_no is not None:
        payload["line_no"] = line_no
    if extra:
        payload.update(extra)
    return GraphEdge(
        kind=EdgeKind.REQUIRES,
        source=post_code,
        target=cert_id,
        from_kind=NodeKind.POST,
        to_kind=NodeKind.CERTIFICATE,
        payload=payload,
    )


def make_belongs_to(
    dept_id: str,
    target_id: str,
    target_kind: NodeKind,
    *,
    source_path: Optional[str] = None,
    line_no: Optional[int] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> GraphEdge:
    """科室 → 设备 / 员工（归属关系）。"""

    payload: Dict[str, Any] = {}
    if source_path is not None:
        payload["source_path"] = source_path
    if line_no is not None:
        payload["line_no"] = line_no
    if extra:
        payload.update(extra)
    return GraphEdge(
        kind=EdgeKind.BELONGS_TO,
        source=dept_id,
        target=target_id,
        from_kind=NodeKind.DEPARTMENT,
        to_kind=target_kind,
        payload=payload,
    )


__all__ = [
    "EdgeKind",
    "GraphEdge",
    "EDGE_ENDPOINT_RULES",
    "make_posted_at",
    "make_holds",
    "make_operates",
    "make_requires",
    "make_belongs_to",
]