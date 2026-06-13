"""图谱节点定义：5 类节点 + 节点数据类 + 序列化辅助。

设计目标
--------

1. **5 类节点** 与 ``config/schema.md`` 中 5 类台账一一对应：

   - ``Employee``    — 员工节点（``employees.yaml``，主键 ``emp_id``）
   - ``Post``        — 岗位节点（``posts.yaml``，主键 ``post_code``）
   - ``Certificate`` — 证书节点（``certificates.yaml``，主键 ``cert_id``）
   - ``Equipment``   — 设备节点（由 ``departments.equipment_ids`` 展开生成，
                       主键 ``equipment_id``）
   - ``Department``  — 科室节点（``departments.yaml``，主键 ``dept_id``）

   命名风格沿用院方日常口径（"员工 / 岗位 / 证书 / 设备 / 科室"），避免
   引入"主体 / 客体 / 资源"等西式抽象名词。

2. **节点 ID 命名空间隔离**：每类节点使用稳定前缀（``E`` / ``P_`` / ``C`` /
   ``EQ_`` / ``D``），与 ``cert_audit.loaders.dataset`` 中的 ``EMP_ID_RE`` 等
   正则保持一致，便于跨模块 ID 直接拼接字符串判别类别。

3. **payload 字段保留** ：最小字段 ``node_id`` + ``payload: dict``，避免
   :class:`networkx.MultiDiGraph` 把所有字段摊平到 ``G.nodes[node]`` 上，
   便于后续 JSON 导出 / ECharts 渲染时统一取字段。

4. **可序列化**：每个节点类提供 ``to_dict()`` / :meth:`GraphNode.from_dict`
   双向方法；``payload`` 中只保留 JSON 兼容类型（str / int / float / bool /
   None / list / dict），不做 pandas 对象渗透。

模块导出
--------

公开 API：

* :class:`NodeKind` — 节点种类枚举（5 类）
* :class:`GraphNode` — 节点数据类基类（按 kind 分发到具体子类）
* :data:`NODE_ID_PREFIX` — 节点 ID 前缀映射（NodeKind → str）
* :data:`NODE_KIND_BY_PREFIX` — 反向映射（前缀 → NodeKind），用于解析阶段
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, ClassVar, Dict, Optional


# ---------------------------------------------------------------------------
# 枚举
# ---------------------------------------------------------------------------


class NodeKind(str, enum.Enum):
    """图谱节点种类枚举（5 类）。"""

    EMPLOYEE = "employee"
    POST = "post"
    CERTIFICATE = "certificate"
    EQUIPMENT = "equipment"
    DEPARTMENT = "department"


# 节点 ID 命名空间前缀：与 cert_audit.loaders.dataset 的 PK 正则保持一致
NODE_ID_PREFIX: Dict[NodeKind, str] = {
    NodeKind.EMPLOYEE: "E",
    NodeKind.POST: "P_",
    NodeKind.CERTIFICATE: "C",
    NodeKind.EQUIPMENT: "EQ_",
    NodeKind.DEPARTMENT: "D",
}

# 反向映射：前缀 → NodeKind，用于 from_dict() 解析阶段
NODE_KIND_BY_PREFIX: Dict[str, NodeKind] = {
    prefix: kind for kind, prefix in NODE_ID_PREFIX.items()
}


# ---------------------------------------------------------------------------
# 数据类
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GraphNode:
    """图谱节点统一数据类（frozen，便于在 set / dict 中做 key）。

    Attributes
    ----------
    kind:
        节点种类，对应 :class:`NodeKind` 枚举。
    node_id:
        节点 ID。命名空间按 ``NODE_ID_PREFIX`` 隔离，避免与边等其他节点
        误重名。例如 ``E0001`` / ``P_NURSE_L1`` / ``C00042`` /
        ``EQ_CT_01`` / ``D001``。
    payload:
        附加字段字典。仅保留 JSON 兼容类型（str / int / float / bool /
        None / list / dict），便于 :meth:`to_dict` 直接 ``json.dumps``。
        字段集合随 ``kind`` 变化：

        * ``EMPLOYEE``    — name / dept_id / post_code / status /
                            post_start_date / extra
        * ``POST``        — dept_id / post_name / required_cert_types /
                            risk_level / extra
        * ``CERTIFICATE`` — cert_no / emp_id / cert_type / issue_date /
                            expire_date / issuer / status / extra
        * ``EQUIPMENT``   — dept_id / equipment_category / extra
                            （由 departments.equipment_ids 展开生成，
                            category 按命名 EQ_X_NN 中的 ``X`` 推导）
        * ``DEPARTMENT``  — dept_name / manager / risk_level /
                            equipment_ids / extra

    Notes
    -----
    设计上 :class:`GraphNode` 不再细分 5 个子类 — 节点之间的差异主要在
    ``payload`` 字段集合，而不是行为；统一数据类既便于在
    :class:`networkx.MultiDiGraph` 中按 kind 分组遍历，又简化
    :class:`cert_audit.reports.html_report` 的 ECharts 渲染路径。
    """

    kind: NodeKind
    node_id: str
    payload: Dict[str, Any] = field(default_factory=dict)

    # 节点 payload 最大字段数（防御性常量，防止 from_dict 注入异常 payload）
    _MAX_PAYLOAD_KEYS: ClassVar[int] = 64

    # ------------------------------------------------------------------ util

    def to_dict(self) -> Dict[str, Any]:
        """序列化为 JSON 兼容字典（用于 JSON 落盘 / ECharts 数据源）。

        Returns
        -------
        dict
            ``{"kind": str, "node_id": str, "payload": {...}}`` 三层结构。
            ``kind`` 字段取枚举的字符串值（如 ``"employee"``），便于
            前端按字符串分发渲染样式。
        """

        return {
            "kind": self.kind.value,
            "node_id": self.node_id,
            "payload": dict(self.payload),
        }

    # ------------------------------------------------------------------ class

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GraphNode":
        """从字典反序列化节点（容错：未知字段保留在 payload）。

        Parameters
        ----------
        data:
            由 :meth:`to_dict` 或 ECharts 序列化得到的字典；至少包含
            ``kind`` 与 ``node_id``。

        Returns
        -------
        GraphNode

        Raises
        ------
        ValueError
            ``kind`` / ``node_id`` 缺失或 ``kind`` 不在 :class:`NodeKind`
            枚举内；``payload`` 字段数超 ``_MAX_PAYLOAD_KEYS``。
        """

        if not isinstance(data, dict):
            raise ValueError(f"GraphNode.from_dict 期望 dict，得到 {type(data).__name__}")

        kind_raw = data.get("kind")
        node_id = data.get("node_id")
        if kind_raw is None or node_id is None:
            raise ValueError(f"GraphNode.from_dict 缺少 kind / node_id: {data!r}")

        try:
            kind = NodeKind(kind_raw)
        except ValueError as exc:
            raise ValueError(f"未知 NodeKind: {kind_raw!r}") from exc

        if not isinstance(node_id, str) or not node_id:
            raise ValueError(f"node_id 必须为非空字符串: {node_id!r}")

        payload_raw = data.get("payload") or {}
        if not isinstance(payload_raw, dict):
            raise ValueError(
                f"GraphNode.payload 必须为 dict，得到 {type(payload_raw).__name__}"
            )
        if len(payload_raw) > cls._MAX_PAYLOAD_KEYS:
            raise ValueError(
                f"GraphNode.payload 字段数 {len(payload_raw)} 超过上限 "
                f"{cls._MAX_PAYLOAD_KEYS}（疑似注入攻击）"
            )

        return cls(kind=kind, node_id=node_id, payload=dict(payload_raw))

    # ------------------------------------------------------------------ str

    def __str__(self) -> str:  # pragma: no cover - 仅用于日志/调试
        return f"GraphNode({self.kind.value}:{self.node_id})"


# ---------------------------------------------------------------------------
# 工厂辅助（按 kind 构造最小 payload，避免上层到处拼 dict）
# ---------------------------------------------------------------------------


def make_employee_node(
    emp_id: str,
    *,
    name: Optional[str] = None,
    dept_id: Optional[str] = None,
    post_code: Optional[str] = None,
    status: Optional[str] = None,
    post_start_date: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> GraphNode:
    """构造员工节点（仅填入已提供字段，缺失字段由调用方后处理）。"""

    payload: Dict[str, Any] = {}
    if name is not None:
        payload["name"] = name
    if dept_id is not None:
        payload["dept_id"] = dept_id
    if post_code is not None:
        payload["post_code"] = post_code
    if status is not None:
        payload["status"] = status
    if post_start_date is not None:
        payload["post_start_date"] = post_start_date
    if extra:
        payload.update(extra)
    return GraphNode(kind=NodeKind.EMPLOYEE, node_id=emp_id, payload=payload)


def make_post_node(
    post_code: str,
    *,
    dept_id: Optional[str] = None,
    post_name: Optional[str] = None,
    required_cert_types: Optional[list] = None,
    risk_level: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> GraphNode:
    """构造岗位节点。"""

    payload: Dict[str, Any] = {}
    if dept_id is not None:
        payload["dept_id"] = dept_id
    if post_name is not None:
        payload["post_name"] = post_name
    if required_cert_types is not None:
        payload["required_cert_types"] = list(required_cert_types)
    if risk_level is not None:
        payload["risk_level"] = risk_level
    if extra:
        payload.update(extra)
    return GraphNode(kind=NodeKind.POST, node_id=post_code, payload=payload)


def make_certificate_node(
    cert_id: str,
    *,
    cert_no: Optional[str] = None,
    emp_id: Optional[str] = None,
    cert_type: Optional[str] = None,
    issue_date: Optional[str] = None,
    expire_date: Optional[str] = None,
    issuer: Optional[str] = None,
    status: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> GraphNode:
    """构造证书节点。"""

    payload: Dict[str, Any] = {}
    if cert_no is not None:
        payload["cert_no"] = cert_no
    if emp_id is not None:
        payload["emp_id"] = emp_id
    if cert_type is not None:
        payload["cert_type"] = cert_type
    if issue_date is not None:
        payload["issue_date"] = issue_date
    if expire_date is not None:
        payload["expire_date"] = expire_date
    if issuer is not None:
        payload["issuer"] = issuer
    if status is not None:
        payload["status"] = status
    if extra:
        payload.update(extra)
    return GraphNode(kind=NodeKind.CERTIFICATE, node_id=cert_id, payload=payload)


def make_equipment_node(
    equipment_id: str,
    *,
    dept_id: Optional[str] = None,
    equipment_category: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> GraphNode:
    """构造设备节点（通常由 departments.equipment_ids 展开生成）。"""

    payload: Dict[str, Any] = {}
    if dept_id is not None:
        payload["dept_id"] = dept_id
    if equipment_category is not None:
        payload["equipment_category"] = equipment_category
    if extra:
        payload.update(extra)
    return GraphNode(kind=NodeKind.EQUIPMENT, node_id=equipment_id, payload=payload)


def make_department_node(
    dept_id: str,
    *,
    dept_name: Optional[str] = None,
    manager: Optional[str] = None,
    risk_level: Optional[str] = None,
    equipment_ids: Optional[list] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> GraphNode:
    """构造科室节点。"""

    payload: Dict[str, Any] = {}
    if dept_name is not None:
        payload["dept_name"] = dept_name
    if manager is not None:
        payload["manager"] = manager
    if risk_level is not None:
        payload["risk_level"] = risk_level
    if equipment_ids is not None:
        payload["equipment_ids"] = list(equipment_ids)
    if extra:
        payload.update(extra)
    return GraphNode(kind=NodeKind.DEPARTMENT, node_id=dept_id, payload=payload)


__all__ = [
    "NodeKind",
    "GraphNode",
    "NODE_ID_PREFIX",
    "NODE_KIND_BY_PREFIX",
    "make_employee_node",
    "make_post_node",
    "make_certificate_node",
    "make_equipment_node",
    "make_department_node",
]