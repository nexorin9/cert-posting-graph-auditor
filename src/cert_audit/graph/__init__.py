"""图谱子包：节点 / 边常量定义与 MultiDiGraph 构建器。

公开 API
--------

* T08：节点 / 边常量与工厂
* T09：:class:`GraphBuilder` 主构建器 + :func:`build_graph` 函数式入口
"""

from __future__ import annotations

from .nodes import (
    NODE_ID_PREFIX,
    NODE_KIND_BY_PREFIX,
    GraphNode,
    NodeKind,
    make_certificate_node,
    make_department_node,
    make_employee_node,
    make_equipment_node,
    make_post_node,
)
from .edges import (
    EDGE_ENDPOINT_RULES,
    EdgeKind,
    GraphEdge,
    make_belongs_to,
    make_holds,
    make_operates,
    make_posted_at,
    make_requires,
)
from .builder import (
    EQUIPMENT_CATEGORY_ZH,
    GraphBuilder,
    build_graph,
)

__all__ = [
    # nodes
    "NodeKind",
    "GraphNode",
    "NODE_ID_PREFIX",
    "NODE_KIND_BY_PREFIX",
    "make_employee_node",
    "make_post_node",
    "make_certificate_node",
    "make_equipment_node",
    "make_department_node",
    # edges
    "EdgeKind",
    "GraphEdge",
    "EDGE_ENDPOINT_RULES",
    "make_posted_at",
    "make_holds",
    "make_operates",
    "make_requires",
    "make_belongs_to",
    # builder (T09)
    "GraphBuilder",
    "build_graph",
    "EQUIPMENT_CATEGORY_ZH",
]