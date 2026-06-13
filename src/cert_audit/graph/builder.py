"""图谱构建器：把 ``Dataset`` + :class:`PostCertMatrix` + 证书生命周期状态 装配为
:class:`networkx.MultiDiGraph`。

设计目标
--------

1. **节点 / 边 schema 与 ``nodes.py`` / ``edges.py`` 严格对齐**：节点使用
   :class:`GraphNode`（kind + node_id + payload），边使用 :class:`GraphEdge`（kind +
   source + target + from_kind + to_kind + payload）；不在图谱层自定义第二套数据
   类，避免规则层 / 报告层需要做两套映射。
2. **多源汇总**：5 类节点分别来自 5 张台账；5 类边通过
   ``Dataset.employees / certificates / posts / equipment_access / departments``
   的交叉关系推导（详见下表）：

   =================  =====================  =================================
   边 kind            from_kind → to_kind    来源
   =================  =====================  =================================
   ``POSTED_AT``      employee → post        ``employees.post_code``
   ``HOLDS``          employee → certificate ``certificates.emp_id``
   ``OPERATES``       employee → equipment   ``equipment_access`` 按 (emp, eq)
                                              聚合，payload 含 ``weight`` =
                                              访问次数
   ``REQUIRES``       post → certificate     ``posts.required_cert_types`` ×
                                              在该岗位员工实际持有的 cert 实体
                                              笛卡尔积；payload 含 ``cert_type``
   ``BELONGS_TO``     department → equipment ``departments.equipment_ids``
                      department → employee  ``employees.dept_id``
   =================  =====================  =================================

3. **设备节点自动展开** :``departments.equipment_ids`` 是科室→设备的归属
   集合；``equipment_access.csv`` 中出现的设备若无 ``departments`` 显式声明
   （mock 偶发情况），按"无主设备"处理，``dept_id=None`` 并打 ``logger.warning``。

4. **生命周期状态注入证书节点 payload**：构造时由
   :func:`cert_audit.engine.cert_lifecycle.classify_dataframe` 提供状态；写入
   ``Certificate`` 节点的 ``status`` / ``days_to_expiry`` 字段，便于 R2 / R3
   规则层直接读取而无需再次跑生命周期引擎。

5. **ECharts 导出格式**：``export_for_echarts()`` 输出 ``{"nodes": [...],
   "links": [...]}``，``links`` 每项含 ``source / target / kind / weight``；
   payload 中若含 ``weight`` 直接透传，便于前端按边权渲染粗细。

模块导出
--------

公开 API：

* :class:`GraphBuilder` — 主构建器
* :func:`build_graph` — 函数式便捷入口
"""
from __future__ import annotations

import json
import logging
import re
from collections import defaultdict
from datetime import date, datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

import networkx as nx
import pandas as pd

from cert_audit.loaders.dataset import Dataset
from cert_audit.engine.post_cert_matrix import PostCertMatrix
from cert_audit.engine.cert_lifecycle import CertificateStatus, classify_dataframe

from .nodes import (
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

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

# 设备编号命名解析：EQ_<CATEGORY>_<SEQ>（如 EQ_MR_001 / EQ_CT_002 / EQ_ICU_001）
# 与 loaders.dataset.EQUIPMENT_ID_RE 保持一致
_EQUIPMENT_CAT_RE = re.compile(r"^EQ_([A-Z]+)_(\d+)$")

# 设备类别中文映射（仅前端 / 日志可读性；后端只关心 enum）
EQUIPMENT_CATEGORY_ZH: Dict[str, str] = {
    "CT": "CT 机",
    "MR": "磁共振",
    "US": "超声",
    "BLOOD": "输血设备",
    "ICU": "ICU 监护设备",
}

# 边 kind 字符串到 EdgeKind 枚举的中间映射，避免依赖 ECharts JSON 的小写约定
_EDGE_KIND_BY_STR: Dict[str, EdgeKind] = {k.value: k for k in EdgeKind}


# ---------------------------------------------------------------------------
# 设备类别解析工具
# ---------------------------------------------------------------------------


def _parse_equipment_category(equipment_id: str) -> Optional[str]:
    """从设备编号 ``EQ_<CAT>_<SEQ>`` 解析类别（如 ``"MR"``），未匹配返回 ``None``。"""

    if not equipment_id:
        return None
    m = _EQUIPMENT_CAT_RE.match(equipment_id)
    if not m:
        return None
    return m.group(1)


# ---------------------------------------------------------------------------
# 主类
# ---------------------------------------------------------------------------


class GraphBuilder:
    """图谱构建器（不可变 build → 可查询 G）。

    Attributes
    ----------
    graph:
        :class:`networkx.MultiDiGraph` 实例。每个节点属性：
        ``kind`` (:class:`NodeKind`) / ``payload`` (dict)。每条边属性：
        ``kind`` (:class:`EdgeKind`) / ``payload`` (dict)。
    summary:
        构造期一次性计算的图概览（节点 / 边按 kind 分组）。
    dataset / matrix / lifecycle_df:
        构造期输入，保存供查询接口（按需）。
    """

    __slots__ = (
        "graph",
        "summary",
        "_dataset",
        "_matrix",
        "_lifecycle_df",
        "_today",
        "_node_index",
    )

    def __init__(
        self,
        dataset: Dataset,
        matrix: PostCertMatrix,
        lifecycle_df: Optional[pd.DataFrame] = None,
        today: Optional[date] = None,
    ) -> None:
        self._dataset = dataset
        self._matrix = matrix
        self._lifecycle_df = lifecycle_df
        self._today = today
        self._node_index: Dict[Tuple[NodeKind, str], GraphNode] = {}

        self.graph: nx.MultiDiGraph = nx.MultiDiGraph()
        # 先 build 节点（含按 kind 的命名空间校验），再 build 边（避免悬空端点）
        self._build_nodes(dataset, matrix, lifecycle_df)
        self._build_edges(dataset, matrix)

        self.summary: Dict[str, int] = self._compute_summary()

    # ------------------------------------------------------------------ class

    @classmethod
    def from_dataset(
        cls,
        dataset: Dataset,
        matrix: PostCertMatrix,
        today: Optional[date] = None,
        warn_days: int = 90,
    ) -> "GraphBuilder":
        """便捷构造：自动跑 :func:`classify_dataframe` 注入证书生命周期状态。

        Parameters
        ----------
        dataset:
            :class:`cert_audit.loaders.dataset.Dataset` 实例（5 表齐全）。
        matrix:
            :class:`cert_audit.engine.post_cert_matrix.PostCertMatrix` 实例。
        today:
            生命周期判定基准日；默认 ``date.today()``。
        warn_days:
            ``EXPIRING_SOON`` 窗口；默认 90 天。
        """

        if dataset is None or matrix is None:
            raise ValueError("GraphBuilder.from_dataset 必须传入 dataset 与 matrix")

        if today is None:
            today = date.today()
        if not isinstance(today, date):
            raise TypeError(f"today 必须为 date，得到 {type(today).__name__}")

        if dataset.certificates is None or dataset.certificates.empty:
            logger.warning(
                "GraphBuilder.from_dataset: certificates 为空，证书状态将全为 INVALID_DATE"
            )
            lifecycle_df = pd.DataFrame(
                columns=["cert_id", "status", "days_to_expiry"]
            )
        else:
            lifecycle_df = classify_dataframe(
                dataset.certificates, today=today, warn_days=warn_days
            )
        return cls(dataset=dataset, matrix=matrix, lifecycle_df=lifecycle_df, today=today)

    # ------------------------------------------------------------------ build

    def _build_nodes(
        self,
        dataset: Dataset,
        matrix: PostCertMatrix,
        lifecycle_df: Optional[pd.DataFrame],
    ) -> None:
        """分 5 类构建节点并写入 ``self.graph`` + ``_node_index``。"""

        # 1) 员工
        if dataset.employees is not None and not dataset.employees.empty:
            for idx, row in dataset.employees.iterrows():
                emp_id = str(row.get("emp_id") or "").strip()
                if not emp_id:
                    continue
                node = make_employee_node(
                    emp_id,
                    name=str(row.get("name") or ""),
                    dept_id=str(row.get("dept_id") or "") or None,
                    post_code=str(row.get("post_code") or "") or None,
                    status=str(row.get("status") or "") or None,
                    post_start_date=_iso_date(row.get("post_start_date")),
                    extra={"row_index": int(idx) if idx is not None else None},
                )
                self._add_node(node)

        # 2) 岗位
        if dataset.posts is not None and not dataset.posts.empty:
            for idx, row in dataset.posts.iterrows():
                post_code = str(row.get("post_code") or "").strip()
                if not post_code:
                    continue
                required = row.get("required_cert_types")
                if isinstance(required, (list, tuple, set, frozenset)):
                    required_list = [str(x) for x in required]
                elif required is None or (
                    isinstance(required, float) and pd.isna(required)
                ):
                    required_list = []
                else:
                    required_list = [
                        s.strip() for s in str(required).split(",") if s.strip()
                    ]
                node = make_post_node(
                    post_code,
                    dept_id=str(row.get("dept_id") or "") or None,
                    post_name=str(row.get("post_name") or "") or None,
                    required_cert_types=required_list,
                    risk_level=str(row.get("risk_level") or "") or None,
                    extra={"row_index": int(idx) if idx is not None else None},
                )
                self._add_node(node)

        # 3) 证书（带生命周期状态注入）
        lifecycle_map: Dict[str, Dict[str, Any]] = {}
        if lifecycle_df is not None and not lifecycle_df.empty:
            for _, lr in lifecycle_df.iterrows():
                cid = str(lr.get("cert_id") or "").strip()
                if not cid:
                    continue
                days = lr.get("days_to_expiry")
                # 保留 NaT 语义 → None
                if days is None or (isinstance(days, float) and pd.isna(days)):
                    days_clean: Optional[int] = None
                else:
                    try:
                        days_clean = int(days)
                    except (TypeError, ValueError):
                        days_clean = None
                # status 可能是 CertificateStatus 枚举或字符串 —— 双路归一
                raw_status = lr.get("status")
                if isinstance(raw_status, CertificateStatus):
                    status_str = raw_status.value
                elif raw_status is None:
                    status_str = ""
                else:
                    status_str = str(raw_status)
                # pandas Category dtype 可能在内部以 "CertificateStatus.X" 字符串存放
                if status_str.startswith("CertificateStatus."):
                    tail = status_str.split(".", 1)[1].lower()
                    status_str = tail
                lifecycle_map[cid] = {
                    "status": status_str,
                    "days_to_expiry": days_clean,
                }

        if dataset.certificates is not None and not dataset.certificates.empty:
            for idx, row in dataset.certificates.iterrows():
                cert_id = str(row.get("cert_id") or "").strip()
                if not cert_id:
                    continue
                lc = lifecycle_map.get(cert_id, {})
                lc_status = lc.get("status") or ""
                # 若 lifecycle 不可用，fallback 到原 certificates.yaml 的 status 字段
                fallback_status = str(row.get("status") or "")
                final_status = lc_status or fallback_status or None
                node = make_certificate_node(
                    cert_id,
                    cert_no=str(row.get("cert_no") or "") or None,
                    emp_id=str(row.get("emp_id") or "") or None,
                    cert_type=str(row.get("cert_type") or "") or None,
                    issue_date=_iso_date(row.get("issue_date")),
                    expire_date=_iso_date(row.get("expire_date")),
                    issuer=str(row.get("issuer") or "") or None,
                    status=final_status,
                    extra={
                        "row_index": int(idx) if idx is not None else None,
                        "days_to_expiry": lc.get("days_to_expiry"),
                    },
                )
                self._add_node(node)

        # 4) 设备（来自 departments.equipment_ids 展开 + equipment_access 兜底）
        eq_dept: Dict[str, Optional[str]] = {}
        if dataset.departments is not None and not dataset.departments.empty:
            for _, drow in dataset.departments.iterrows():
                dept_id = str(drow.get("dept_id") or "").strip()
                eq_ids = drow.get("equipment_ids")
                if not isinstance(eq_ids, (list, tuple, set)):
                    eq_ids = []
                for eq in eq_ids:
                    eq_str = str(eq).strip()
                    if not eq_str:
                        continue
                    eq_dept[eq_str] = dept_id
        if dataset.equipment_access is not None and not dataset.equipment_access.empty:
            for _, arow in dataset.equipment_access.iterrows():
                eq_str = str(arow.get("equipment_id") or "").strip()
                if not eq_str:
                    continue
                if eq_str not in eq_dept:
                    eq_dept[eq_str] = None
                    logger.warning(
                        "设备 %s 未在 departments.equipment_ids 中声明归属，"
                        "作为无主设备加入图谱（dept_id=None）",
                        eq_str,
                    )
        for eq_id, dept_id in sorted(eq_dept.items()):
            cat = _parse_equipment_category(eq_id)
            node = make_equipment_node(
                eq_id,
                dept_id=dept_id,
                equipment_category=cat,
                extra={"category_zh": EQUIPMENT_CATEGORY_ZH.get(cat or "", "")},
            )
            self._add_node(node)

        # 5) 科室
        if dataset.departments is not None and not dataset.departments.empty:
            for idx, drow in dataset.departments.iterrows():
                dept_id = str(drow.get("dept_id") or "").strip()
                if not dept_id:
                    continue
                eq_ids = drow.get("equipment_ids")
                if not isinstance(eq_ids, (list, tuple, set)):
                    eq_ids = []
                node = make_department_node(
                    dept_id,
                    dept_name=str(drow.get("dept_name") or "") or None,
                    manager=str(drow.get("manager") or "") or None,
                    risk_level=str(drow.get("risk_level") or "") or None,
                    equipment_ids=[str(x) for x in eq_ids if str(x).strip()],
                    extra={"row_index": int(idx) if idx is not None else None},
                )
                self._add_node(node)

    def _add_node(self, node: GraphNode) -> None:
        """写入 ``self.graph`` + ``_node_index``；同 id 同 kind 第二次出现为更新 payload。"""

        key = (node.kind, node.node_id)
        if key in self._node_index:
            existing = self._node_index[key]
            # 合并 payload（后者覆盖前者）
            merged_payload = {**existing.payload, **node.payload}
            node = GraphNode(kind=node.kind, node_id=node.node_id, payload=merged_payload)
        self._node_index[key] = node
        self.graph.add_node(
            node.node_id,
            kind=node.kind,
            payload=dict(node.payload),
        )

    # ------------------------------------------------------------------ build edges

    def _build_edges(self, dataset: Dataset, matrix: PostCertMatrix) -> None:
        """5 类边按 (from_kind, to_kind) 校验后写入 ``self.graph``。"""

        # 1) POSTED_AT  (employee → post)
        if dataset.employees is not None and not dataset.employees.empty:
            for _, row in dataset.employees.iterrows():
                emp_id = str(row.get("emp_id") or "").strip()
                post_code = str(row.get("post_code") or "").strip()
                if not emp_id or not post_code:
                    continue
                if not self._has_node(NodeKind.EMPLOYEE, emp_id):
                    continue
                if not self._has_node(NodeKind.POST, post_code):
                    logger.warning(
                        "员工 %s 的 post_code %s 未在 posts 中找到节点，POSTED_AT 边跳过",
                        emp_id,
                        post_code,
                    )
                    continue
                edge = make_posted_at(
                    emp_id=emp_id,
                    post_code=post_code,
                    dept_id=str(row.get("dept_id") or "") or None,
                    start_date=_iso_date(row.get("post_start_date")),
                    source_path="employees.yaml",
                    line_no=int(row.get("row_index") or 0) + 1,
                )
                self._add_edge(edge)

        # 2) HOLDS  (employee → certificate)
        if dataset.certificates is not None and not dataset.certificates.empty:
            for _, row in dataset.certificates.iterrows():
                emp_id = str(row.get("emp_id") or "").strip()
                cert_id = str(row.get("cert_id") or "").strip()
                if not emp_id or not cert_id:
                    continue
                if not self._has_node(NodeKind.EMPLOYEE, emp_id):
                    logger.warning(
                        "证书 %s 的 emp_id %s 未在 employees 中找到员工节点，HOLDS 边跳过",
                        cert_id,
                        emp_id,
                    )
                    continue
                if not self._has_node(NodeKind.CERTIFICATE, cert_id):
                    continue
                edge = make_holds(
                    emp_id=emp_id,
                    cert_id=cert_id,
                    cert_type=str(row.get("cert_type") or "") or None,
                    source_path="certificates.yaml",
                    line_no=int(row.get("row_index") or 0) + 1,
                )
                self._add_edge(edge)

        # 3) OPERATES  (employee → equipment)  按 (emp, equipment) 聚合
        if (
            dataset.equipment_access is not None
            and not dataset.equipment_access.empty
        ):
            access_counter: Dict[Tuple[str, str], int] = defaultdict(int)
            for _, arow in dataset.equipment_access.iterrows():
                emp_id = str(arow.get("emp_id") or "").strip()
                eq_id = str(arow.get("equipment_id") or "").strip()
                if not emp_id or not eq_id:
                    continue
                access_counter[(emp_id, eq_id)] += 1
            for (emp_id, eq_id), weight in sorted(access_counter.items()):
                if not self._has_node(NodeKind.EMPLOYEE, emp_id):
                    continue
                if not self._has_node(NodeKind.EQUIPMENT, eq_id):
                    logger.warning(
                        "设备 %s 未在 nodes 中存在（无主设备），已自动补建", eq_id
                    )
                    self._add_node(
                        make_equipment_node(
                            eq_id,
                            dept_id=None,
                            equipment_category=_parse_equipment_category(eq_id),
                            extra={"category_zh": "", "auto_added": True},
                        )
                    )
                edge = make_operates(
                    emp_id=emp_id,
                    equipment_id=eq_id,
                    weight=weight,
                    source_path="equipment_access.csv",
                    line_no=None,
                )
                self._add_edge(edge)

        # 4) REQUIRES  (post → certificate)
        #    选取该岗位员工实际持有的 cert 实体（HOLDS 关系驱动），
        #    再按 cert_type 过滤。payload 包含 cert_type，便于 R1 反向追溯。
        post_to_required = matrix.post_to_required
        if post_to_required and not dataset.employees.empty:
            emp_post_map: Dict[str, str] = {}
            for _, row in dataset.employees.iterrows():
                emp_post_map[str(row.get("emp_id"))] = str(
                    row.get("post_code") or ""
                )
            emp_to_certs: Dict[str, List[str]] = defaultdict(list)
            if not dataset.certificates.empty:
                for _, crow in dataset.certificates.iterrows():
                    eid = str(crow.get("emp_id") or "")
                    cid = str(crow.get("cert_id") or "")
                    if eid and cid:
                        emp_to_certs[eid].append(cid)
            for post_code, required_types in post_to_required.items():
                if not self._has_node(NodeKind.POST, post_code):
                    continue
                # 收集该岗位员工持有的、且 cert_type ∈ required 的 cert 实体
                for emp_id, emp_post in emp_post_map.items():
                    if emp_post != post_code:
                        continue
                    for cert_id in emp_to_certs.get(emp_id, []):
                        if not self._has_node(NodeKind.CERTIFICATE, cert_id):
                            continue
                        cert_node = self._node_index[
                            (NodeKind.CERTIFICATE, cert_id)
                        ]
                        cert_type = str(cert_node.payload.get("cert_type") or "")
                        if cert_type not in required_types:
                            continue
                        edge = make_requires(
                            post_code=post_code,
                            cert_id=cert_id,
                            cert_type=cert_type or None,
                            source_path="posts.yaml",
                            line_no=None,
                        )
                        self._add_edge(edge)

        # 5) BELONGS_TO  (department → equipment)  +  (department → employee)
        if dataset.departments is not None and not dataset.departments.empty:
            for _, drow in dataset.departments.iterrows():
                dept_id = str(drow.get("dept_id") or "").strip()
                if not dept_id or not self._has_node(NodeKind.DEPARTMENT, dept_id):
                    continue
                # 5a) 科室 → 设备
                eq_ids = drow.get("equipment_ids")
                if isinstance(eq_ids, (list, tuple, set)):
                    for eq in eq_ids:
                        eq_str = str(eq).strip()
                        if not eq_str or not self._has_node(
                            NodeKind.EQUIPMENT, eq_str
                        ):
                            continue
                        edge = make_belongs_to(
                            dept_id=dept_id,
                            target_id=eq_str,
                            target_kind=NodeKind.EQUIPMENT,
                            source_path="departments.yaml",
                            line_no=int(drow.get("row_index") or 0) + 1,
                        )
                        self._add_edge(edge)
        if dataset.employees is not None and not dataset.employees.empty:
            for _, row in dataset.employees.iterrows():
                emp_id = str(row.get("emp_id") or "").strip()
                dept_id = str(row.get("dept_id") or "").strip()
                if not emp_id or not dept_id:
                    continue
                if not self._has_node(NodeKind.DEPARTMENT, dept_id):
                    continue
                edge = make_belongs_to(
                    dept_id=dept_id,
                    target_id=emp_id,
                    target_kind=NodeKind.EMPLOYEE,
                    source_path="employees.yaml",
                    line_no=int(row.get("row_index") or 0) + 1,
                )
                self._add_edge(edge)

    def _add_edge(self, edge: GraphEdge) -> None:
        """端点类型校验 + 写入 ``self.graph``。"""

        if not self._has_node(edge.from_kind, edge.source):
            logger.warning(
                "边 %s 起点 %s:%s 不在 nodes 中，跳过",
                edge.kind.value,
                edge.from_kind.value,
                edge.source,
            )
            return
        if not self._has_node(edge.to_kind, edge.target):
            logger.warning(
                "边 %s 终点 %s:%s 不在 nodes 中，跳过",
                edge.kind.value,
                edge.to_kind.value,
                edge.target,
            )
            return
        self.graph.add_edge(
            edge.source,
            edge.target,
            kind=edge.kind,
            from_kind=edge.from_kind,
            to_kind=edge.to_kind,
            payload=dict(edge.payload),
        )

    # ------------------------------------------------------------------ query

    def _has_node(self, kind: NodeKind, node_id: str) -> bool:
        """检查 ``(kind, node_id)`` 是否已写入图谱。"""

        if (kind, node_id) in self._node_index:
            return True
        # 兜底：检查 networkx 中节点是否带相同 kind
        attrs = self.graph.nodes.get(node_id)
        if attrs is None:
            return False
        return attrs.get("kind") == kind

    def neighbors(self, node_id: str, kind: Optional[NodeKind] = None) -> List[str]:
        """返回 ``node_id`` 的出边邻居（按 ``kind`` 过滤可）。

        Parameters
        ----------
        node_id:
            节点 ID。
        kind:
            限定返回的邻居节点种类（如 ``NodeKind.CERTIFICATE``）；``None`` 表示
            不过滤。
        """

        if node_id not in self.graph:
            return []
        out: List[str] = []
        for _, v, data in self.graph.out_edges(node_id, data=True):
            if kind is not None and data.get("to_kind") != kind:
                continue
            out.append(v)
        return out

    def incoming(self, node_id: str, kind: Optional[NodeKind] = None) -> List[str]:
        """返回 ``node_id`` 的入边邻居（按 ``kind`` 过滤可）。"""

        if node_id not in self.graph:
            return []
        out: List[str] = []
        for u, _, data in self.graph.in_edges(node_id, data=True):
            if kind is not None and data.get("from_kind") != kind:
                continue
            out.append(u)
        return out

    def query_employee(self, emp_id: str) -> Dict[str, Any]:
        """员工单人画像：基本信息 + 持证 / 设备访问 / 所属科室 / 岗位必需证。"""

        if not self._has_node(NodeKind.EMPLOYEE, emp_id):
            return {"emp_id": emp_id, "found": False}
        emp_node = self._node_index[(NodeKind.EMPLOYEE, emp_id)]
        post_code = emp_node.payload.get("post_code")
        held_certs = self.neighbors(emp_id, kind=NodeKind.CERTIFICATE)
        operated_equipment = self.neighbors(emp_id, kind=NodeKind.EQUIPMENT)
        belonged_departments = [
            d
            for d in self.incoming(emp_id, kind=NodeKind.DEPARTMENT)
        ]
        required_certs: List[str] = []
        if post_code:
            required_certs = sorted(
                self._matrix.post_to_required.get(post_code, frozenset())
            )
        return {
            "emp_id": emp_id,
            "found": True,
            "name": emp_node.payload.get("name"),
            "dept_id": emp_node.payload.get("dept_id"),
            "post_code": post_code,
            "status": emp_node.payload.get("status"),
            "post_start_date": emp_node.payload.get("post_start_date"),
            "held_certs": held_certs,
            "operated_equipment": operated_equipment,
            "belonged_departments": belonged_departments,
            "required_certs": required_certs,
        }

    def query_post(self, post_code: str) -> Dict[str, Any]:
        """岗位详情：基本信息 + 在岗员工 + 必需证 + REQUIRES 边指向的 cert 实体。"""

        if not self._has_node(NodeKind.POST, post_code):
            return {"post_code": post_code, "found": False}
        post_node = self._node_index[(NodeKind.POST, post_code)]
        # POSTED_AT 边的员工（incoming）
        employees_posted = self.incoming(post_code, kind=NodeKind.EMPLOYEE)
        # REQUIRES 边的 cert 实体（outgoing）
        requires_certs = self.neighbors(post_code, kind=NodeKind.CERTIFICATE)
        return {
            "post_code": post_code,
            "found": True,
            "post_name": post_node.payload.get("post_name"),
            "dept_id": post_node.payload.get("dept_id"),
            "risk_level": post_node.payload.get("risk_level"),
            "required_cert_types": sorted(
                self._matrix.post_to_required.get(post_code, frozenset())
            ),
            "employees_posted": employees_posted,
            "required_certs_instances": requires_certs,
        }

    def employees_without(self, post_code: str) -> List[str]:
        """岗位 ``post_code`` 下"在岗但缺某些必需证"的员工列表（emp_id）。

        判定口径：对每名 POSTED_AT 进入本岗位的员工，检查 HOLDS 边中
        ``cert_type`` 是否覆盖 ``matrix.required_for_post(post_code)``。返回
        至少缺一张必需证的员工 ID 列表。
        """

        if not self._has_node(NodeKind.POST, post_code):
            return []
        required = self._matrix.post_to_required.get(post_code, frozenset())
        if not required:
            return []
        emp_ids = self.incoming(post_code, kind=NodeKind.EMPLOYEE)
        result: List[str] = []
        for emp_id in emp_ids:
            held_types: Set[str] = set()
            for cert_id in self.neighbors(emp_id, kind=NodeKind.CERTIFICATE):
                cnode = self._node_index.get((NodeKind.CERTIFICATE, cert_id))
                if cnode is None:
                    continue
                ct = str(cnode.payload.get("cert_type") or "")
                if ct:
                    held_types.add(ct)
            if not required.issubset(held_types):
                result.append(emp_id)
        return sorted(result)

    def employees_with_expired(self, post_code: str) -> List[str]:
        """岗位 ``post_code`` 下"在岗且其某张必需证已过期（status=expired）"的员工 ID 列表。"""

        if not self._has_node(NodeKind.POST, post_code):
            return []
        required = self._matrix.post_to_required.get(post_code, frozenset())
        if not required:
            return []
        emp_ids = self.incoming(post_code, kind=NodeKind.EMPLOYEE)
        result: List[str] = []
        for emp_id in emp_ids:
            for cert_id in self.neighbors(emp_id, kind=NodeKind.CERTIFICATE):
                cnode = self._node_index.get((NodeKind.CERTIFICATE, cert_id))
                if cnode is None:
                    continue
                ct = str(cnode.payload.get("cert_type") or "")
                if ct not in required:
                    continue
                if str(cnode.payload.get("status") or "") == "expired":
                    result.append(emp_id)
                    break
        return sorted(set(result))

    def employees_operating(self, equipment_id: str) -> List[str]:
        """操作过设备 ``equipment_id`` 的员工 ID 列表（按 OPERATES 边）。"""

        if not self._has_node(NodeKind.EQUIPMENT, equipment_id):
            return []
        return sorted(self.incoming(equipment_id, kind=NodeKind.EMPLOYEE))

    # ------------------------------------------------------------------ export

    def _compute_summary(self) -> Dict[str, int]:
        """按 NodeKind / EdgeKind 分组计数。"""

        node_kinds: Dict[str, int] = defaultdict(int)
        for _, data in self.graph.nodes(data=True):
            k = data.get("kind")
            if isinstance(k, NodeKind):
                node_kinds[k.value] += 1
        edge_kinds: Dict[str, int] = defaultdict(int)
        for _, _, data in self.graph.edges(data=True):
            k = data.get("kind")
            if isinstance(k, EdgeKind):
                edge_kinds[k.value] += 1
        out: Dict[str, int] = {"nodes_total": self.graph.number_of_nodes()}
        for kind in NodeKind:
            out[f"nodes_{kind.value}"] = node_kinds.get(kind.value, 0)
        out["edges_total"] = self.graph.number_of_edges()
        for kind in EdgeKind:
            out[f"edges_{kind.value}"] = edge_kinds.get(kind.value, 0)
        return out

    def to_json(self) -> str:
        """导出图谱为 JSON 字符串（节点 + 边两段）。"""

        payload = {
            "summary": self.summary,
            "nodes": [
                {
                    "node_id": n,
                    "kind": (data.get("kind").value if data.get("kind") else None),
                    "payload": data.get("payload", {}),
                }
                for n, data in self.graph.nodes(data=True)
            ],
            "edges": [
                {
                    "source": u,
                    "target": v,
                    "kind": (data.get("kind").value if data.get("kind") else None),
                    "from_kind": (
                        data.get("from_kind").value if data.get("from_kind") else None
                    ),
                    "to_kind": (
                        data.get("to_kind").value if data.get("to_kind") else None
                    ),
                    "payload": data.get("payload", {}),
                }
                for u, v, data in self.graph.edges(data=True)
            ],
        }
        return json.dumps(payload, ensure_ascii=False, indent=2, default=_json_default)

    def export_for_echarts(self) -> Dict[str, Any]:
        """导出 ECharts 力导向图数据 ``{"nodes": [...], "links": [...]}``。

        * 节点 ``symbolSize`` 按 payload 含 ``risk_level`` / 节点种类推断（5/10/15/20）
        * 边按 ``payload.weight`` 决定线宽（无 weight → 1）
        * 节点/边 ``category`` 字段映射种类枚举，便于前端分类着色
        """

        # category 索引：0..4 对应 NodeKind 顺序
        node_categories = {k.value: i for i, k in enumerate(NodeKind)}
        edge_categories = {k.value: i for i, k in enumerate(EdgeKind)}

        nodes: List[Dict[str, Any]] = []
        for n, data in self.graph.nodes(data=True):
            kind: Optional[NodeKind] = data.get("kind")
            kind_str = kind.value if isinstance(kind, NodeKind) else "unknown"
            payload = data.get("payload", {}) or {}
            symbol_size = _node_symbol_size(kind_str, payload)
            label = _node_label(kind_str, n, payload)
            nodes.append(
                {
                    "id": n,
                    "name": label,
                    "category": node_categories.get(kind_str, 0),
                    "symbolSize": symbol_size,
                    "kind": kind_str,
                    "payload": _json_safe(payload),
                }
            )

        links: List[Dict[str, Any]] = []
        for u, v, data in self.graph.edges(data=True):
            kind: Optional[EdgeKind] = data.get("kind")
            kind_str = kind.value if isinstance(kind, EdgeKind) else "unknown"
            payload = data.get("payload", {}) or {}
            weight = payload.get("weight")
            try:
                w_int = int(weight) if weight is not None else 1
            except (TypeError, ValueError):
                w_int = 1
            links.append(
                {
                    "source": u,
                    "target": v,
                    "category": edge_categories.get(kind_str, 0),
                    "kind": kind_str,
                    "weight": w_int,
                    "lineStyle": {"width": max(1, min(6, w_int))},
                    "payload": _json_safe(payload),
                }
            )

        return {
            "summary": self.summary,
            "categories": [
                {"name": k.value} for k in NodeKind
            ] + [{"name": k.value} for k in EdgeKind],
            "nodes": nodes,
            "links": links,
        }

    # ------------------------------------------------------------------ repr

    def __repr__(self) -> str:  # pragma: no cover - 调试用
        s = self.summary
        return (
            f"GraphBuilder(nodes={s.get('nodes_total', 0)}, "
            f"edges={s.get('edges_total', 0)})"
        )


# ---------------------------------------------------------------------------
# 函数式便捷入口
# ---------------------------------------------------------------------------


def build_graph(
    dataset: Dataset,
    matrix: PostCertMatrix,
    today: Optional[date] = None,
    warn_days: int = 90,
) -> GraphBuilder:
    """便捷函数：``GraphBuilder.from_dataset`` 的别名。"""

    return GraphBuilder.from_dataset(
        dataset=dataset, matrix=matrix, today=today, warn_days=warn_days
    )


# ---------------------------------------------------------------------------
# 内部辅助
# ---------------------------------------------------------------------------


def _iso_date(value: Any) -> Optional[str]:
    """把 date / datetime / Timestamp / 字符串 规整为 ``YYYY-MM-DD`` 字符串。"""

    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, pd.Timestamp):
        try:
            if pd.isna(value):
                return None
        except (TypeError, ValueError):
            pass
        try:
            return value.date().isoformat()
        except Exception:  # pragma: no cover - 极端兜底
            return None
    s = str(value).strip()
    if not s or s.lower() in {"nat", "none", "null"}:
        return None
    return s


def _node_symbol_size(kind_str: str, payload: Mapping[str, Any]) -> int:
    """按节点种类推荐 symbolSize（前端可覆盖）。"""

    if kind_str == NodeKind.DEPARTMENT.value:
        return 25
    if kind_str == NodeKind.POST.value:
        return 20
    if kind_str == NodeKind.EMPLOYEE.value:
        return 12
    if kind_str == NodeKind.EQUIPMENT.value:
        return 14
    if kind_str == NodeKind.CERTIFICATE.value:
        # 证书节点：过期/即将过期放大以提示
        st = str(payload.get("status") or "")
        if st == "expired":
            return 18
        if st == "expiring_soon":
            return 15
        return 10
    return 10


def _node_label(kind_str: str, node_id: str, payload: Mapping[str, Any]) -> str:
    """生成节点在 ECharts 上的展示文本（id + 中文名/类型）。"""

    if kind_str == NodeKind.EMPLOYEE.value:
        name = str(payload.get("name") or "").strip()
        return f"{node_id}\n{name}" if name else node_id
    if kind_str == NodeKind.DEPARTMENT.value:
        name = str(payload.get("dept_name") or "").strip()
        return f"{node_id}\n{name}" if name else node_id
    if kind_str == NodeKind.POST.value:
        name = str(payload.get("post_name") or "").strip()
        return f"{node_id}\n{name}" if name else node_id
    if kind_str == NodeKind.CERTIFICATE.value:
        ctype = str(payload.get("cert_type") or "").strip()
        st = str(payload.get("status") or "").strip()
        if ctype and st:
            return f"{node_id}\n{ctype}\n[{st}]"
        if ctype:
            return f"{node_id}\n{ctype}"
        return node_id
    if kind_str == NodeKind.EQUIPMENT.value:
        cat = str(payload.get("category_zh") or payload.get("equipment_category") or "").strip()
        return f"{node_id}\n{cat}" if cat else node_id
    return node_id


def _json_safe(value: Any) -> Any:
    """递归清洗 payload 中的非 JSON 兼容类型（Timestamp / NaT / set 等）。"""

    if isinstance(value, Mapping):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_json_safe(v) for v in value]
    if isinstance(value, (datetime, date, pd.Timestamp)):
        try:
            return value.isoformat()
        except Exception:  # pragma: no cover
            return str(value)
    if isinstance(value, float):
        try:
            if pd.isna(value):
                return None
        except (TypeError, ValueError):
            pass
        return value
    return value


def _json_default(obj: Any) -> Any:
    """``json.dumps`` 的 default 兜底（处理 Timestamp / enum 等）。"""

    if isinstance(obj, pd.Timestamp):
        try:
            return obj.isoformat()
        except Exception:  # pragma: no cover
            return str(obj)
    if isinstance(obj, (datetime, date)):
        return obj.isoformat()
    if isinstance(obj, (NodeKind, EdgeKind)):
        return obj.value
    if isinstance(obj, set):
        return list(obj)
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


__all__ = [
    "GraphBuilder",
    "build_graph",
    "EQUIPMENT_CATEGORY_ZH",
    "_parse_equipment_category",
]
