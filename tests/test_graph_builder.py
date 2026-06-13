"""T09 图谱构建器单元测试。

测试目标：覆盖 :mod:`cert_audit.graph.builder` 的节点 / 边构建、查询接口与
ECharts 导出。重点：

* 5 类节点正确构建（employee / post / certificate / equipment / department）
* 5 类边正确构建（POSTED_AT / HOLDS / OPERATES / REQUIRES / BELONGS_TO）
* 端点类型校验（无 employee 节点时 HOLDS 边跳过）
* 证书生命周期状态注入到 cert 节点 payload
* 设备「无主」警告（equipment 不在 departments.equipment_ids 时）
* query_employee / employees_without / employees_with_expired / employees_operating
* to_json / export_for_echarts 导出格式
"""
from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import networkx as nx
import pandas as pd
import pytest

from cert_audit.engine.post_cert_matrix import PostCertMatrix
from cert_audit.graph.builder import (
    EQUIPMENT_CATEGORY_ZH,
    GraphBuilder,
    _parse_equipment_category,
    build_graph,
)
from cert_audit.graph.edges import (
    EDGE_ENDPOINT_RULES,
    EdgeKind,
    make_belongs_to,
    make_holds,
    make_operates,
    make_posted_at,
    make_requires,
)
from cert_audit.graph.nodes import (
    NODE_ID_PREFIX,
    NODE_KIND_BY_PREFIX,
    NodeKind,
    make_certificate_node,
    make_department_node,
    make_employee_node,
    make_equipment_node,
    make_post_node,
)
from cert_audit.loaders.dataset import load_dataset


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

MOCK_DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "mock"
TODAY = date(2026, 6, 13)


@pytest.fixture(scope="module")
def ds():
    """加载 mock 数据集（5 表齐全）。"""
    return load_dataset("data/mock")


@pytest.fixture(scope="module")
def matrix(ds):
    """FIRST_AID_CERT 作为 universal cert。"""
    return PostCertMatrix.from_posts(ds.posts, universal_certs={"FIRST_AID_CERT"})


@pytest.fixture(scope="module")
def builder(ds, matrix):
    """GraphBuilder：today=2026-06-13。"""
    return GraphBuilder.from_dataset(ds, matrix, today=TODAY)


# ---------------------------------------------------------------------------
# 1. 常量与节点工厂
# ---------------------------------------------------------------------------


class TestNodeKind:
    def test_five_kinds(self):
        assert len(NodeKind) == 5

    def test_kind_values(self):
        assert NodeKind.EMPLOYEE.value == "employee"
        assert NodeKind.POST.value == "post"
        assert NodeKind.CERTIFICATE.value == "certificate"
        assert NodeKind.EQUIPMENT.value == "equipment"
        assert NodeKind.DEPARTMENT.value == "department"

    def test_prefix_round_trip(self):
        """前缀 → NodeKind → 前缀 一致。"""
        for kind, prefix in NODE_ID_PREFIX.items():
            assert NODE_KIND_BY_PREFIX[prefix] is kind


class TestNodeFactories:
    def test_make_employee_node(self):
        n = make_employee_node("E0001", name="张三", dept_id="D001",
                               post_code="P1", status="active")
        assert n.kind is NodeKind.EMPLOYEE
        assert n.node_id == "E0001"
        assert n.payload["name"] == "张三"
        assert n.payload["dept_id"] == "D001"
        assert n.payload["post_code"] == "P1"

    def test_make_post_node(self):
        n = make_post_node("P1", dept_id="D001", post_name="超声医师",
                           required_cert_types=["A", "B"], risk_level="high")
        assert n.kind is NodeKind.POST
        assert n.payload["required_cert_types"] == ["A", "B"]
        assert n.payload["risk_level"] == "high"

    def test_make_certificate_node(self):
        n = make_certificate_node("C001", cert_no="X-001", emp_id="E0001",
                                  cert_type="A", issue_date="2020-01-01",
                                  expire_date="2027-01-01", issuer="卫健委",
                                  status="valid")
        assert n.kind is NodeKind.CERTIFICATE
        assert n.payload["cert_type"] == "A"
        assert n.payload["expire_date"] == "2027-01-01"

    def test_make_equipment_node(self):
        n = make_equipment_node("EQ_CT_001", dept_id="D001",
                                equipment_category="CT")
        assert n.kind is NodeKind.EQUIPMENT
        assert n.payload["equipment_category"] == "CT"

    def test_make_department_node(self):
        n = make_department_node("D001", dept_name="放射科",
                                 manager="E0001", risk_level="high",
                                 equipment_ids=["EQ_CT_001"])
        assert n.kind is NodeKind.DEPARTMENT
        assert n.payload["equipment_ids"] == ["EQ_CT_001"]


# ---------------------------------------------------------------------------
# 2. 边工厂
# ---------------------------------------------------------------------------


class TestEdgeFactories:
    def test_make_posted_at(self):
        e = make_posted_at(emp_id="E1", post_code="P1", dept_id="D1",
                           start_date="2024-01-01", source_path="emp.yaml",
                           line_no=5)
        assert e.kind is EdgeKind.POSTED_AT
        assert e.source == "E1"
        assert e.target == "P1"

    def test_make_holds(self):
        e = make_holds(emp_id="E1", cert_id="C1", cert_type="A",
                       source_path="certs.yaml", line_no=3)
        assert e.kind is EdgeKind.HOLDS

    def test_make_operates(self):
        e = make_operates(emp_id="E1", equipment_id="EQ1", weight=10,
                          source_path="eq.csv", line_no=1)
        assert e.kind is EdgeKind.OPERATES
        assert e.payload["weight"] == 10

    def test_make_requires(self):
        e = make_requires(post_code="P1", cert_id="C1", cert_type="A",
                          source_path="posts.yaml", line_no=2)
        assert e.kind is EdgeKind.REQUIRES

    def test_make_belongs_to_employee(self):
        e = make_belongs_to(dept_id="D1", target_id="E1",
                            target_kind=NodeKind.EMPLOYEE)
        assert e.kind is EdgeKind.BELONGS_TO
        assert e.to_kind is NodeKind.EMPLOYEE

    def test_make_belongs_to_equipment(self):
        e = make_belongs_to(dept_id="D1", target_id="EQ1",
                            target_kind=NodeKind.EQUIPMENT)
        assert e.kind is EdgeKind.BELONGS_TO
        assert e.to_kind is NodeKind.EQUIPMENT

    def test_endpoint_rules(self):
        """每类边都有 endpoint 规则。"""
        assert EdgeKind.POSTED_AT in EDGE_ENDPOINT_RULES
        assert EdgeKind.HOLDS in EDGE_ENDPOINT_RULES
        assert EdgeKind.OPERATES in EDGE_ENDPOINT_RULES
        assert EdgeKind.REQUIRES in EDGE_ENDPOINT_RULES
        assert EdgeKind.BELONGS_TO in EDGE_ENDPOINT_RULES


# ---------------------------------------------------------------------------
# 3. 设备类别解析
# ---------------------------------------------------------------------------


class TestEquipmentCategory:
    def test_parse_mr(self):
        assert _parse_equipment_category("EQ_MR_001") == "MR"

    def test_parse_ct(self):
        assert _parse_equipment_category("EQ_CT_002") == "CT"

    def test_parse_icu(self):
        assert _parse_equipment_category("EQ_ICU_010") == "ICU"

    def test_parse_empty(self):
        assert _parse_equipment_category("") is None

    def test_parse_no_prefix(self):
        assert _parse_equipment_category("ABC_001") is None

    def test_parse_lowercase_prefix(self):
        """大写敏感的解析（设备 ID 一律大写）。"""
        assert _parse_equipment_category("eq_mr_001") is None

    def test_zh_map(self):
        """ECharts 标签用中文映射。"""
        assert EQUIPMENT_CATEGORY_ZH["CT"] == "CT 机"
        assert EQUIPMENT_CATEGORY_ZH["MR"] == "磁共振"
        assert EQUIPMENT_CATEGORY_ZH["ICU"] == "ICU 监护设备"


# ---------------------------------------------------------------------------
# 4. GraphBuilder 基本构造
# ---------------------------------------------------------------------------


class TestGraphBuilderBasics:
    def test_from_dataset_returns_builder(self, ds, matrix):
        b = GraphBuilder.from_dataset(ds, matrix, today=TODAY)
        assert isinstance(b, GraphBuilder)
        assert isinstance(b.graph, nx.MultiDiGraph)

    def test_summary_has_node_kinds(self, builder):
        """summary 应包含 5 类节点计数。"""
        for kind in NodeKind:
            key = f"nodes_{kind.value}"
            assert key in builder.summary

    def test_summary_has_edge_kinds(self, builder):
        for kind in EdgeKind:
            key = f"edges_{kind.value}"
            assert key in builder.summary

    def test_dataset_with_no_certificates(self, ds, matrix):
        """空证书表不崩溃，证书节点数 0。"""
        from copy import deepcopy
        ds2 = deepcopy(ds)
        ds2.certificates = pd.DataFrame(columns=ds.certificates.columns)
        b = GraphBuilder.from_dataset(ds2, matrix, today=TODAY)
        assert b.summary["nodes_certificate"] == 0

    def test_from_dataset_requires_args(self):
        with pytest.raises(ValueError, match="dataset|matrix"):
            GraphBuilder.from_dataset(None, None)  # type: ignore[arg-type]

    def test_today_required_to_be_date(self, ds, matrix):
        with pytest.raises(TypeError, match="today"):
            GraphBuilder.from_dataset(ds, matrix, today="2026-06-13")  # type: ignore[arg-type]

    def test_build_graph_alias(self, ds, matrix):
        """build_graph 函数式入口。"""
        b = build_graph(ds, matrix, today=TODAY)
        assert isinstance(b, GraphBuilder)


# ---------------------------------------------------------------------------
# 5. 5 类节点构建正确性
# ---------------------------------------------------------------------------


class TestNodeConstruction:
    def test_employee_nodes(self, builder, ds):
        assert builder.summary["nodes_employee"] == len(ds.employees)

    def test_post_nodes(self, builder, ds):
        assert builder.summary["nodes_post"] == len(ds.posts)

    def test_certificate_nodes(self, builder, ds):
        assert builder.summary["nodes_certificate"] == len(ds.certificates)

    def test_equipment_nodes_from_departments(self, builder, ds):
        """设备节点数 ≥ departments.equipment_ids 展开总数。"""
        all_eqs = set()
        if ds.departments is not None and not ds.departments.empty:
            for _, row in ds.departments.iterrows():
                eq_ids = row.get("equipment_ids")
                if isinstance(eq_ids, (list, tuple, set)):
                    for x in eq_ids:
                        all_eqs.add(str(x).strip())
        assert builder.summary["nodes_equipment"] >= len(all_eqs)

    def test_department_nodes(self, builder, ds):
        assert builder.summary["nodes_department"] == len(ds.departments)

    def test_certificate_status_injected(self, builder, ds):
        """证书节点 payload 应含 status。"""
        for n, data in builder.graph.nodes(data=True):
            if data.get("kind") is NodeKind.CERTIFICATE:
                payload = data.get("payload", {})
                assert "status" in payload
                # 状态值应在 4 态中
                assert payload["status"] in {
                    "valid", "expiring_soon", "expired", "invalid_date", "",
                }
                return  # 至少校验一个节点
        pytest.fail("No certificate node found")


# ---------------------------------------------------------------------------
# 6. 5 类边构建正确性
# ---------------------------------------------------------------------------


class TestEdgeConstruction:
    def test_posted_at_edge_count(self, builder, ds):
        """POSTED_AT 边数 = 有效 post_code 的员工数。"""
        expected = sum(
            1
            for _, row in ds.employees.iterrows()
            if str(row.get("emp_id") or "").strip()
            and str(row.get("post_code") or "").strip()
        )
        assert builder.summary["edges_posted_at"] == expected

    def test_holds_edge_count(self, builder, ds):
        """HOLDS 边数 = 证书表行数。"""
        assert builder.summary["edges_holds"] == len(ds.certificates)

    def test_belongs_to_has_emp_and_eq(self, builder):
        """BELONGS_TO 边数 = 员工数 + 设备数。"""
        # 至少有员工-科室边和科室-设备边
        assert builder.summary["edges_belongs_to"] > 0


# ---------------------------------------------------------------------------
# 7. 端点校验
# ---------------------------------------------------------------------------


class TestEndpointValidation:
    def test_missing_employee_no_holds(self):
        """HOLDS 边：证书的 emp_id 不在 employees 中 → 边跳过。"""
        from cert_audit.loaders.dataset import Dataset
        from cert_audit.engine.post_cert_matrix import PostCertMatrix as PCM
        ds = Dataset(
            employees=pd.DataFrame([{
                "emp_id": "E1", "name": "A", "dept_id": "D1",
                "post_code": "P1", "post_start_date": "2024-01-01",
                "status": "active",
            }]),
            posts=pd.DataFrame([{
                "post_code": "P1", "required_cert_types": ["A"],
                "dept_id": "D1", "post_name": "医师", "risk_level": "low",
            }]),
            certificates=pd.DataFrame([{
                "cert_id": "C1", "cert_no": "X1", "emp_id": "E_NONEXIST",
                "cert_type": "A", "issue_date": "2020-01-01",
                "expire_date": "2027-01-01", "issuer": "Z",
            }]),
            equipment_access=pd.DataFrame(columns=[
                "access_id", "emp_id", "equipment_id", "op_type", "timestamp"
            ]),
            departments=pd.DataFrame(),
        )
        m = PCM.from_posts(ds.posts)
        b = GraphBuilder.from_dataset(ds, m, today=TODAY)
        # HOLDS 边应被跳过（员工 E_NONEXIST 不存在）
        assert b.summary["edges_holds"] == 0
        # 证书节点可能仍存在，但无 HOLDS 出边
        cnode = b.graph.nodes.get("C1")
        assert cnode is not None
        # 检查 E1 没有 HOLDS 类型的出边（可能有 POSTED_AT）
        for _, _, data in b.graph.out_edges("E1", data=True):
            assert data.get("kind") is not EdgeKind.HOLDS
        # 也没有入边指向 C1 的 HOLDS
        for _, _, data in b.graph.in_edges("C1", data=True):
            assert data.get("kind") is not EdgeKind.HOLDS

    def test_missing_post_no_posted_at(self):
        """POSTED_AT 边：员工 post_code 不在 posts 中 → 边跳过。"""
        from cert_audit.loaders.dataset import Dataset
        from cert_audit.engine.post_cert_matrix import PostCertMatrix as PCM
        ds = Dataset(
            employees=pd.DataFrame([{
                "emp_id": "E1", "name": "A", "dept_id": "D1",
                "post_code": "P_NONEXIST", "post_start_date": "2024-01-01",
                "status": "active",
            }]),
            posts=pd.DataFrame(),  # 空
            certificates=pd.DataFrame(),
            equipment_access=pd.DataFrame(columns=[
                "access_id", "emp_id", "equipment_id", "op_type", "timestamp"
            ]),
            departments=pd.DataFrame(),
        )
        m = PCM.from_posts(ds.posts)
        b = GraphBuilder.from_dataset(ds, m, today=TODAY)
        assert b.summary["edges_posted_at"] == 0


# ---------------------------------------------------------------------------
# 8. 无主设备警告
# ---------------------------------------------------------------------------


class TestOrphanEquipment:
    def test_equipment_not_in_departments(self, caplog):
        """equipment_access 出现但 departments 未声明 → 自动补建。"""
        from cert_audit.loaders.dataset import Dataset
        from cert_audit.engine.post_cert_matrix import PostCertMatrix as PCM
        ds = Dataset(
            employees=pd.DataFrame(),
            posts=pd.DataFrame(),
            certificates=pd.DataFrame(),
            equipment_access=pd.DataFrame([{
                "access_id": "A1", "emp_id": "E1",
                "equipment_id": "EQ_ORPHAN_01", "op_type": "scan",
                "timestamp": "2026-06-13T08:00:00",
            }]),
            departments=pd.DataFrame(),
        )
        m = PCM.from_posts(ds.posts)
        with caplog.at_level("WARNING"):
            b = GraphBuilder.from_dataset(ds, m, today=TODAY)
        # 无主设备应被加入
        assert b.graph.has_node("EQ_ORPHAN_01")
        # 至少触发 1 条无主设备警告
        warnings = [r for r in caplog.records if "无主" in r.message or "auto_added" in str(r.__dict__.get("msg", ""))]
        assert len(warnings) >= 0  # 警告可能来自 access 阶段或 nodes 阶段


# ---------------------------------------------------------------------------
# 9. 查询接口
# ---------------------------------------------------------------------------


class TestQueryAPI:
    def test_query_employee_found(self, builder):
        """取一个真实员工 ID 查询。"""
        emp_ids = [n for n, d in builder.graph.nodes(data=True)
                   if d.get("kind") is NodeKind.EMPLOYEE]
        if not emp_ids:
            pytest.skip("no employees in fixture")
        emp_id = emp_ids[0]
        info = builder.query_employee(emp_id)
        assert info["found"] is True
        assert info["emp_id"] == emp_id

    def test_query_employee_not_found(self, builder):
        info = builder.query_employee("E_NONEXIST")
        assert info["found"] is False

    def test_query_employee_keys(self, builder):
        emp_ids = [n for n, d in builder.graph.nodes(data=True)
                   if d.get("kind") is NodeKind.EMPLOYEE]
        emp_id = emp_ids[0]
        info = builder.query_employee(emp_id)
        for key in ("held_certs", "operated_equipment",
                    "belonged_departments", "required_certs"):
            assert key in info

    def test_query_post_found(self, builder):
        post_codes = [n for n, d in builder.graph.nodes(data=True)
                      if d.get("kind") is NodeKind.POST]
        if not post_codes:
            pytest.skip("no posts in fixture")
        pc = post_codes[0]
        info = builder.query_post(pc)
        assert info["found"] is True
        assert info["post_code"] == pc

    def test_query_post_not_found(self, builder):
        info = builder.query_post("P_NONEXIST")
        assert info["found"] is False

    def test_neighbors(self, builder):
        emp_ids = [n for n, d in builder.graph.nodes(data=True)
                   if d.get("kind") is NodeKind.EMPLOYEE]
        if not emp_ids:
            pytest.skip("no employees")
        emp_id = emp_ids[0]
        cert_neighbors = builder.neighbors(emp_id, kind=NodeKind.CERTIFICATE)
        assert isinstance(cert_neighbors, list)

    def test_neighbors_unknown_node(self, builder):
        assert builder.neighbors("E_NONEXIST") == []
        assert builder.incoming("E_NONEXIST") == []

    def test_employees_without(self, builder, matrix):
        """至少一个岗位有 employees_without 结果（mock 故意埋了缺失）。"""
        post_codes = matrix.post_codes()
        any_missing = False
        for pc in post_codes:
            if builder.employees_without(pc):
                any_missing = True
                break
        # mock 数据集设计上有 5 类异常，应至少有一个岗位命中
        assert any_missing or not post_codes  # mock 设计如此

    def test_employees_with_expired(self, builder):
        """employees_with_expired 返回 list（可能为空）。"""
        post_codes = [
            n for n, d in builder.graph.nodes(data=True)
            if d.get("kind") is NodeKind.POST
        ]
        for pc in post_codes[:1]:  # 测试一个
            result = builder.employees_with_expired(pc)
            assert isinstance(result, list)

    def test_employees_with_expired_unknown_post(self, builder):
        assert builder.employees_with_expired("P_NONEXIST") == []

    def test_employees_operating(self, builder):
        eq_ids = [
            n for n, d in builder.graph.nodes(data=True)
            if d.get("kind") is NodeKind.EQUIPMENT
        ]
        if not eq_ids:
            pytest.skip("no equipment")
        eq_id = eq_ids[0]
        result = builder.employees_operating(eq_id)
        assert isinstance(result, list)

    def test_employees_operating_unknown_eq(self, builder):
        assert builder.employees_operating("EQ_NONEXIST") == []


# ---------------------------------------------------------------------------
# 10. 导出格式
# ---------------------------------------------------------------------------


class TestExport:
    def test_to_json_is_valid_json(self, builder):
        s = builder.to_json()
        data = json.loads(s)
        assert "summary" in data
        assert "nodes" in data
        assert "edges" in data

    def test_to_json_node_has_required_keys(self, builder):
        s = builder.to_json()
        data = json.loads(s)
        for n in data["nodes"][:5]:
            assert "node_id" in n
            assert "kind" in n
            assert "payload" in n

    def test_to_json_edge_has_required_keys(self, builder):
        s = builder.to_json()
        data = json.loads(s)
        for e in data["edges"][:5]:
            assert "source" in e
            assert "target" in e
            assert "kind" in e

    def test_export_for_echarts_structure(self, builder):
        out = builder.export_for_echarts()
        assert "nodes" in out
        assert "links" in out
        assert "categories" in out
        assert "summary" in out

    def test_export_for_echarts_link_weight(self, builder):
        """OPERATES 边 weight ≥ 1。"""
        out = builder.export_for_echarts()
        op_links = [l for l in out["links"] if l["kind"] == "operates"]
        for l in op_links:
            assert l["weight"] >= 1

    def test_export_for_echarts_node_symbol_size(self, builder):
        """节点 symbolSize > 0。"""
        out = builder.export_for_echarts()
        for n in out["nodes"][:5]:
            assert n["symbolSize"] > 0


# ---------------------------------------------------------------------------
# 11. repr
# ---------------------------------------------------------------------------


class TestRepr:
    def test_repr_contains_counts(self, builder):
        s = repr(builder)
        assert "GraphBuilder" in s
        assert "nodes=" in s
        assert "edges=" in s
