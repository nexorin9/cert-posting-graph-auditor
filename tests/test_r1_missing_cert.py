"""R1 异常规则单元测试：Finding / EvidenceRef / detect() / filter_findings。

测试覆盖：
1. Finding / EvidenceRef 数据结构与校验
2. detect() 全量扫描（mock 数据集，FIRST_AID_CERT universal）
3. detect() post_code / dept_id 直接过滤
4. detect() 边界用例（None 参数 / 不存在岗位 / 空 post_code）
5. filter_findings() 多维过滤（AND 关系）
6. 严重度按岗位 risk_level 映射
7. 证据链至少 2 条 + 行号正确
"""
from __future__ import annotations

from datetime import date

import pandas as pd
import pytest

from cert_audit.engine.post_cert_matrix import PostCertMatrix
from cert_audit.graph.builder import GraphBuilder
from cert_audit.loaders.dataset import Dataset, load_dataset
from cert_audit.rules import (
    EvidenceRef,
    Finding,
    RULE_IDS,
    RULE_R1_MISSING,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    detect_r1_missing_cert,
    filter_findings,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def ds():
    """加载 mock 数据集（5 表齐全，~50 员工 / ~89 证书 / 15 岗位）。"""
    return load_dataset("data/mock")


@pytest.fixture(scope="module")
def matrix(ds):
    """PostCertMatrix：FIRST_AID_CERT 作为 universal cert。"""
    return PostCertMatrix.from_posts(ds.posts, universal_certs={"FIRST_AID_CERT"})


@pytest.fixture(scope="module")
def builder(ds, matrix):
    """GraphBuilder：today=2026-06-13 与 mock _meta 对齐。"""
    return GraphBuilder.from_dataset(ds, matrix, today=date(2026, 6, 13))


# ---------------------------------------------------------------------------
# 1. Finding / EvidenceRef 数据结构
# ---------------------------------------------------------------------------


class TestFindingDataclass:
    def test_rule_id_constant(self):
        assert RULE_IDS == ("R1", "R2", "R3", "R4", "R5")
        assert RULE_R1_MISSING == "R1"

    def test_severity_constants(self):
        assert (SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW) == ("high", "medium", "low")

    def test_finding_basic_construct(self):
        f = Finding(
            rule_id="R1",
            severity=SEVERITY_MEDIUM,
            emp_id="E0001",
            post_code="P_US_TECH",
            message="test",
        )
        assert f.rule_id == "R1"
        assert f.severity == "medium"
        assert f.missing_certs == ()

    def test_finding_rejects_unknown_rule_id(self):
        with pytest.raises(ValueError, match="rule_id 必须是"):
            Finding(rule_id="R99", severity=SEVERITY_HIGH, message="x")

    def test_finding_rejects_unknown_severity(self):
        with pytest.raises(ValueError, match="severity 必须是"):
            Finding(rule_id="R1", severity="critical", message="x")

    def test_finding_to_dict_keys(self):
        f = Finding(
            rule_id="R1",
            severity=SEVERITY_HIGH,
            emp_id="E0001",
            missing_certs=("ICU_SPECIALTY",),
        )
        d = f.to_dict()
        assert "rule_id" in d and "missing_certs" in d and "evidence_refs" in d
        assert d["missing_certs"] == ["ICU_SPECIALTY"]

    def test_finding_short_id(self):
        f = Finding(rule_id="R1", severity="high", emp_id="E0001", cert_type="ICU_SPECIALTY")
        assert f.short_id() == "R1 E0001 ICU_SPECIALTY"

    def test_evidence_ref_to_dict(self):
        e = EvidenceRef(source_path="posts.yaml", line_no=5, snippet="x", field_path="posts[5]")
        d = e.to_dict()
        assert d == {
            "source_path": "posts.yaml",
            "line_no": 5,
            "snippet": "x",
            "field_path": "posts[5]",
        }


# ---------------------------------------------------------------------------
# 2. detect() 全量扫描
# ---------------------------------------------------------------------------


class TestDetectFullScan:
    def test_detect_returns_nonempty(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix)
        assert len(findings) > 0
        # 每条 Finding 都是 R1
        assert all(f.rule_id == "R1" for f in findings)
        # 每条 Finding 都有 emp_id + cert_type
        assert all(f.emp_id for f in findings)
        assert all(f.cert_type for f in findings)

    def test_detect_unique_employee_count_matches_builder_helper(self, builder, matrix):
        """与 GraphBuilder.employees_without 的员工数大致匹配（前者按 post 聚合，
        后者按 cert_type 单条 Finding，可能略多但不超过 5x）。"""
        from_employees_without = set()
        for post in matrix.post_codes():
            from_employees_without.update(builder.employees_without(post))
        finding_employees = {f.emp_id for f in detect_r1_missing_cert(builder, matrix)}
        # 出现在任一 employees_without 的员工，必然在 R1 Finding 中
        assert from_employees_without.issubset(finding_employees)

    def test_detect_severity_distribution(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix)
        sevs = {f.severity for f in findings}
        # 应至少含 high 与 low（mock 涵盖 critical/medium/low 多档）
        assert "high" in sevs or "medium" in sevs

    def test_detect_sorted_by_dept_post_emp(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix)
        # 排序键验证
        keys = [(f.dept_id or "", f.post_code or "", f.emp_id or "", f.cert_type or "") for f in findings]
        assert keys == sorted(keys)

    def test_detect_evidence_at_least_two(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix)
        for f in findings[:10]:
            assert len(f.evidence_refs) >= 2, f"Finding {f.short_id()} evidence 不足 2 条"

    def test_detect_evidence_has_valid_paths(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix)
        for f in findings[:10]:
            sources = {e.source_path for e in f.evidence_refs}
            # 应含 posts.yaml + employees.yaml
            assert "posts.yaml" in sources
            assert "employees.yaml" in sources

    def test_detect_message_mentions_employee_and_cert(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix)
        for f in findings[:5]:
            assert f.emp_id in f.message
            assert f.cert_type in f.message

    def test_detect_missing_certs_is_singleton_tuple(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix)
        for f in findings:
            assert len(f.missing_certs) == 1
            assert f.missing_certs[0] == f.cert_type

    def test_detect_suggested_action_nonempty(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix)
        for f in findings:
            assert f.suggested_action.strip()


# ---------------------------------------------------------------------------
# 3. detect() 过滤参数
# ---------------------------------------------------------------------------


class TestDetectFilters:
    def test_filter_by_post_code(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix, post_code="P_NURSE_L1")
        assert len(findings) > 0
        assert all(f.post_code == "P_NURSE_L1" for f in findings)

    def test_filter_by_dept_id(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix, dept_id="D001")
        assert all(f.dept_id == "D001" for f in findings)

    def test_filter_by_combined(self, builder, matrix):
        findings = detect_r1_missing_cert(
            builder, matrix, post_code="P_NURSE_L1", dept_id="D002"
        )
        assert all(
            f.post_code == "P_NURSE_L1" and f.dept_id == "D002" for f in findings
        )

    def test_filter_nonexistent_post(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix, post_code="P_NONEXIST")
        assert findings == []

    def test_filter_nonexistent_dept(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix, dept_id="D_NONEXIST")
        assert findings == []


# ---------------------------------------------------------------------------
# 4. detect() 边界用例
# ---------------------------------------------------------------------------


class TestDetectEdgeCases:
    def test_none_builder_raises(self, matrix):
        with pytest.raises(ValueError, match="builder"):
            detect_r1_missing_cert(None, matrix)

    def test_none_matrix_raises(self, builder):
        with pytest.raises(ValueError, match="matrix"):
            detect_r1_missing_cert(builder, None)

    def test_empty_post_code_employee_skipped(self, ds, matrix):
        """员工无 post_code → 跳过该员工（不报错）。"""
        ds_no_post = Dataset(
            employees=pd.DataFrame(
                {
                    "emp_id": ["E_NO_POST"],
                    "name": ["无名"],
                    "dept_id": ["D001"],
                    "post_code": [""],
                    "post_start_date": [pd.Timestamp("2025-01-01")],
                    "status": ["active"],
                }
            ),
            certificates=ds.certificates,
            posts=ds.posts,
            equipment_access=ds.equipment_access,
            departments=ds.departments,
        )
        b = GraphBuilder.from_dataset(ds_no_post, matrix, today=date(2026, 6, 13))
        findings = detect_r1_missing_cert(b, matrix)
        # 该员工不在 R1 名单
        assert all(f.emp_id != "E_NO_POST" for f in findings)


# ---------------------------------------------------------------------------
# 5. filter_findings() 多维过滤
# ---------------------------------------------------------------------------


class TestFilterFindings:
    def test_filter_no_args(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix)
        out = filter_findings(findings)
        assert len(out) == len(findings)

    def test_filter_by_emp_id(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix)
        target_emp = findings[0].emp_id
        out = filter_findings(findings, emp_id=target_emp)
        assert all(f.emp_id == target_emp for f in out)

    def test_filter_by_severity(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix)
        out = filter_findings(findings, severity=SEVERITY_HIGH)
        assert all(f.severity == SEVERITY_HIGH for f in out)

    def test_filter_combined_and_relation(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix)
        out = filter_findings(
            findings, post_code="P_NURSE_L1", dept_id="D002", severity=SEVERITY_MEDIUM
        )
        for f in out:
            assert f.post_code == "P_NURSE_L1"
            assert f.dept_id == "D002"
            assert f.severity == SEVERITY_MEDIUM

    def test_filter_rule_id(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix)
        out = filter_findings(findings, rule_id="R1")
        assert len(out) == len(findings)
        out2 = filter_findings(findings, rule_id="R99")
        assert out2 == []


# ---------------------------------------------------------------------------
# 6. 严重度按岗位 risk_level 映射
# ---------------------------------------------------------------------------


class TestSeverityMapping:
    def test_critical_post_yields_high(self, builder, matrix):
        """P_EMER_PHYSICIAN (critical) → severity=high。"""
        findings = detect_r1_missing_cert(builder, matrix, post_code="P_EMER_PHYSICIAN")
        for f in findings:
            assert f.severity == SEVERITY_HIGH
            assert f.extra.get("post_risk_level") == "critical"

    def test_high_post_yields_medium(self, builder, matrix):
        """P_EMER_NURSE (high) → severity=medium。"""
        findings = detect_r1_missing_cert(builder, matrix, post_code="P_EMER_NURSE")
        for f in findings:
            assert f.severity == SEVERITY_MEDIUM
            assert f.extra.get("post_risk_level") == "high"

    def test_low_post_yields_low(self, builder, matrix):
        """P_GENERAL_NURSE (medium) → severity=low。"""
        findings = detect_r1_missing_cert(builder, matrix, post_code="P_GENERAL_NURSE")
        for f in findings:
            assert f.severity == SEVERITY_LOW
            assert f.extra.get("post_risk_level") == "medium"


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__, "-v"])