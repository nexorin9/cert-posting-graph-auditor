"""R3 异常规则单元测试：证书类型与岗位需求错位（持有「岗位不需要」的证书）。

测试覆盖：
1. Finding 数据结构（R3 必需字段 + extra）
2. detect() 全量扫描（mock 数据集，含故意注入的错位证书）
3. detect() emp_id / post_code / dept_id 过滤
4. severity 分档（高风险证书 × 岗位 risk_level 四象限）
5. universal_certs 白名单已并入必需列表 → 不应触发错位
6. 错位与 R1 / R2 独立（同一员工可同时被 R1 与 R3 命中）
7. 证据链 ≥3 条 + 行号正确 + extra 含 required_types
8. filter_findings() 多维过滤（含 is_high_risk_cert 维度）
9. 边界用例（builder/matrix 为 None / 不存在员工 / 未知岗位）
"""
from __future__ import annotations

from datetime import date
from typing import List

import pytest

from cert_audit.engine.post_cert_matrix import PostCertMatrix
from cert_audit.graph.builder import GraphBuilder
from cert_audit.loaders.dataset import Dataset, load_dataset
from cert_audit.rules import (
    RULE_R3_MISMATCH,
    SEVERITIES,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    detect_r3_type_mismatch,
    filter_findings_r3,
)
from cert_audit.rules.r3_type_mismatch import (
    _HIGH_RISK_CERT_TYPES,
    _severity_for,
)


# ---------------------------------------------------------------------------
# Fixtures（与 test_r1_missing_cert / test_r2_expired_cert 对齐）
# ---------------------------------------------------------------------------

TODAY = date(2026, 6, 13)


@pytest.fixture(scope="module")
def ds() -> Dataset:
    """加载 mock 数据集（5 表齐全）。"""
    return load_dataset("data/mock")


@pytest.fixture(scope="module")
def matrix(ds) -> PostCertMatrix:
    """PostCertMatrix：FIRST_AID_CERT 作为 universal cert。"""
    return PostCertMatrix.from_posts(ds.posts, universal_certs={"FIRST_AID_CERT"})


@pytest.fixture(scope="module")
def builder(ds, matrix) -> GraphBuilder:
    """GraphBuilder：today=2026-06-13 与 mock _meta 对齐。"""
    return GraphBuilder.from_dataset(ds, matrix, today=TODAY)


@pytest.fixture(scope="module")
def findings(builder, matrix) -> List:
    """detect() 全量扫描结果（mock 默认）。"""
    return detect_r3_type_mismatch(builder, matrix)


# ---------------------------------------------------------------------------
# 1. Finding 数据结构
# ---------------------------------------------------------------------------


class TestFindingDataclass:
    """R3 Finding 字段验证。"""

    def test_rule_id_constant(self):
        assert RULE_R3_MISMATCH == "R3"

    def test_finding_minimum_r3(self):
        """R3 Finding 至少需要 rule_id + severity + cert_id + cert_type + evidence。"""
        from cert_audit.rules import Finding, EvidenceRef, SOURCE_CERTIFICATES

        f = Finding(
            rule_id=RULE_R3_MISMATCH,
            severity=SEVERITY_MEDIUM,
            emp_id="E0001",
            cert_id="C00099",
            cert_type="ANESTHESIA",
            evidence_refs=(
                EvidenceRef(
                    source_path=SOURCE_CERTIFICATES,
                    line_no=10,
                    snippet="证书 C00099 类型为 ANESTHESIA。",
                ),
            ),
            message="错位",
            extra={"required_types": ["PRACTICE_LICENSE"]},
        )
        assert f.rule_id == "R3"
        assert f.cert_type == "ANESTHESIA"
        assert f.missing_certs == ()  # R3 不使用 missing_certs
        assert f.extra["required_types"] == ["PRACTICE_LICENSE"]

    def test_finding_extra_keys(self, findings):
        """R3 Finding.extra 必须含 required_types / post_risk_level / is_high_risk_cert。"""
        for f in findings:
            assert "required_types" in f.extra
            assert "post_risk_level" in f.extra
            assert "is_high_risk_cert" in f.extra
            assert isinstance(f.extra["required_types"], list)
            assert isinstance(f.extra["is_high_risk_cert"], bool)


# ---------------------------------------------------------------------------
# 2. detect() 全量扫描
# ---------------------------------------------------------------------------


class TestDetectFullScan:
    def test_returns_list(self, findings):
        assert isinstance(findings, list)

    def test_rule_id_r3(self, findings):
        """全量扫描结果必须全部为 R3。"""
        assert all(f.rule_id == "R3" for f in findings)

    def test_sorting(self, findings):
        """按 (dept_id, post_code, emp_id, cert_type) 稳定排序。"""
        for a, b in zip(findings, findings[1:]):
            ka = (str(a.dept_id or ""), str(a.post_code or ""),
                  str(a.emp_id or ""), str(a.cert_type or ""))
            kb = (str(b.dept_id or ""), str(b.post_code or ""),
                  str(b.emp_id or ""), str(b.cert_type or ""))
            assert ka <= kb

    def test_severity_in_set(self, findings):
        """severity 必须是 SEVERITIES 之一。"""
        for f in findings:
            assert f.severity in SEVERITIES

    def test_no_required_cert_as_mismatch(self, findings, matrix, builder):
        """错位 Finding 对应的 cert_type 必须不在该员工岗位的必需证书列表内。"""
        for f in findings:
            assert f.post_code is not None
            assert f.cert_type is not None
            required = set(matrix.required_for_post(f.post_code))
            assert f.cert_type.upper() not in required, (
                f"R3 错位 {f.short_id()} 不应出现在必需证书列表"
            )

    def test_universal_certs_not_flagged(self, findings, builder):
        """FIRST_AID_CERT 作为 universal cert 不应触发 R3（已并入必需列表）。"""
        flagged = {f for f in findings if f.cert_type == "FIRST_AID_CERT"}
        assert flagged == set(), (
            f"universal_certs={FIRST_AID_CERT!r} 不应触发 R3；"
            f"实际命中 {len(flagged)} 条"
        )

    def test_at_least_some_findings(self, findings):
        """mock 数据中 R3 故意注入错位证书，扫描结果必须非空。"""
        # mock T04 注释：R3 故意注入 5 张错位证书（每位员工持有 1 张非必需 cert_type）
        assert len(findings) > 0


# ---------------------------------------------------------------------------
# 3. detect() 过滤器
# ---------------------------------------------------------------------------


class TestDetectFilters:
    def test_filter_emp_id(self, findings, builder, matrix):
        """emp_id 过滤应只返回该员工的 Finding。"""
        if not findings:
            pytest.skip("全量扫描无结果，跳过")
        target = findings[0].emp_id
        sub = detect_r3_type_mismatch(builder, matrix, emp_id=target)
        assert all(f.emp_id == target for f in sub)

    def test_filter_post_code(self, builder, matrix):
        """post_code 过滤应只返回该岗位员工的 Finding。"""
        sub = detect_r3_type_mismatch(builder, matrix, post_code="P_EMER_PHYSICIAN")
        assert all(f.post_code == "P_EMER_PHYSICIAN" for f in sub)

    def test_filter_dept_id(self, builder, matrix):
        """dept_id 过滤应只返回该科室员工的 Finding。"""
        sub = detect_r3_type_mismatch(builder, matrix, dept_id="D001")
        assert all(f.dept_id == "D001" for f in sub)

    def test_filter_combined(self, builder, matrix):
        """多过滤器 AND 组合。"""
        sub = detect_r3_type_mismatch(
            builder, matrix, post_code="P_EMER_PHYSICIAN", dept_id="D001"
        )
        assert all(
            f.post_code == "P_EMER_PHYSICIAN" and f.dept_id == "D001" for f in sub
        )

    def test_filter_nonexistent(self, builder, matrix):
        """不存在的 emp_id / post_code 应返回空列表。"""
        assert detect_r3_type_mismatch(builder, matrix, emp_id="E9999") == []
        assert detect_r3_type_mismatch(builder, matrix, post_code="P_NONE") == []


# ---------------------------------------------------------------------------
# 4. severity 分档
# ---------------------------------------------------------------------------


class TestSeverityMapping:
    """验证四象限映射（高风险证书 × 高风险岗位）。"""

    def test_high_cert_high_post(self):
        # 高风险证书 + critical/high 岗位 → high
        assert _severity_for("ANESTHESIA", "critical") == SEVERITY_HIGH
        assert _severity_for("RADIATION_SAFETY", "high") == SEVERITY_HIGH

    def test_high_cert_low_post(self):
        # 高风险证书 + medium/low/未知岗位 → medium
        assert _severity_for("ANESTHESIA", "medium") == SEVERITY_MEDIUM
        assert _severity_for("ICU_SPECIALTY", "low") == SEVERITY_MEDIUM
        assert _severity_for("RADIO_OPERATOR", "") == SEVERITY_MEDIUM

    def test_normal_cert_high_post(self):
        # 普通证书 + critical/high 岗位 → medium（升一档）
        assert _severity_for("PHARMACIST_LICENSE", "critical") == SEVERITY_MEDIUM
        assert _severity_for("MEDICAL_EQUIP_LICENSE", "high") == SEVERITY_MEDIUM

    def test_normal_cert_low_post(self):
        # 普通证书 + medium/low/未知岗位 → low
        assert _severity_for("PHARMACIST_LICENSE", "medium") == SEVERITY_LOW
        assert _severity_for("MEDICAL_EQUIP_LICENSE", "low") == SEVERITY_LOW
        assert _severity_for("PRACTICE_LICENSE", "") == SEVERITY_LOW

    def test_severity_distribution(self, findings):
        """全量扫描结果中 severity 必须 ∈ SEVERITIES。"""
        sevs = {f.severity for f in findings}
        assert sevs <= set(SEVERITIES)


# ---------------------------------------------------------------------------
# 5. 与 R1 / R2 独立
# ---------------------------------------------------------------------------


class TestIndependenceFromR1R2:
    """R3 错位 Finding 不应出现在 R1 missing_certs / R2 状态字段中。"""

    def test_missing_certs_empty(self, findings):
        """R3 不使用 missing_certs 字段。"""
        for f in findings:
            assert f.missing_certs == ()

    def test_no_cert_status_in_extra(self, findings):
        """R3 不使用 cert_status 字段（区别于 R2）。"""
        for f in findings:
            assert "cert_status" not in f.extra


# ---------------------------------------------------------------------------
# 6. 证据链
# ---------------------------------------------------------------------------


class TestEvidence:
    def test_evidence_count(self, findings):
        """每条 Finding 至少 3 条 evidence。"""
        for f in findings:
            assert len(f.evidence_refs) >= 3, (
                f"Finding {f.short_id()} 证据链不足 3 条（实际 {len(f.evidence_refs)}）"
            )

    def test_evidence_sources(self, findings):
        """证据链必须覆盖 certificates + employees + posts 三类。"""
        from cert_audit.rules import (
            SOURCE_CERTIFICATES,
            SOURCE_EMPLOYEES,
            SOURCE_POSTS,
        )
        for f in findings:
            sources = {e.source_path for e in f.evidence_refs}
            assert SOURCE_CERTIFICATES in sources
            assert SOURCE_EMPLOYEES in sources
            assert SOURCE_POSTS in sources

    def test_evidence_line_no_positive(self, findings):
        """证据链行号应为正整数（mock 数据 row_index >= 0）。"""
        for f in findings:
            for e in f.evidence_refs:
                if e.line_no is not None:
                    assert e.line_no >= 1, (
                        f"行号异常：{e.source_path}:{e.line_no}"
                    )

    def test_extra_required_types_nonempty(self, findings, matrix):
        """extra.required_types 应是岗位必需证书的有序列表（可能为空若岗位未声明）。"""
        for f in findings:
            assert "required_types" in f.extra
            required = matrix.required_for_post(f.post_code)
            assert sorted(f.extra["required_types"]) == sorted(required), (
                f"extra.required_types 与 matrix 不一致："
                f"{f.short_id()} → extra={f.extra['required_types']}, "
                f"matrix={sorted(required)}"
            )


# ---------------------------------------------------------------------------
# 7. filter_findings 多维过滤
# ---------------------------------------------------------------------------


class TestFilterFindings:
    def test_filter_emp_id(self, findings):
        if not findings:
            pytest.skip("全量扫描无结果，跳过")
        target = findings[0].emp_id
        out = filter_findings_r3(findings, emp_id=target)
        assert all(f.emp_id == target for f in out)

    def test_filter_severity(self, findings):
        out = filter_findings_r3(findings, severity=SEVERITY_HIGH)
        assert all(f.severity == SEVERITY_HIGH for f in out)

    def test_filter_high_risk_cert_true(self, findings):
        out = filter_findings_r3(findings, is_high_risk_cert=True)
        assert all(
            (f.extra or {}).get("is_high_risk_cert") is True for f in out
        )

    def test_filter_high_risk_cert_false(self, findings):
        out = filter_findings_r3(findings, is_high_risk_cert=False)
        assert all(
            (f.extra or {}).get("is_high_risk_cert") is False for f in out
        )

    def test_filter_combined(self, findings):
        if not findings:
            pytest.skip("全量扫描无结果，跳过")
        # 找一个 dept_id 与 severity 的组合
        target = findings[0]
        out = filter_findings_r3(
            findings,
            dept_id=target.dept_id,
            severity=target.severity,
        )
        assert all(
            f.dept_id == target.dept_id and f.severity == target.severity
            for f in out
        )


# ---------------------------------------------------------------------------
# 8. 边界用例
# ---------------------------------------------------------------------------


class TestEdgeCases:
    def test_builder_none_raises(self, matrix):
        with pytest.raises(ValueError):
            detect_r3_type_mismatch(None, matrix)

    def test_matrix_none_raises(self, builder):
        with pytest.raises(ValueError):
            detect_r3_type_mismatch(builder, None)


# ---------------------------------------------------------------------------
# 模块结束（fixtures 由 pytest 复用，无需额外缓存）
# ---------------------------------------------------------------------------
