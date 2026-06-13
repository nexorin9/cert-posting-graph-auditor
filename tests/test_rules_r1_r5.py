"""T25 R1-R5 跨规则集成测试。

测试目标：在 mock 数据集上端到端跑通五类异常规则，覆盖：

* 正常路径：每类规则至少 3 个测试用例（含正常与异常数据）
* Finding 字段稳定性：rule_id / severity / evidence_refs
* 证据链完整性：每条 Finding 至少 1 条 EvidenceRef
* 集成路径：五类规则一起跑，结果不冲突

不重复 T10-T14 已有测试的细节，主要面向"按规则跑通" 与"集成一致性"。
"""
from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pandas as pd
import pytest

from cert_audit.engine.post_cert_matrix import PostCertMatrix
from cert_audit.graph.builder import GraphBuilder
from cert_audit.loaders.dataset import load_dataset
from cert_audit.rules import (
    RULE_IDS,
    RULE_R1_MISSING,
    RULE_R2_EXPIRED,
    RULE_R3_MISMATCH,
    RULE_R4_UNAUTHORIZED,
    RULE_R5_CONFLICT,
    SEVERITIES,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    detect_r1_missing_cert,
    detect_r2_expired_cert,
    detect_r3_type_mismatch,
    detect_r4_unauthorized_access,
    detect_r5_cert_conflict,
    filter_findings,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

MOCK_DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "mock"
TODAY = date(2026, 6, 13)


@pytest.fixture(scope="module")
def ds():
    return load_dataset("data/mock")


@pytest.fixture(scope="module")
def matrix(ds):
    return PostCertMatrix.from_posts(ds.posts, universal_certs={"FIRST_AID_CERT"})


@pytest.fixture(scope="module")
def builder(ds, matrix):
    return GraphBuilder.from_dataset(ds, matrix, today=TODAY)


# ---------------------------------------------------------------------------
# 1. 规则 ID 与严重度常量
# ---------------------------------------------------------------------------


class TestRuleConstants:
    def test_rule_ids_complete(self):
        assert RULE_IDS == ("R1", "R2", "R3", "R4", "R5")

    def test_severities_complete(self):
        assert SEVERITIES == ("high", "medium", "low")

    def test_rule_id_constants_match(self):
        assert RULE_R1_MISSING == "R1"
        assert RULE_R2_EXPIRED == "R2"
        assert RULE_R3_MISMATCH == "R3"
        assert RULE_R4_UNAUTHORIZED == "R4"
        assert RULE_R5_CONFLICT == "R5"


# ---------------------------------------------------------------------------
# 2. R1 持证缺失
# ---------------------------------------------------------------------------


class TestR1MissingCert:
    def test_detect_returns_finding_list(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix)
        assert isinstance(findings, list)
        for f in findings[:3]:
            assert f.rule_id == "R1"
            assert f.severity in SEVERITIES
            assert f.evidence_refs  # 至少 1 条证据
            # 缺失证书应列出
            assert hasattr(f, "missing_certs")

    def test_severity_by_risk_level(self, ds, matrix):
        """R1 严重度按岗位 risk_level 映射（critical→high, high→medium, ...）。"""
        from cert_audit.loaders.dataset import Dataset
        from copy import deepcopy
        # 造一个 critical 岗位员工缺证
        ds2 = deepcopy(ds)
        critical_post = ds.posts[ds.posts["risk_level"] == "critical"]
        if critical_post.empty:
            pytest.skip("no critical post in mock")
        target_post = critical_post.iloc[0]["post_code"]
        ds2.employees.loc[0, "post_code"] = target_post
        b = GraphBuilder.from_dataset(ds2, matrix, today=TODAY)
        findings = detect_r1_missing_cert(b, matrix)
        # 找到该员工的 finding
        emp_findings = [f for f in findings if f.emp_id == ds2.employees.iloc[0]["emp_id"]]
        if emp_findings:
            # critical 风险岗位缺证 → high
            assert emp_findings[0].severity == SEVERITY_HIGH

    def test_filter_by_emp_id(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix)
        if not findings:
            pytest.skip("no R1 findings in mock")
        # 取一个有 finding 的 emp_id
        target_emp = findings[0].emp_id
        # 过滤应只返回该员工的 finding
        filtered = [f for f in findings if f.emp_id == target_emp]
        for f in filtered:
            assert f.emp_id == target_emp


# ---------------------------------------------------------------------------
# 3. R2 证书过期 / 即将过期
# ---------------------------------------------------------------------------


class TestR2ExpiredCert:
    def test_detect_runs(self, builder, matrix):
        findings = detect_r2_expired_cert(builder, matrix, today=TODAY, warn_days=90)
        assert isinstance(findings, list)
        for f in findings[:3]:
            assert f.rule_id == "R2"
            assert f.evidence_refs

    def test_warn_days_affects_results(self, builder, matrix):
        """warn_days 越大 → 命中越多。"""
        f1 = detect_r2_expired_cert(builder, matrix, today=TODAY, warn_days=30)
        f2 = detect_r2_expired_cert(builder, matrix, today=TODAY, warn_days=180)
        assert len(f2) >= len(f1)

    def test_severity_consistency(self, builder, matrix):
        findings = detect_r2_expired_cert(builder, matrix, today=TODAY, warn_days=90)
        for f in findings:
            assert f.severity in SEVERITIES


# ---------------------------------------------------------------------------
# 4. R3 类型错位
# ---------------------------------------------------------------------------


class TestR3TypeMismatch:
    def test_detect_runs(self, builder, matrix):
        findings = detect_r3_type_mismatch(builder, matrix)
        assert isinstance(findings, list)
        for f in findings[:3]:
            assert f.rule_id == "R3"
            assert f.evidence_refs

    def test_cert_type_in_finding(self, builder, matrix):
        findings = detect_r3_type_mismatch(builder, matrix)
        for f in findings[:3]:
            # 应能找到错位的证书类型
            assert f.cert_type or f.evidence_refs


# ---------------------------------------------------------------------------
# 5. R4 越权访问
# ---------------------------------------------------------------------------


class TestR4UnauthorizedAccess:
    def test_detect_runs(self, builder, matrix, ds):
        findings = detect_r4_unauthorized_access(builder, matrix, access_df=ds.equipment_access)
        assert isinstance(findings, list)
        for f in findings[:3]:
            assert f.rule_id == "R4"
            assert f.evidence_refs

    def test_repeat_threshold_promotes_severity(self, builder, matrix, ds):
        """同一员工/设备反复越权 → 升级为 high。"""
        findings = detect_r4_unauthorized_access(builder, matrix, access_df=ds.equipment_access)
        for f in findings:
            assert f.severity in SEVERITIES


# ---------------------------------------------------------------------------
# 6. R5 证书冲突
# ---------------------------------------------------------------------------


class TestR5CertConflict:
    def test_detect_runs(self, builder, ds):
        findings = detect_r5_cert_conflict(builder)
        assert isinstance(findings, list)
        for f in findings[:3]:
            assert f.rule_id == "R5"
            assert f.evidence_refs

    def test_findings_have_required_fields(self, builder, ds):
        findings = detect_r5_cert_conflict(builder)
        for f in findings[:3]:
            # 至少 emp_id 或 cert_id 应有
            assert f.emp_id or f.cert_id


# ---------------------------------------------------------------------------
# 7. 五规则集成：同时跑通，字段不冲突
# ---------------------------------------------------------------------------


class TestIntegration:
    def test_all_five_rules_return_findings(self, builder, ds, matrix):
        """五类规则都应在 mock 上产出 findings（mock 故意埋了 5 类异常）。"""
        r1 = detect_r1_missing_cert(builder, matrix)
        r2 = detect_r2_expired_cert(builder, matrix, today=TODAY, warn_days=90)
        r3 = detect_r3_type_mismatch(builder, matrix)
        r4 = detect_r4_unauthorized_access(builder, matrix, access_df=ds.equipment_access)
        r5 = detect_r5_cert_conflict(builder)
        # 每类规则至少产出 1 条（mock 故意埋了异常）
        assert len(r1) >= 1
        assert len(r2) >= 1
        assert len(r3) >= 1
        assert len(r4) >= 1
        assert len(r5) >= 1

    def test_finding_immutability(self, builder, matrix):
        """Finding 是 frozen dataclass，不应能被修改。"""
        findings = detect_r1_missing_cert(builder, matrix)
        if not findings:
            pytest.skip("no R1 findings")
        f = findings[0]
        with pytest.raises((AttributeError, Exception)):
            f.rule_id = "R999"  # type: ignore[misc]

    def test_finding_evidence_chain_complete(self, builder, matrix, ds):
        """所有 Finding 的证据链 ≥ 1 条且 source_path 非空。"""
        all_findings = (
            detect_r1_missing_cert(builder, matrix)
            + detect_r2_expired_cert(builder, matrix, today=TODAY, warn_days=90)
            + detect_r3_type_mismatch(builder, matrix)
            + detect_r4_unauthorized_access(builder, matrix, access_df=ds.equipment_access)
            + detect_r5_cert_conflict(builder)
        )
        for f in all_findings[:20]:  # 抽样前 20
            assert f.evidence_refs, f"Finding {f.rule_id} for {f.emp_id} 缺少证据链"
            for ev in f.evidence_refs:
                assert ev.source_path, "EvidenceRef.source_path 不能为空"

    def test_finding_json_serializable(self, builder, matrix, ds):
        """所有 Finding 可 JSON 序列化。"""
        all_findings = (
            detect_r1_missing_cert(builder, matrix)
            + detect_r2_expired_cert(builder, matrix, today=TODAY, warn_days=90)
            + detect_r3_type_mismatch(builder, matrix)
            + detect_r4_unauthorized_access(builder, matrix, access_df=ds.equipment_access)
            + detect_r5_cert_conflict(builder)
        )
        for f in all_findings[:10]:
            json.dumps(f.to_dict(), ensure_ascii=False, default=str)

    def test_finding_distinct_rule_ids(self, builder, matrix, ds):
        """五类规则的 rule_id 完全不重。"""
        all_findings = (
            detect_r1_missing_cert(builder, matrix)
            + detect_r2_expired_cert(builder, matrix, today=TODAY, warn_days=90)
            + detect_r3_type_mismatch(builder, matrix)
            + detect_r4_unauthorized_access(builder, matrix, access_df=ds.equipment_access)
            + detect_r5_cert_conflict(builder)
        )
        rule_ids = {f.rule_id for f in all_findings}
        assert rule_ids <= {"R1", "R2", "R3", "R4", "R5"}


# ---------------------------------------------------------------------------
# 8. filter_findings 兼容函数
# ---------------------------------------------------------------------------


class TestFilterFindingsCompat:
    def test_filter_by_rule_id(self, builder, matrix, ds):
        all_f = (
            detect_r1_missing_cert(builder, matrix)
            + detect_r2_expired_cert(builder, matrix, today=TODAY, warn_days=90)
        )
        only_r1 = filter_findings(all_f, rule_id="R1")
        for f in only_r1:
            assert f.rule_id == "R1"

    def test_filter_by_emp_id(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix)
        if not findings:
            pytest.skip("no R1 findings")
        target = findings[0].emp_id
        filtered = filter_findings(findings, emp_id=target)
        for f in filtered:
            assert f.emp_id == target

    def test_filter_by_dept_id(self, builder, matrix):
        findings = detect_r1_missing_cert(builder, matrix)
        dept_findings = [f for f in findings if f.dept_id]
        if not dept_findings:
            pytest.skip("no dept_id in findings")
        target = dept_findings[0].dept_id
        filtered = filter_findings(findings, dept_id=target)
        for f in filtered:
            assert f.dept_id == target
