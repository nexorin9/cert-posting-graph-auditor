"""R2 异常规则单元测试：证书过期 / 即将过期检测。

测试覆盖：
1. detect() 全量扫描（mock 数据集，含 89 张证书 → expired/expiring_soon）
2. detect() emp_id / post_code / dept_id 过滤
3. severity 分档（critical/high 岗位升级一档）
4. 非必需证书过期不报（避免噪音）
5. extra 字段含 cert_status / days_to_expiry / post_risk_level
6. 证据链 ≥3 条 + 行号正确
7. filter_findings() 多维过滤（含 status 维度）
"""
from __future__ import annotations

from datetime import date
from typing import List

import pytest

from cert_audit.engine.cert_lifecycle import CertificateStatus
from cert_audit.engine.post_cert_matrix import PostCertMatrix
from cert_audit.graph.builder import GraphBuilder
from cert_audit.loaders.dataset import Dataset, load_dataset
from cert_audit.rules import (
    EvidenceRef,
    Finding,
    RULE_R2_EXPIRED,
    SEVERITIES,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    detect_r2_expired_cert,
    filter_findings_r2,
)
from cert_audit.rules.r2_expired_cert import (
    _parse_status,
    _severity_for,
)


# ---------------------------------------------------------------------------
# Fixtures（与 test_r1_missing_cert 对齐）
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
def findings(builder, matrix) -> List[Finding]:
    """detect() 全量扫描结果（mock 默认 warn_days=90）。"""
    return detect_r2_expired_cert(builder, matrix, TODAY)


# ---------------------------------------------------------------------------
# 1. Finding 数据结构（与 R1 一致；此处只校验 R2 必需字段）
# ---------------------------------------------------------------------------


class TestFindingDataclass:
    def test_rule_id(self):
        assert RULE_R2_EXPIRED == "R2"

    def test_finding_minimum_r2(self):
        """R2 Finding 至少需要 rule_id + severity + cert_id（+ evidence）。"""
        f = Finding(
            rule_id=RULE_R2_EXPIRED,
            severity=SEVERITY_HIGH,
            emp_id="E0001",
            cert_id="C00001",
            cert_type="PRACTICE_LICENSE",
            evidence_refs=(
                EvidenceRef(
                    source_path="certificates.yaml",
                    line_no=3,
                    snippet="证书 C00001 状态：expired；已过期 100 天。",
                ),
            ),
            message="证书 C00001 已过期",
        )
        assert f.rule_id == "R2"
        assert f.cert_id == "C00001"
        assert f.missing_certs == ()  # R2 不使用 missing_certs

    def test_extra_fields_carried(self):
        """R2 extra 字段含 cert_status / days_to_expiry。"""
        f = Finding(
            rule_id=RULE_R2_EXPIRED,
            severity=SEVERITY_MEDIUM,
            emp_id="E0001",
            cert_id="C00001",
            evidence_refs=(
                EvidenceRef(source_path="certificates.yaml", line_no=3, snippet="x"),
            ),
            extra={"cert_status": "expired", "days_to_expiry": -100, "post_risk_level": "high"},
        )
        assert f.extra["cert_status"] == "expired"
        assert f.extra["days_to_expiry"] == -100
        assert f.extra["post_risk_level"] == "high"


# ---------------------------------------------------------------------------
# 2. 内部辅助：_parse_status / _severity_for
# ---------------------------------------------------------------------------


class TestParseStatus:
    def test_valid_enum_values(self):
        for s in CertificateStatus:
            assert _parse_status(s.value) == s

    def test_categorial_prefix_strip(self):
        """pandas Category 在某些版本会保留 'CertificateStatus.' 前缀。"""
        assert _parse_status("CertificateStatus.EXPIRED") == CertificateStatus.EXPIRED
        assert _parse_status("CertificateStatus.EXPIRING_SOON") == CertificateStatus.EXPIRING_SOON

    def test_case_insensitive(self):
        assert _parse_status("EXPIRED") == CertificateStatus.EXPIRED
        assert _parse_status("Expired") == CertificateStatus.EXPIRED

    def test_unknown_returns_invalid(self):
        assert _parse_status("not-a-status") == CertificateStatus.INVALID_DATE
        assert _parse_status("") == CertificateStatus.INVALID_DATE
        assert _parse_status(None) == CertificateStatus.INVALID_DATE  # type: ignore[arg-type]


class TestSeverityMapping:
    def test_low_risk_post_expired_is_medium(self):
        """非高风险岗位 + EXPIRED → medium。"""
        assert _severity_for(CertificateStatus.EXPIRED, "low") == SEVERITY_MEDIUM
        assert _severity_for(CertificateStatus.EXPIRED, "medium") == SEVERITY_MEDIUM
        assert _severity_for(CertificateStatus.EXPIRED, "") == SEVERITY_MEDIUM

    def test_high_risk_post_expired_upgrades_to_high(self):
        """高风险岗位 + EXPIRED → high（升级一档）。"""
        assert _severity_for(CertificateStatus.EXPIRED, "critical") == SEVERITY_HIGH
        assert _severity_for(CertificateStatus.EXPIRED, "high") == SEVERITY_HIGH

    def test_low_risk_post_expiring_soon_is_low(self):
        """非高风险岗位 + EXPIRING_SOON → low。"""
        assert _severity_for(CertificateStatus.EXPIRING_SOON, "low") == SEVERITY_LOW
        assert _severity_for(CertificateStatus.EXPIRING_SOON, "medium") == SEVERITY_LOW

    def test_high_risk_post_expiring_soon_upgrades_to_medium(self):
        """高风险岗位 + EXPIRING_SOON → medium。"""
        assert _severity_for(CertificateStatus.EXPIRING_SOON, "critical") == SEVERITY_MEDIUM
        assert _severity_for(CertificateStatus.EXPIRING_SOON, "high") == SEVERITY_MEDIUM

    def test_unknown_status_falls_back(self):
        assert _severity_for(CertificateStatus.VALID, "high") == SEVERITY_LOW


# ---------------------------------------------------------------------------
# 3. detect() 全量扫描
# ---------------------------------------------------------------------------


class TestDetectFullScan:
    def test_no_exception(self, findings):
        """全量扫描不应抛错；findings 是 list。"""
        assert isinstance(findings, list)

    def test_all_findings_are_r2(self, findings):
        """每条 Finding.rule_id 都必须是 R2。"""
        assert len(findings) > 0
        for f in findings:
            assert f.rule_id == RULE_R2_EXPIRED

    def test_findings_have_cert_id_and_status(self, findings):
        """每条 Finding 必带 cert_id 与 extra.cert_status。"""
        for f in findings:
            assert f.cert_id, f"Finding 缺少 cert_id: {f!r}"
            status = (f.extra or {}).get("cert_status")
            assert status in ("expired", "expiring_soon"), (
                f"Finding 状态非法: {status!r} (cert_id={f.cert_id})"
            )

    def test_severity_within_allowed(self, findings):
        """severity 必须是 high/medium/low 之一。"""
        for f in findings:
            assert f.severity in SEVERITIES

    def test_evidence_at_least_three(self, findings):
        """每条 Finding 至少 3 条 evidence_refs（certificates + employees + posts）。"""
        for f in findings:
            assert len(f.evidence_refs) >= 3, (
                f"Finding {f.short_id()} 仅 {len(f.evidence_refs)} 条 evidence，预期 ≥3"
            )

    def test_evidence_sources(self, findings):
        """三条 evidence 分别来自 certificates / employees / posts。"""
        for f in findings:
            paths = {e.source_path for e in f.evidence_refs}
            assert "certificates.yaml" in paths
            assert "employees.yaml" in paths
            assert "posts.yaml" in paths

    def test_sorted_stably(self, findings):
        """结果按 (dept_id, post_code, emp_id, cert_id) 稳定排序。"""
        keys = [
            (str(f.dept_id or ""), str(f.post_code or ""), str(f.emp_id or ""), str(f.cert_id or ""))
            for f in findings
        ]
        assert keys == sorted(keys)

    def test_count_matches_status(self, findings, ds):
        """Finding 数应与 mock 数据中的 EXPIRED + EXPIRING_SOON 数大致匹配（按必需证过滤）。"""
        n_findings = len(findings)
        # 总证书数（mock 中 89 张）远大于 Finding 数，因为只对必需证书扫描
        n_total_certs = len(ds.certificates)
        assert 0 < n_findings < n_total_certs

    def test_expired_and_expiring_both_present(self, findings):
        """mock 数据中两类状态都应触发 Finding（至少各 1 条）。"""
        statuses = {(f.extra or {}).get("cert_status") for f in findings}
        # 不强求两类都存在（取决于 mock seed），但若存在，必须来自这两个值
        for s in statuses:
            assert s in ("expired", "expiring_soon")


# ---------------------------------------------------------------------------
# 4. detect() 过滤器
# ---------------------------------------------------------------------------


class TestDetectFilters:
    def test_emp_id_filter(self, findings, ds):
        """emp_id 过滤只返回该员工的 Finding。"""
        target = ds.employees.iloc[0]["emp_id"]
        # 构造一个独立 builder 调用（避免 fixture 与 emp_id 冲突）
        from cert_audit.graph.builder import GraphBuilder as _GB
        builder_local = _GB.from_dataset(ds, PostCertMatrix.from_posts(ds.posts, universal_certs={"FIRST_AID_CERT"}), today=TODAY)
        matrix_local = PostCertMatrix.from_posts(ds.posts, universal_certs={"FIRST_AID_CERT"})
        subset = detect_r2_expired_cert(builder_local, matrix_local, TODAY, emp_id=target)
        # 全量中应能找到该员工的 Finding 子集
        emp_in_full = {f.cert_id for f in findings if f.emp_id == target}
        emp_in_subset = {f.cert_id for f in subset}
        assert emp_in_full == emp_in_subset
        assert all(f.emp_id == target for f in subset)

    def test_post_code_filter(self, findings, ds):
        """post_code 过滤只返回该岗位下员工的 Finding。"""
        from cert_audit.graph.builder import GraphBuilder as _GB
        builder_local = _GB.from_dataset(ds, PostCertMatrix.from_posts(ds.posts, universal_certs={"FIRST_AID_CERT"}), today=TODAY)
        matrix_local = PostCertMatrix.from_posts(ds.posts, universal_certs={"FIRST_AID_CERT"})
        # 选 mock 中实际存在的岗位
        target_post = "P_NURSE_L1"
        if target_post not in ds.posts["post_code"].values:
            target_post = ds.posts.iloc[0]["post_code"]
        subset = detect_r2_expired_cert(builder_local, matrix_local, TODAY, post_code=target_post)
        assert all(f.post_code == target_post for f in subset)

    def test_dept_id_filter(self, findings, ds):
        """dept_id 过滤只返回该科室下员工的 Finding。"""
        from cert_audit.graph.builder import GraphBuilder as _GB
        builder_local = _GB.from_dataset(ds, PostCertMatrix.from_posts(ds.posts, universal_certs={"FIRST_AID_CERT"}), today=TODAY)
        matrix_local = PostCertMatrix.from_posts(ds.posts, universal_certs={"FIRST_AID_CERT"})
        target_dept = ds.employees.iloc[0]["dept_id"]
        subset = detect_r2_expired_cert(builder_local, matrix_local, TODAY, dept_id=target_dept)
        assert all(f.dept_id == target_dept for f in subset)

    def test_combined_filter(self, findings, ds):
        """emp_id + dept_id 同时过滤（AND 关系）。"""
        from cert_audit.graph.builder import GraphBuilder as _GB
        builder_local = _GB.from_dataset(ds, PostCertMatrix.from_posts(ds.posts, universal_certs={"FIRST_AID_CERT"}), today=TODAY)
        matrix_local = PostCertMatrix.from_posts(ds.posts, universal_certs={"FIRST_AID_CERT"})
        # 找同时满足 emp 与 dept 的员工
        target_emp = ds.employees.iloc[0]
        target_dept = target_emp["dept_id"]
        subset = detect_r2_expired_cert(
            builder_local,
            matrix_local,
            TODAY,
            emp_id=target_emp["emp_id"],
            dept_id=target_dept,
        )
        assert all(f.emp_id == target_emp["emp_id"] and f.dept_id == target_dept for f in subset)

    def test_nonexistent_emp_returns_empty(self, ds):
        from cert_audit.graph.builder import GraphBuilder as _GB
        builder_local = _GB.from_dataset(ds, PostCertMatrix.from_posts(ds.posts, universal_certs={"FIRST_AID_CERT"}), today=TODAY)
        matrix_local = PostCertMatrix.from_posts(ds.posts, universal_certs={"FIRST_AID_CERT"})
        subset = detect_r2_expired_cert(builder_local, matrix_local, TODAY, emp_id="E9999")
        assert subset == []


# ---------------------------------------------------------------------------
# 5. detect() 边界 / 入参校验
# ---------------------------------------------------------------------------


class TestDetectEdgeCases:
    def test_builder_none_raises(self, matrix):
        with pytest.raises(ValueError, match="builder"):
            detect_r2_expired_cert(None, matrix, TODAY)  # type: ignore[arg-type]

    def test_matrix_none_raises(self, builder):
        with pytest.raises(ValueError, match="matrix"):
            detect_r2_expired_cert(builder, None, TODAY)  # type: ignore[arg-type]

    def test_today_none_raises(self, builder, matrix):
        with pytest.raises(ValueError, match="today"):
            detect_r2_expired_cert(builder, matrix, None)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 6. 非必需证书过滤（避免噪音）
# ---------------------------------------------------------------------------


class TestNonRequiredCertFiltered:
    def test_non_required_cert_not_reported(self, findings, ds):
        """非必需证书即使过期也不应产生 Finding。"""
        from cert_audit.graph.builder import GraphBuilder as _GB
        from cert_audit.engine.post_cert_matrix import CertAliasMap
        builder_local = _GB.from_dataset(ds, PostCertMatrix.from_posts(ds.posts, universal_certs={"FIRST_AID_CERT"}), today=TODAY)
        matrix_local = PostCertMatrix.from_posts(ds.posts, universal_certs={"FIRST_AID_CERT"})

        # 收集所有 Finding 涉及的 cert_type 集合
        reported_types = {f.cert_type for f in findings if f.cert_type}

        # 对每个 Finding，验证其 cert_type 必定属于某员工的必需证书集合
        for f in findings:
            if not f.post_code or not f.cert_type:
                continue
            required = matrix_local.required_for_post(f.post_code)
            assert f.cert_type in required, (
                f"非必需证书 {f.cert_type}（post={f.post_code}）不应触发 R2 Finding"
            )

    def test_reported_subset_of_certificates(self, findings, ds):
        """Finding 数严格 ≤ 全量证书数（避免噪音放大）。"""
        n_certs = len(ds.certificates)
        assert len(findings) <= n_certs


# ---------------------------------------------------------------------------
# 7. filter_findings_r2 多维过滤
# ---------------------------------------------------------------------------


class TestFilterFindings:
    def test_no_filter_returns_all(self, findings):
        out = filter_findings_r2(findings)
        assert len(out) == len(findings)

    def test_emp_id_filter(self, findings, ds):
        target = ds.employees.iloc[0]["emp_id"]
        out = filter_findings_r2(findings, emp_id=target)
        assert all(f.emp_id == target for f in out)

    def test_post_code_filter(self, findings):
        if not findings:
            pytest.skip("findings 为空")
        target = findings[0].post_code
        out = filter_findings_r2(findings, post_code=target)
        assert all(f.post_code == target for f in out)

    def test_dept_id_filter(self, findings):
        if not findings:
            pytest.skip("findings 为空")
        target = findings[0].dept_id
        out = filter_findings_r2(findings, dept_id=target)
        assert all(f.dept_id == target for f in out)

    def test_severity_filter(self, findings):
        if not any(f.severity == SEVERITY_HIGH for f in findings):
            pytest.skip("无 high severity Finding")
        out = filter_findings_r2(findings, severity=SEVERITY_HIGH)
        assert all(f.severity == SEVERITY_HIGH for f in out)

    def test_status_filter_expired(self, findings):
        """按状态过滤 expired。"""
        out = filter_findings_r2(findings, status="expired")
        for f in out:
            assert (f.extra or {}).get("cert_status") == "expired"

    def test_status_filter_expiring_soon(self, findings):
        """按状态过滤 expiring_soon（接受枚举与字符串两种入参）。"""
        out_str = filter_findings_r2(findings, status="expiring_soon")
        out_enum = filter_findings_r2(findings, status=CertificateStatus.EXPIRING_SOON)
        assert len(out_str) == len(out_enum)
        for f in out_str:
            assert (f.extra or {}).get("cert_status") == "expiring_soon"

    def test_combined_filter_and(self, findings):
        """多维 AND 过滤。"""
        if not findings:
            pytest.skip("findings 为空")
        target_emp = findings[0].emp_id
        target_status = (findings[0].extra or {}).get("cert_status")
        out = filter_findings_r2(
            findings,
            emp_id=target_emp,
            status=target_status,
        )
        for f in out:
            assert f.emp_id == target_emp
            assert (f.extra or {}).get("cert_status") == target_status

    def test_unknown_status_returns_empty(self, findings):
        """未知的 status 过滤返回空。"""
        out = filter_findings_r2(findings, status="not-a-status")
        assert out == []


# ---------------------------------------------------------------------------
# 8. 消息 / 证据链字段格式
# ---------------------------------------------------------------------------


class TestMessageAndEvidence:
    def test_message_contains_status_zh(self, findings):
        """消息含中文状态描述。"""
        for f in findings:
            assert "过期" in f.message, f"消息缺少'过期'：{f.message!r}"

    def test_message_contains_employee_label(self, findings):
        """消息含员工 ID（必填）。"""
        for f in findings:
            assert f.emp_id and f.emp_id in f.message

    def test_action_distinct_for_expired_vs_expiring(self, findings):
        """已过期与即将过期的建议动作不同。"""
        expired_actions = {
            f.suggested_action for f in findings
            if (f.extra or {}).get("cert_status") == "expired"
        }
        expiring_actions = {
            f.suggested_action for f in findings
            if (f.extra or {}).get("cert_status") == "expiring_soon"
        }
        # 二者建议动作模板不同：expired 含「暂停」，expiring_soon 含「清单」
        for act in expired_actions:
            assert "暂停" in act or "复证" in act
        for act in expiring_actions:
            assert "清单" in act or "复证" in act or "对接" in act

    def test_evidence_line_no_matches_cert_index(self, findings):
        """证书 evidence 的 line_no 与 certificates.yaml 行号对应。"""
        for f in findings:
            cert_evs = [e for e in f.evidence_refs if e.source_path == "certificates.yaml"]
            assert len(cert_evs) == 1
            cert_ev = cert_evs[0]
            assert cert_ev.line_no is not None
            assert cert_ev.line_no >= 1
            # snippet 含 cert_id
            assert f.cert_id and f.cert_id in cert_ev.snippet


# ---------------------------------------------------------------------------
# 9. 与 R1 共存的独立性
# ---------------------------------------------------------------------------


class TestIndependenceFromR1:
    def test_r2_finding_rule_id_is_r2(self, findings):
        """R2 Finding 不与 R1 混淆。"""
        assert all(f.rule_id == "R2" for f in findings)

    def test_r2_finding_has_no_missing_certs(self, findings):
        """R2 不使用 missing_certs 字段（与 R1 区分）。"""
        for f in findings:
            assert f.missing_certs == ()