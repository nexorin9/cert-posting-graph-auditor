"""证据链追踪器（EvidenceTracker）单元测试（T16）。

测试覆盖：
1. Tracker 默认值与可配置项
2. attach() 正常路径（dict / Series / str / int / None / 自动 snippet）
3. attach() 边界与异常（None finding / 空 source_path / 非法 line_no）
4. attach() line_no=None（聚合场景）允许
5. _resolve_field_path() 路径解析（"a.b[0].c" / 缺字段 / 越界）
6. _format_scalar / _truncate_snippet 行为
7. export_evidence_chain() 文本格式（带/不带 header / 空 evidence）
8. export_all() 写出 JSON（含 evidence_chain 字段 / 父目录自动创建）
9. export_all_text() 写出纯文本
10. 便捷函数 attach() / export_evidence_chain() 与 Tracker 实例等价
11. 真实 mock 数据集全链路（RuleEngine → EvidenceTracker.export_all）
"""
from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path
from typing import List

import pandas as pd
import pytest

from cert_audit.engine.evidence import (
    EvidenceTracker,
    JSON_ENSURE_ASCII,
    JSON_INDENT,
    NO_EVIDENCE_PLACEHOLDER,
    SNIPPET_MAX_CHARS,
    attach as module_attach,
    export_evidence_chain as module_export_evidence_chain,
)
from cert_audit.engine.post_cert_matrix import PostCertMatrix
from cert_audit.graph.builder import GraphBuilder
from cert_audit.loaders.dataset import load_dataset
from cert_audit.rules import (
    EvidenceRef,
    Finding,
    RULE_R1_MISSING,
    RULE_R2_EXPIRED,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
)
from cert_audit.rules.engine import RuleEngine


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def tracker() -> EvidenceTracker:
    return EvidenceTracker()


@pytest.fixture
def sample_finding() -> Finding:
    """最小可用 Finding：1 条 evidence + 完整字段。"""
    ev = EvidenceRef(
        source_path="posts.yaml",
        line_no=2,
        snippet="岗位 P_EMER_NURSE 声明必需证书：FIRST_AID_CERT",
        field_path="posts[2].required_cert_types",
    )
    return Finding(
        rule_id=RULE_R1_MISSING,
        severity=SEVERITY_HIGH,
        emp_id="E0006",
        post_code="P_EMER_NURSE",
        dept_id="D001",
        cert_type="FIRST_AID_CERT",
        message="员工 E0006 在岗 P_EMER_NURSE，缺少该岗位必需证书：FIRST_AID_CERT。",
        evidence_refs=(ev,),
        suggested_action="限期 30 日内补齐证书。",
        missing_certs=("FIRST_AID_CERT",),
    )


@pytest.fixture
def multi_evidence_finding() -> Finding:
    """≥2 条 evidence 的 Finding。"""
    refs = (
        EvidenceRef(
            source_path="posts.yaml",
            line_no=2,
            snippet="岗位 P_EMER_NURSE 声明必需证书：FIRST_AID_CERT",
            field_path="posts[2].required_cert_types",
        ),
        EvidenceRef(
            source_path="employees.yaml",
            line_no=6,
            snippet="员工 E0006（张晨）当前定岗 P_EMER_NURSE",
            field_path="employees[6].post_code",
        ),
    )
    return Finding(
        rule_id=RULE_R1_MISSING,
        severity=SEVERITY_HIGH,
        emp_id="E0006",
        post_code="P_EMER_NURSE",
        dept_id="D001",
        cert_type="FIRST_AID_CERT",
        message="员工 E0006 在岗 P_EMER_NURSE，缺少该岗位必需证书：FIRST_AID_CERT。",
        evidence_refs=refs,
        missing_certs=("FIRST_AID_CERT",),
    )


@pytest.fixture
def empty_evidence_finding() -> Finding:
    """无 evidence_refs 的 Finding（仅供 RuleEngine 内部中转场景使用）。"""
    return Finding(
        rule_id=RULE_R1_MISSING,
        severity=SEVERITY_LOW,
        emp_id="E0001",
        message="空 evidence Finding（仅测试用）",
    )


@pytest.fixture(scope="module")
def ds():
    return load_dataset("data/mock")


@pytest.fixture(scope="module")
def matrix(ds):
    return PostCertMatrix.from_posts(ds.posts, universal_certs={"FIRST_AID_CERT"})


@pytest.fixture(scope="module")
def builder(ds, matrix):
    return GraphBuilder.from_dataset(ds, matrix, today=date(2026, 6, 13))


@pytest.fixture(scope="module")
def engine(ds, matrix, builder):
    return RuleEngine(ds, matrix, builder, today=date(2026, 6, 13))


@pytest.fixture(scope="module")
def real_findings(engine) -> List[Finding]:
    return engine.run_all()


# ---------------------------------------------------------------------------
# 1. Tracker 默认值
# ---------------------------------------------------------------------------


class TestTrackerDefaults:
    def test_default_snippet_max(self, tracker: EvidenceTracker) -> None:
        assert tracker.default_snippet_max == SNIPPET_MAX_CHARS == 120

    def test_prefer_chinese_default_true(self, tracker: EvidenceTracker) -> None:
        assert tracker.prefer_chinese is True

    def test_constants_visibility(self) -> None:
        assert JSON_INDENT == 2
        assert JSON_ENSURE_ASCII is False
        assert NO_EVIDENCE_PLACEHOLDER == "（无证据链）"

    def test_custom_construction(self) -> None:
        t = EvidenceTracker(default_snippet_max=50, prefer_chinese=False)
        assert t.default_snippet_max == 50
        assert t.prefer_chinese is False


# ---------------------------------------------------------------------------
# 2. attach() 正常路径
# ---------------------------------------------------------------------------


class TestAttachNormal:
    def test_attach_with_dict_payload_explicit_snippet(
        self, tracker: EvidenceTracker, sample_finding: Finding
    ) -> None:
        ref = tracker.attach(
            sample_finding,
            source_payload={"name": "张晨", "dept_id": "D001"},
            source_path="employees.yaml",
            line_no=6,
            field_path="name",
            snippet="员工姓名（手工摘要）",
        )
        assert ref.source_path == "employees.yaml"
        assert ref.line_no == 6
        assert ref.field_path == "name"
        assert ref.snippet == "员工姓名（手工摘要）"

    def test_attach_with_dict_payload_auto_snippet(
        self, tracker: EvidenceTracker, sample_finding: Finding
    ) -> None:
        ref = tracker.attach(
            sample_finding,
            source_payload={"name": "张晨", "dept_id": "D001"},
            source_path="employees.yaml",
            line_no=6,
            field_path="name",
        )
        assert ref.snippet == "张晨"  # 自动从 field_path=name 解析

    def test_attach_with_pandas_series(
        self, tracker: EvidenceTracker, sample_finding: Finding
    ) -> None:
        s = pd.Series({"cert_type": "PRACTICE_LICENSE", "status": "expired"})
        ref = tracker.attach(
            sample_finding,
            source_payload=s,
            source_path="certificates.yaml",
            line_no=3,
            field_path="cert_type",
        )
        assert ref.snippet == "PRACTICE_LICENSE"

    def test_attach_with_str_payload(
        self, tracker: EvidenceTracker, sample_finding: Finding
    ) -> None:
        ref = tracker.attach(
            sample_finding,
            source_payload="纯字符串事实摘要",
            source_path="notes.md",
            line_no=1,
        )
        assert ref.snippet == "纯字符串事实摘要"

    def test_attach_with_int_payload(
        self, tracker: EvidenceTracker, sample_finding: Finding
    ) -> None:
        ref = tracker.attach(
            sample_finding, source_payload=42, source_path="meta.yaml", line_no=1
        )
        assert ref.snippet == "42"

    def test_attach_with_none_payload(
        self, tracker: EvidenceTracker, sample_finding: Finding
    ) -> None:
        ref = tracker.attach(
            sample_finding, source_payload=None, source_path="meta.yaml", line_no=1
        )
        assert ref.snippet == ""

    def test_attach_with_datetime_payload(
        self, tracker: EvidenceTracker, sample_finding: Finding
    ) -> None:
        ref = tracker.attach(
            sample_finding,
            source_payload=date(2026, 6, 13),
            source_path="certificates.yaml",
            line_no=1,
            field_path="expire_date",
        )
        assert "2026-06-13" in ref.snippet
        assert "日期" in ref.snippet

    def test_attach_with_list_payload(
        self, tracker: EvidenceTracker, sample_finding: Finding
    ) -> None:
        ref = tracker.attach(
            sample_finding,
            source_payload=["A", "B", "C"],
            source_path="posts.yaml",
            line_no=1,
            field_path="required_cert_types",
        )
        assert "A" in ref.snippet and "B" in ref.snippet and "C" in ref.snippet

    def test_attach_with_nested_dict(
        self, tracker: EvidenceTracker, sample_finding: Finding
    ) -> None:
        ref = tracker.attach(
            sample_finding,
            source_payload={"a": {"b": [{"c": "目标值"}]}},
            source_path="meta.yaml",
            line_no=1,
            field_path="a.b[0].c",
        )
        assert "目标值" in ref.snippet

    def test_attach_aggregate_line_no_none(
        self, tracker: EvidenceTracker, sample_finding: Finding
    ) -> None:
        """聚合场景 line_no=None 允许。"""
        ref = tracker.attach(
            sample_finding,
            source_payload={"summary": "聚合"},
            source_path="audit_summary.yaml",
            line_no=None,
        )
        assert ref.line_no is None

    def test_attach_truncates_long_snippet(
        self, tracker: EvidenceTracker, sample_finding: Finding
    ) -> None:
        long_text = "x" * (SNIPPET_MAX_CHARS + 50)
        ref = tracker.attach(
            sample_finding, source_payload=long_text, source_path="x.yaml", line_no=1
        )
        assert len(ref.snippet) == SNIPPET_MAX_CHARS
        assert ref.snippet.endswith("...")


# ---------------------------------------------------------------------------
# 3. attach() 边界与异常
# ---------------------------------------------------------------------------


class TestAttachErrors:
    def test_none_finding_raises(self, tracker: EvidenceTracker) -> None:
        with pytest.raises(TypeError, match="finding 不能为 None"):
            tracker.attach(None, source_payload={}, source_path="x.yaml", line_no=1)

    def test_empty_source_path_raises(
        self, tracker: EvidenceTracker, sample_finding: Finding
    ) -> None:
        with pytest.raises(ValueError, match="source_path 不能为空"):
            tracker.attach(sample_finding, source_payload={}, source_path="", line_no=1)

    def test_zero_line_no_raises(
        self, tracker: EvidenceTracker, sample_finding: Finding
    ) -> None:
        with pytest.raises(ValueError, match="line_no 必须是正整数"):
            tracker.attach(
                sample_finding, source_payload={}, source_path="x.yaml", line_no=0
            )

    def test_negative_line_no_raises(
        self, tracker: EvidenceTracker, sample_finding: Finding
    ) -> None:
        with pytest.raises(ValueError, match="line_no 必须是正整数"):
            tracker.attach(
                sample_finding, source_payload={}, source_path="x.yaml", line_no=-1
            )

    def test_string_line_no_raises(
        self, tracker: EvidenceTracker, sample_finding: Finding
    ) -> None:
        with pytest.raises(ValueError, match="line_no 必须是正整数"):
            tracker.attach(
                sample_finding,
                source_payload={},
                source_path="x.yaml",
                line_no="1",  # type: ignore[arg-type]
            )

    def test_attach_does_not_modify_finding(
        self, tracker: EvidenceTracker, sample_finding: Finding
    ) -> None:
        original_count = len(sample_finding.evidence_refs)
        tracker.attach(
            sample_finding,
            source_payload={"k": "v"},
            source_path="x.yaml",
            line_no=1,
        )
        # frozen Finding，未被修改
        assert len(sample_finding.evidence_refs) == original_count


# ---------------------------------------------------------------------------
# 4. 路径解析
# ---------------------------------------------------------------------------


class TestFieldPathResolution:
    def test_simple_key(self, tracker: EvidenceTracker) -> None:
        v = tracker._resolve_field_path({"a": 1}, "a")
        assert v == 1

    def test_nested_keys(self, tracker: EvidenceTracker) -> None:
        v = tracker._resolve_field_path({"a": {"b": {"c": "deep"}}}, "a.b.c")
        assert v == "deep"

    def test_indexed_access(self, tracker: EvidenceTracker) -> None:
        v = tracker._resolve_field_path({"a": [10, 20, 30]}, "a[1]")
        assert v == 20

    def test_missing_key(self, tracker: EvidenceTracker) -> None:
        v = tracker._resolve_field_path({"a": 1}, "b")
        assert v is None

    def test_index_out_of_range(self, tracker: EvidenceTracker) -> None:
        v = tracker._resolve_field_path({"a": [1, 2]}, "a[5]")
        assert v is None

    def test_empty_path(self, tracker: EvidenceTracker) -> None:
        v = tracker._resolve_field_path({"a": 1}, "")
        assert v is None

    def test_navigate_through_non_mapping(
        self, tracker: EvidenceTracker
    ) -> None:
        v = tracker._resolve_field_path({"a": 5}, "a.b")
        assert v is None  # 5 不是 Mapping


# ---------------------------------------------------------------------------
# 5. snippet 辅助
# ---------------------------------------------------------------------------


class TestSnippetHelpers:
    def test_truncate_under_limit(self, tracker: EvidenceTracker) -> None:
        assert tracker._truncate_snippet("短文本") == "短文本"

    def test_truncate_at_limit(self, tracker: EvidenceTracker) -> None:
        text = "a" * SNIPPET_MAX_CHARS
        out = tracker._truncate_snippet(text)
        assert out == text

    def test_truncate_over_limit(self, tracker: EvidenceTracker) -> None:
        text = "a" * (SNIPPET_MAX_CHARS + 10)
        out = tracker._truncate_snippet(text)
        assert len(out) == SNIPPET_MAX_CHARS
        assert out.endswith("...")

    def test_truncate_empty(self, tracker: EvidenceTracker) -> None:
        assert tracker._truncate_snippet("") == ""

    def test_truncate_whitespace_stripped(self, tracker: EvidenceTracker) -> None:
        assert tracker._truncate_snippet("  hello  ") == "hello"

    def test_format_scalar_none(self, tracker: EvidenceTracker) -> None:
        assert tracker._format_scalar(None) == "空"

    def test_format_scalar_float(self, tracker: EvidenceTracker) -> None:
        assert tracker._format_scalar(3.14) == "3.14"

    def test_format_scalar_str_strip(self, tracker: EvidenceTracker) -> None:
        assert tracker._format_scalar("  hello  ") == "hello"


# ---------------------------------------------------------------------------
# 6. export_evidence_chain 文本格式
# ---------------------------------------------------------------------------


class TestExportEvidenceChain:
    def test_basic_single_evidence(
        self, tracker: EvidenceTracker, sample_finding: Finding
    ) -> None:
        text = tracker.export_evidence_chain(sample_finding)
        assert text.startswith("[R1]")
        assert "员工 E0006" in text
        assert "证据链（共 1 条）" in text
        assert "#1 posts.yaml:2" in text
        assert "岗位 P_EMER_NURSE 声明必需证书" in text

    def test_multi_evidence(
        self, tracker: EvidenceTracker, multi_evidence_finding: Finding
    ) -> None:
        text = tracker.export_evidence_chain(multi_evidence_finding)
        assert "证据链（共 2 条）" in text
        assert "#1 posts.yaml:2" in text
        assert "#2 employees.yaml:6" in text
        assert "posts[2].required_cert_types" in text
        assert "employees[6].post_code" in text

    def test_no_header(
        self, tracker: EvidenceTracker, multi_evidence_finding: Finding
    ) -> None:
        text = tracker.export_evidence_chain(
            multi_evidence_finding, include_header=False
        )
        assert not text.startswith("[R1]")
        # 没有 "证据链（共 N 条）" 副标题
        assert "证据链（共" not in text
        # 但 evidence 仍然输出
        assert "#1 posts.yaml:2" in text

    def test_empty_evidence_placeholder(
        self, tracker: EvidenceTracker, empty_evidence_finding: Finding
    ) -> None:
        text = tracker.export_evidence_chain(empty_evidence_finding)
        assert NO_EVIDENCE_PLACEHOLDER in text
        assert "（无证据链）" in text

    def test_aggregate_line_no_renders_zh(
        self, tracker: EvidenceTracker
    ) -> None:
        f = Finding(
            rule_id=RULE_R2_EXPIRED,
            severity=SEVERITY_MEDIUM,
            emp_id="E0001",
            cert_id="C00001",
            message="聚合场景 evidence 测试",
            evidence_refs=(
                EvidenceRef(
                    source_path="certificates.yaml",
                    line_no=None,
                    snippet="聚合摘要：3 条过期记录",
                    field_path="aggregate",
                ),
            ),
        )
        text = tracker.export_evidence_chain(f)
        assert "（聚合）" in text
        assert "聚合摘要：3 条过期记录" in text

    def test_custom_bullet(self, tracker: EvidenceTracker, sample_finding: Finding) -> None:
        text = tracker.export_evidence_chain(sample_finding, bullet=" * ")
        assert " * #1 posts.yaml:2" in text

    def test_no_trailing_newline(self, tracker: EvidenceTracker, sample_finding: Finding) -> None:
        text = tracker.export_evidence_chain(sample_finding)
        assert not text.endswith("\n")


# ---------------------------------------------------------------------------
# 7. export_all / export_all_text
# ---------------------------------------------------------------------------


class TestExportAll:
    def test_export_all_writes_json(
        self, tracker: EvidenceTracker, tmp_path: Path
    ) -> None:
        out = EvidenceTracker.export_all([], tmp_path / "chain.json")
        assert out.exists()
        data = json.loads(out.read_text(encoding="utf-8"))
        assert data["version"] == "1.0"
        assert data["finding_count"] == 0
        assert data["findings"] == []

    def test_export_all_creates_parent_dir(
        self, tracker: EvidenceTracker, tmp_path: Path
    ) -> None:
        out = EvidenceTracker.export_all([], tmp_path / "deep" / "sub" / "chain.json")
        assert out.exists()
        assert out.is_file()

    def test_export_all_uses_evidence_chain_field_name(
        self, tracker: EvidenceTracker, tmp_path: Path, sample_finding: Finding
    ) -> None:
        out = EvidenceTracker.export_all([sample_finding], tmp_path / "chain.json")
        data = json.loads(out.read_text(encoding="utf-8"))
        f = data["findings"][0]
        assert "evidence_chain" in f
        assert "evidence_refs" not in f  # 字段已重命名
        assert len(f["evidence_chain"]) == 1
        assert f["evidence_chain"][0]["source_path"] == "posts.yaml"
        assert f["evidence_chain"][0]["line_no"] == 2

    def test_export_all_preserves_extra(
        self, tracker: EvidenceTracker, tmp_path: Path
    ) -> None:
        f = Finding(
            rule_id=RULE_R2_EXPIRED,
            severity=SEVERITY_HIGH,
            emp_id="E0001",
            cert_id="C00001",
            message="过期 25 天",
            evidence_refs=(EvidenceRef(source_path="certificates.yaml", line_no=1, snippet="x"),),
            extra={"cert_status": "expired", "days_to_expiry": -25},
        )
        out = EvidenceTracker.export_all([f], tmp_path / "chain.json")
        data = json.loads(out.read_text(encoding="utf-8"))
        assert data["findings"][0]["extra"]["days_to_expiry"] == -25

    def test_export_all_ensure_ascii_false(
        self, tracker: EvidenceTracker, tmp_path: Path
    ) -> None:
        f = Finding(
            rule_id=RULE_R1_MISSING,
            severity=SEVERITY_HIGH,
            message="员工 E0006 中文消息",
            evidence_refs=(
                EvidenceRef(
                    source_path="posts.yaml",
                    line_no=1,
                    snippet="中文摘要：岗位必需证书 FIRST_AID_CERT",
                ),
            ),
        )
        out = EvidenceTracker.export_all([f], tmp_path / "chain.json")
        raw = out.read_text(encoding="utf-8")
        # 中文字符应原样保留（ensure_ascii=False），不应该是 \uXXXX 转义
        assert "员工 E0006" in raw
        assert "中文摘要" in raw

    def test_export_all_accepts_str_path(
        self, tracker: EvidenceTracker, tmp_path: Path, sample_finding: Finding
    ) -> None:
        out = EvidenceTracker.export_all([sample_finding], str(tmp_path / "chain.json"))
        assert out.exists()

    def test_export_all_text_writes_human_readable(
        self, tracker: EvidenceTracker, tmp_path: Path, multi_evidence_finding: Finding
    ) -> None:
        out = EvidenceTracker.export_all_text(
            [multi_evidence_finding, multi_evidence_finding], tmp_path / "chain.txt"
        )
        assert out.exists()
        text = out.read_text(encoding="utf-8")
        # 两条 Finding 用空行分隔
        assert text.count("[R1]") == 2
        assert "\n\n" in text
        assert "证据链（共 2 条）" in text


# ---------------------------------------------------------------------------
# 8. 便捷函数
# ---------------------------------------------------------------------------


class TestModuleLevelFunctions:
    def test_module_attach_equivalent(
        self, sample_finding: Finding
    ) -> None:
        ref_default = EvidenceTracker().attach(
            sample_finding,
            source_payload={"k": "v"},
            source_path="x.yaml",
            line_no=1,
            field_path="k",
        )
        ref_module = module_attach(
            sample_finding,
            source_payload={"k": "v"},
            source_path="x.yaml",
            line_no=1,
            field_path="k",
        )
        assert ref_default == ref_module

    def test_module_export_evidence_chain_equivalent(
        self, sample_finding: Finding
    ) -> None:
        text_default = EvidenceTracker().export_evidence_chain(sample_finding)
        text_module = module_export_evidence_chain(sample_finding)
        assert text_default == text_module


# ---------------------------------------------------------------------------
# 9. 真实 mock 数据集全链路
# ---------------------------------------------------------------------------


class TestRealDatasetIntegration:
    def test_attach_to_real_finding(
        self, real_findings: List[Finding]
    ) -> None:
        assert len(real_findings) > 0
        f = real_findings[0]
        t = EvidenceTracker()
        # 真实 Finding 至少 1 条 evidence（spec 要求）
        assert len(f.evidence_refs) >= 1
        # attach 一条额外的"备注"证据
        ref = t.attach(
            f,
            source_payload={"note": "本次飞检前自查备注"},
            source_path="audit_notes.yaml",
            line_no=1,
            field_path="note",
        )
        assert ref.snippet == "本次飞检前自查备注"
        # frozen Finding 未被修改
        assert ref not in f.evidence_refs

    def test_export_chain_for_real_finding(
        self, real_findings: List[Finding]
    ) -> None:
        f = real_findings[0]
        text = EvidenceTracker().export_evidence_chain(f)
        assert f"[{f.rule_id}]" in text
        assert "证据链" in text
        assert f.message[:30] in text  # 标题行

    def test_export_all_findings_to_json(
        self, real_findings: List[Finding], tmp_path: Path
    ) -> None:
        out = EvidenceTracker.export_all(real_findings, tmp_path / "real.json")
        data = json.loads(out.read_text(encoding="utf-8"))
        assert data["version"] == "1.0"
        assert data["finding_count"] == len(real_findings)
        # 所有 finding 都有 evidence_chain
        for f_dict in data["findings"]:
            assert "evidence_chain" in f_dict
            assert isinstance(f_dict["evidence_chain"], list)
        # 至少 5 个 rule_id 都出现（R1-R5 都触发了）
        rule_ids = {f["rule_id"] for f in data["findings"]}
        assert rule_ids >= {"R1", "R2", "R3", "R4", "R5"}

    def test_export_all_findings_text(
        self, real_findings: List[Finding], tmp_path: Path
    ) -> None:
        out = EvidenceTracker.export_all_text(
            real_findings, tmp_path / "real.txt"
        )
        text = out.read_text(encoding="utf-8")
        assert text.count("[R1]") >= 1
        assert text.count("[R2]") >= 1
        assert text.count("[R3]") >= 1
        assert text.count("[R4]") >= 1
        assert text.count("[R5]") >= 1


# ---------------------------------------------------------------------------
# 10. 单测无 pandas / networkx 时不崩（导入期容错）
# ---------------------------------------------------------------------------


class TestImportRobustness:
    def test_pandas_alias_available(self) -> None:
        # 内部 pd_Timestamp 别名在 ImportError 时退化为 datetime，
        # 但 requirements.txt 中 pandas 必有，所以正常情况是 pd.Timestamp
        from cert_audit.engine.evidence import pd_Timestamp
        # pd.Timestamp 与 datetime.datetime 都是合法可调用对象
        import datetime as _dt

        assert pd_Timestamp is _dt.datetime or hasattr(pd_Timestamp, "today")
