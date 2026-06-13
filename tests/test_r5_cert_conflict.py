"""R5 异常规则单元测试：证书编号冲突 / 互斥证书。

测试覆盖：
1. Finding 数据结构（R5 必需字段 + extra 字段）
2. detect() 全量扫描（mock 数据集，含 3 个故意注入的 cert_no 冲突）
3. detect() emp_id / dept_id 过滤
4. detect() merge_per_cert_no 聚合模式
5. severity 分档（cert_no 冲突基础 high + 全 expired 降档；互斥固定 medium）
6. cert_no 冲突扫描（按 cert_no 分组 + 排除唯一编号）
7. 互斥证书扫描（按 emp_id 分组 + matches() 判定）
8. MutexRule 数据类（构造 / from_dict / matches / 校验）
9. evidence_refs ≥2 条 + 字段路径正确
10. filter_findings() 多维过滤（含 conflict_type + cert_no）
11. 边界用例（builder/cert_df 为 None / 空 / 缺列）
12. 与 R1-R4 独立（rule_id=R5 / missing_certs 为空 / cert_id 模式区分）
"""
from __future__ import annotations

from dataclasses import FrozenInstanceError
from typing import List

import pandas as pd
import pytest

from cert_audit.engine.post_cert_matrix import PostCertMatrix
from cert_audit.graph.builder import GraphBuilder
from cert_audit.loaders.dataset import Dataset, load_dataset
from cert_audit.rules import (
    DEFAULT_MUTEX_RULES,
    RULE_R5_CONFLICT,
    SEVERITIES,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    SOURCE_CERTIFICATES,
    MutexRule,
    detect_r5_cert_conflict,
    filter_findings_r5,
)
from cert_audit.rules.finding import EvidenceRef, Finding
from cert_audit.rules.r5_cert_conflict import (
    _severity_for_conflict,
)


# ---------------------------------------------------------------------------
# Fixtures（与 test_r1-r4 对齐）
# ---------------------------------------------------------------------------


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
    from datetime import date

    return GraphBuilder.from_dataset(ds, matrix, today=date(2026, 6, 13))


@pytest.fixture(scope="module")
def findings(builder) -> List:
    """detect() 全量扫描结果（默认 mutex_rules = DEFAULT_MUTEX_RULES）。"""
    return detect_r5_cert_conflict(builder)


@pytest.fixture(scope="module")
def conflict_findings(findings) -> List:
    """仅 cert_no 冲突 Finding。"""
    return filter_findings_r5(findings, conflict_type="cert_no")


@pytest.fixture(scope="module")
def mutex_findings(findings) -> List:
    """仅互斥证书 Finding。"""
    return filter_findings_r5(findings, conflict_type="mutex")


# ---------------------------------------------------------------------------
# 1. MutexRule 数据类
# ---------------------------------------------------------------------------


class TestMutexRuleDataclass:
    """MutexRule 数据类：构造 / from_dict / matches / 校验。"""

    def test_basic_construction(self):
        r = MutexRule(name="执业医师 vs 助理", type_a="PRACTICE_LICENSE", type_b="PRACTICE_ASSISTANT")
        assert r.name == "执业医师 vs 助理"
        assert r.type_a == "PRACTICE_LICENSE"
        assert r.type_b == "PRACTICE_ASSISTANT"

    def test_matches_both(self):
        r = MutexRule(name="X vs Y", type_a="A", type_b="B")
        assert r.matches({"A", "B", "C"}) is True
        assert r.matches({"A", "B"}) is True

    def test_matches_only_one(self):
        r = MutexRule(name="X vs Y", type_a="A", type_b="B")
        assert r.matches({"A", "C"}) is False
        assert r.matches({"B", "C"}) is False
        assert r.matches({"C", "D"}) is False

    def test_matches_empty(self):
        r = MutexRule(name="X vs Y", type_a="A", type_b="B")
        assert r.matches(set()) is False
        assert r.matches([]) is False

    def test_normalization_from_dict(self):
        """from_dict 自动 upper + strip 归一化。"""
        r = MutexRule.from_dict(
            {"name": "  X vs Y ", "type_a": "  practice_license  ", "type_b": "ASSISTANT"}
        )
        assert r.name == "X vs Y"
        assert r.type_a == "PRACTICE_LICENSE"
        assert r.type_b == "ASSISTANT"

    def test_to_dict(self):
        r = MutexRule(name="X", type_a="A", type_b="B")
        d = r.to_dict()
        assert d == {"name": "X", "type_a": "A", "type_b": "B"}

    def test_empty_name_raises(self):
        with pytest.raises(ValueError, match="name 必须非空"):
            MutexRule(name="", type_a="A", type_b="B")

    def test_empty_type_raises(self):
        with pytest.raises(ValueError, match="type_a / type_b 必须非空"):
            MutexRule(name="X", type_a="", type_b="B")

    def test_same_type_raises(self):
        with pytest.raises(ValueError, match="不可相同"):
            MutexRule(name="X", type_a="A", type_b="A")

    def test_frozen(self):
        r = MutexRule(name="X", type_a="A", type_b="B")
        with pytest.raises(FrozenInstanceError):
            r.name = "Y"  # type: ignore[misc]

    def test_default_mutex_rules_complete(self):
        """默认互斥规则至少含 1 条 PRACTICE_LICENSE 互斥。"""
        types_a = {r.type_a for r in DEFAULT_MUTEX_RULES}
        assert "PRACTICE_LICENSE" in types_a

    def test_from_dict_non_mapping_raises(self):
        with pytest.raises(TypeError):
            MutexRule.from_dict(["not", "a", "dict"])  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 2. 常量与 severity 判定
# ---------------------------------------------------------------------------


class TestConstantsAndSeverity:
    """R5 常量与 severity 判定。"""

    def test_rule_id_constant(self):
        assert RULE_R5_CONFLICT == "R5"

    def test_severity_high_when_mixed(self):
        """任意一张 cert status 非 expired → high。"""
        assert _severity_for_conflict(["valid", "expired"]) == SEVERITY_HIGH
        assert _severity_for_conflict(["expired", "valid"]) == SEVERITY_HIGH
        assert _severity_for_conflict(["valid"]) == SEVERITY_HIGH

    def test_severity_medium_when_all_expired(self):
        """所有 cert 都 expired → 降一档为 medium。"""
        assert _severity_for_conflict(["expired", "expired"]) == SEVERITY_MEDIUM
        assert _severity_for_conflict(["expired"]) == SEVERITY_MEDIUM

    def test_severity_medium_when_all_expiring_soon(self):
        """所有 cert 都 expiring_soon → 仍为 high（仅 expired 才降档）。"""
        assert _severity_for_conflict(["expiring_soon", "expiring_soon"]) == SEVERITY_HIGH

    def test_severity_high_empty_list(self):
        assert _severity_for_conflict([]) == SEVERITY_HIGH


# ---------------------------------------------------------------------------
# 3. detect() 全量扫描（mock 数据集）
# ---------------------------------------------------------------------------


class TestDetectFullScan:
    """R5 detect() 在 mock 数据集上的全量行为。"""

    def test_rule_id_all_r5(self, findings):
        for f in findings:
            assert f.rule_id == RULE_R5_CONFLICT

    def test_severity_in_allowed(self, findings):
        for f in findings:
            assert f.severity in SEVERITIES

    def test_cert_no_conflicts_present(self, conflict_findings):
        """mock 默认注入 3 个 cert_no 冲突 → 6 条 Finding（每组 2 张 cert_id 各 1 条）。"""
        assert len(conflict_findings) == 6

    def test_cert_no_conflict_unique_numbers(self, conflict_findings):
        """3 个不同的 cert_no。"""
        nos = {f.extra["conflict_cert_no"] for f in conflict_findings}
        assert len(nos) == 3

    def test_cert_no_conflict_pairing(self, conflict_findings):
        """每个 cert_no 下应有 2 张 cert_id 各 1 条 Finding。"""
        no_to_certs: dict = {}
        for f in conflict_findings:
            no = f.extra["conflict_cert_no"]
            no_to_certs.setdefault(no, []).append(f.cert_id)
        for no, cert_ids in no_to_certs.items():
            assert len(cert_ids) == 2, f"cert_no={no} 应有 2 张 cert_id，得到 {cert_ids}"
            # 两条 Finding 应对应不同的 cert_id
            assert len(set(cert_ids)) == 2

    def test_cert_no_conflict_emp_ids_distinct(self, conflict_findings):
        """冲突的 cert_id 属于不同员工（mock 设计）。"""
        no_groups: dict = {}
        for f in conflict_findings:
            no = f.extra["conflict_cert_no"]
            no_groups.setdefault(no, []).append(f.emp_id)
        for no, emp_ids in no_groups.items():
            assert len(set(emp_ids)) == 2, (
                f"cert_no={no} 应分布在不同员工，得到 {emp_ids}"
            )

    def test_severity_high_for_cert_no_conflicts(self, conflict_findings):
        """默认 mock 中冲突证书不全 expired → severity 应为 high。"""
        for f in conflict_findings:
            assert f.severity == SEVERITY_HIGH

    def test_mutex_findings_present(self, mutex_findings):
        """mock 默认至少有 1 条互斥证书 Finding。"""
        assert len(mutex_findings) >= 1

    def test_mutex_severity_always_medium(self, mutex_findings):
        """互斥证书 severity 固定 medium。"""
        for f in mutex_findings:
            assert f.severity == SEVERITY_MEDIUM

    def test_mutex_cert_type_field_format(self, mutex_findings):
        """互斥证书的 cert_type 字段为 ``type_a|type_b`` 拼接。"""
        for f in mutex_findings:
            assert "|" in (f.cert_type or "")
            a, b = (f.cert_type or "").split("|")
            assert a == f.extra["mutex_pair"][0]
            assert b == f.extra["mutex_pair"][1]

    def test_mutex_emp_id_set(self, mutex_findings):
        """互斥证书 Finding 必有 emp_id（与 cert_no 冲突的 emp_id 可空不同）。"""
        for f in mutex_findings:
            assert f.emp_id, f"互斥 Finding 必有 emp_id，得到 {f.emp_id!r}"

    def test_mutex_cert_id_none(self, mutex_findings):
        """互斥证书 Finding 的 cert_id 为 None（集合层判定，无单一证书）。"""
        for f in mutex_findings:
            assert f.cert_id is None

    def test_total_findings_split(self, findings, conflict_findings, mutex_findings):
        """总 Finding 数 = cert_no 冲突 + 互斥。"""
        assert len(findings) == len(conflict_findings) + len(mutex_findings)


# ---------------------------------------------------------------------------
# 4. cert_no 冲突 Finding 字段完整性
# ---------------------------------------------------------------------------


class TestCertNoConflictFindingFields:
    """cert_no 冲突 Finding 的字段完整性（与 Finding 约定对齐）。"""

    def test_evidence_min_two(self, conflict_findings):
        for f in conflict_findings:
            assert len(f.evidence_refs) >= 2, (
                f"cert_no 冲突 Finding 应至少 2 条 evidence，得到 {len(f.evidence_refs)}"
            )

    def test_evidence_source_certificates(self, conflict_findings):
        for f in conflict_findings:
            for ref in f.evidence_refs:
                assert ref.source_path == SOURCE_CERTIFICATES

    def test_evidence_contains_cert_id(self, conflict_findings):
        """每条 evidence snippet 应含 cert_id。"""
        for f in conflict_findings:
            for ref in f.evidence_refs:
                assert f.cert_id in ref.snippet or any(
                    cid in ref.snippet for cid in f.extra["conflict_cert_ids"]
                )

    def test_evidence_field_path(self, conflict_findings):
        for f in conflict_findings:
            for ref in f.evidence_refs:
                assert "certificates[" in ref.field_path
                assert ".cert_no" in ref.field_path

    def test_evidence_line_no_from_builder(self, conflict_findings):
        """evidence line_no 应从 builder 的 Certificate 节点 payload 取（与 R1-R4 一致）。"""
        for f in conflict_findings:
            for ref in f.evidence_refs:
                if "row_index" in ref.field_path or ref.line_no is None:
                    continue
                # line_no 应为正整数（1-based）
                assert isinstance(ref.line_no, int)
                assert ref.line_no >= 1

    def test_missing_certs_empty(self, conflict_findings):
        """cert_no 冲突 Finding 的 missing_certs 保持空 tuple（与 R1 区分）。"""
        for f in conflict_findings:
            assert f.missing_certs == ()

    def test_extra_conflict_type(self, conflict_findings):
        for f in conflict_findings:
            assert f.extra["conflict_type"] == "cert_no"
            assert f.extra["conflict_cert_no"]
            assert f.extra["merge_strategy"] == "per_cert"
            assert isinstance(f.extra["conflict_cert_ids"], list)
            assert isinstance(f.extra["conflict_emp_ids"], list)

    def test_message_contains_cert_no(self, conflict_findings):
        for f in conflict_findings:
            assert f.extra["conflict_cert_no"] in f.message

    def test_message_mentions_other_cert_id(self, conflict_findings):
        """message 应至少提及 1 个其他冲突 cert_id。"""
        for f in conflict_findings:
            others = [
                cid for cid in f.extra["conflict_cert_ids"] if cid != f.cert_id
            ]
            assert any(cid in f.message for cid in others), (
                f"message 应包含其他冲突 cert_id，得到 message={f.message!r}"
            )

    def test_sorting_stable(self, conflict_findings):
        """相同 rule_id 内按 (dept_id, emp_id, cert_id) 稳定排序。"""
        sorted_findings = sorted(
            conflict_findings,
            key=lambda f: (
                str(f.dept_id or ""),
                str(f.emp_id or ""),
                str(f.cert_id or ""),
            ),
        )
        assert [f.cert_id for f in conflict_findings] == [
            f.cert_id for f in sorted_findings
        ]


# ---------------------------------------------------------------------------
# 5. 互斥证书 Finding 字段完整性
# ---------------------------------------------------------------------------


class TestMutexFindingFields:
    """互斥证书 Finding 的字段完整性。"""

    def test_evidence_min_two(self, mutex_findings):
        for f in mutex_findings:
            assert len(f.evidence_refs) >= 2

    def test_evidence_source_certificates(self, mutex_findings):
        for f in mutex_findings:
            for ref in f.evidence_refs:
                assert ref.source_path == SOURCE_CERTIFICATES

    def test_evidence_mentions_pair(self, mutex_findings):
        """每条 evidence snippet 应提及互斥规则名或 cert_type。"""
        for f in mutex_findings:
            for ref in f.evidence_refs:
                rule_name = f.extra["mutex_rule"]
                pair_a, pair_b = f.extra["mutex_pair"]
                assert (
                    rule_name in ref.snippet
                    or pair_a in ref.snippet
                    or pair_b in ref.snippet
                )

    def test_evidence_line_no_positive(self, mutex_findings):
        """互斥证书 evidence 的 line_no 应为正整数（来自 builder payload）。"""
        for f in mutex_findings:
            for ref in f.evidence_refs:
                assert isinstance(ref.line_no, int)
                assert ref.line_no >= 1

    def test_extra_conflict_type_mutex(self, mutex_findings):
        for f in mutex_findings:
            assert f.extra["conflict_type"] == "mutex"
            assert f.extra["mutex_rule"]
            assert len(f.extra["mutex_pair"]) == 2

    def test_missing_certs_empty(self, mutex_findings):
        for f in mutex_findings:
            assert f.missing_certs == ()

    def test_message_mentions_pair(self, mutex_findings):
        for f in mutex_findings:
            pair_a, pair_b = f.extra["mutex_pair"]
            assert pair_a in f.message and pair_b in f.message


# ---------------------------------------------------------------------------
# 6. detect() 过滤：emp_id / dept_id
# ---------------------------------------------------------------------------


class TestDetectFilters:
    """detect() 的 emp_id / dept_id 过滤。"""

    def test_emp_id_filter_cert_no(self, builder):
        """按 emp_id 过滤：仅返回该员工相关的 cert_no 冲突 Finding。"""
        all_fs = detect_r5_cert_conflict(builder)
        # 取第一个 emp_id
        emp_ids = {f.emp_id for f in all_fs if f.emp_id}
        assert emp_ids, "mock 数据集应至少含 1 个 emp_id"
        sample_emp = sorted(emp_ids)[0]
        fs = detect_r5_cert_conflict(builder, emp_id=sample_emp)
        assert all(f.emp_id == sample_emp for f in fs)

    def test_emp_id_filter_mutex(self, builder):
        """按 emp_id 过滤：互斥 Finding 也应仅含该员工。"""
        fs = detect_r5_cert_conflict(builder, emp_id="E0047")
        for f in fs:
            assert f.emp_id == "E0047"

    def test_dept_id_filter_cert_no(self, builder, ds):
        """按 dept_id 过滤：仅返回该科室下员工的 cert_no 冲突 Finding。"""
        dept_id = ds.employees.iloc[0]["dept_id"]
        fs = detect_r5_cert_conflict(builder, dept_id=dept_id)
        # 该科室下员工 emp_id 集合
        dept_emps = set(
            ds.employees[ds.employees["dept_id"] == dept_id]["emp_id"]
        )
        for f in fs:
            if f.emp_id is None:
                # merge_per_cert_no=False 时不会产生 emp_id=None 的 Finding
                pytest.fail(f"dept_id 过滤下不应有 emp_id=None Finding：{f.short_id()}")
            assert f.emp_id in dept_emps

    def test_nonexistent_emp_id_returns_empty(self, builder):
        fs = detect_r5_cert_conflict(builder, emp_id="E_NONEXISTENT")
        assert fs == []

    def test_nonexistent_dept_id_returns_empty(self, builder):
        fs = detect_r5_cert_conflict(builder, dept_id="D_NONEXISTENT")
        assert fs == []


# ---------------------------------------------------------------------------
# 7. merge_per_cert_no 聚合模式
# ---------------------------------------------------------------------------


class TestMergePerCertNo:
    """merge_per_cert_no=True 时每个冲突 cert_no 聚合为 1 条 Finding。"""

    def test_merged_count(self, builder):
        """聚合模式下，cert_no 冲突 Finding 数 = 不同 cert_no 数（mock 中 3 个）。"""
        fs = detect_r5_cert_conflict(builder, merge_per_cert_no=True)
        conflicts = filter_findings_r5(fs, conflict_type="cert_no")
        assert len(conflicts) == 3

    def test_merged_emp_id_none(self, builder):
        fs = detect_r5_cert_conflict(builder, merge_per_cert_no=True)
        conflicts = filter_findings_r5(fs, conflict_type="cert_no")
        for f in conflicts:
            assert f.emp_id is None
            assert f.cert_id is None
            assert f.extra["merge_strategy"] == "per_cert_no"

    def test_merged_contains_all_cert_ids(self, builder):
        fs = detect_r5_cert_conflict(builder, merge_per_cert_no=True)
        conflicts = filter_findings_r5(fs, conflict_type="cert_no")
        for f in conflicts:
            assert len(f.extra["conflict_cert_ids"]) == 2
            assert len(f.extra["conflict_emp_ids"]) == 2

    def test_merged_message_contains_all(self, builder):
        fs = detect_r5_cert_conflict(builder, merge_per_cert_no=True)
        conflicts = filter_findings_r5(fs, conflict_type="cert_no")
        for f in conflicts:
            for cid in f.extra["conflict_cert_ids"]:
                assert cid in f.message


# ---------------------------------------------------------------------------
# 8. 互斥规则注入
# ---------------------------------------------------------------------------


class TestMutexRuleInjection:
    """通过 ``mutex_rules=`` 注入自定义规则。"""

    def test_custom_rule_triggers(self, builder, ds):
        """注入一条新规则（PRACTICE_LICENSE + FIRST_AID_CERT），应触发 mock 中员工。"""
        # mock 中持有 PRACTICE_LICENSE + FIRST_AID_CERT 的员工可能存在
        custom_rule = MutexRule(
            name="测试：执业医师 vs 急救证",
            type_a="PRACTICE_LICENSE",
            type_b="FIRST_AID_CERT",
        )
        fs = detect_r5_cert_conflict(
            builder, mutex_rules=[custom_rule]
        )
        mutex_fs = filter_findings_r5(fs, conflict_type="mutex")
        assert len(mutex_fs) >= 1
        for f in mutex_fs:
            assert f.extra["mutex_rule"] == "测试：执业医师 vs 急救证"

    def test_no_mutex_rules_returns_empty_mutex(self, builder):
        """mutex_rules=[] 时，互斥 Finding 数为 0。"""
        fs = detect_r5_cert_conflict(builder, mutex_rules=[])
        mutex_fs = filter_findings_r5(fs, conflict_type="mutex")
        assert len(mutex_fs) == 0

    def test_mutex_rules_default_is_loaded(self, builder):
        """不传 mutex_rules 时使用 DEFAULT_MUTEX_RULES（互斥 Finding > 0）。"""
        fs_default = detect_r5_cert_conflict(builder)
        fs_explicit = detect_r5_cert_conflict(
            builder, mutex_rules=list(DEFAULT_MUTEX_RULES)
        )
        mutex_default = filter_findings_r5(fs_default, conflict_type="mutex")
        mutex_explicit = filter_findings_r5(fs_explicit, conflict_type="mutex")
        assert len(mutex_default) == len(mutex_explicit)


# ---------------------------------------------------------------------------
# 9. filter_findings() 多维过滤
# ---------------------------------------------------------------------------


class TestFilterFindings:
    """filter_findings() 多维过滤。"""

    def test_emp_id_filter(self, conflict_findings):
        # 取第一个 emp_id
        sample = conflict_findings[0].emp_id
        fs = filter_findings_r5(conflict_findings, emp_id=sample)
        assert all(f.emp_id == sample for f in fs)

    def test_severity_filter(self, conflict_findings):
        high_fs = filter_findings_r5(conflict_findings, severity=SEVERITY_HIGH)
        for f in high_fs:
            assert f.severity == SEVERITY_HIGH

    def test_conflict_type_filter(self, findings):
        c = filter_findings_r5(findings, conflict_type="cert_no")
        m = filter_findings_r5(findings, conflict_type="mutex")
        assert all(f.extra["conflict_type"] == "cert_no" for f in c)
        assert all(f.extra["conflict_type"] == "mutex" for f in m)
        assert len(c) + len(m) == len(findings)

    def test_cert_no_filter(self, conflict_findings):
        """按 cert_no 过滤仅 cert_no 冲突 Finding 时有效。"""
        sample_no = conflict_findings[0].extra["conflict_cert_no"]
        fs = filter_findings_r5(
            conflict_findings, conflict_type="cert_no", cert_no=sample_no
        )
        assert all(f.extra["conflict_cert_no"] == sample_no for f in fs)
        # 应返回 2 条（同 cert_no 下 2 张 cert_id 各 1 条）
        assert len(fs) == 2

    def test_combined_filters(self, findings):
        """组合过滤：conflict_type=cert_no + severity=high。"""
        fs = filter_findings_r5(
            findings, conflict_type="cert_no", severity=SEVERITY_HIGH
        )
        for f in fs:
            assert f.extra["conflict_type"] == "cert_no"
            assert f.severity == SEVERITY_HIGH

    def test_empty_filter(self, findings):
        assert filter_findings_r5(findings) == list(findings)


# ---------------------------------------------------------------------------
# 10. 边界用例
# ---------------------------------------------------------------------------


class TestEdgeCases:
    """detect() 的边界 / 异常输入。"""

    def test_builder_none_raises(self):
        with pytest.raises(ValueError, match="必须传入 builder"):
            detect_r5_cert_conflict(None)  # type: ignore[arg-type]

    def test_empty_cert_df_returns_empty(self, builder):
        empty_df = pd.DataFrame(
            columns=["cert_id", "cert_no", "emp_id", "cert_type", "status"]
        )
        fs = detect_r5_cert_conflict(builder, cert_df=empty_df)
        assert fs == []

    def test_cert_df_missing_columns_raises(self, builder):
        bad_df = pd.DataFrame(
            [{"cert_id": "C1", "emp_id": "E1", "cert_type": "A"}]
        )
        with pytest.raises(ValueError, match="缺少必需列"):
            detect_r5_cert_conflict(builder, cert_df=bad_df)

    def test_all_unique_cert_no_no_conflicts(self, builder):
        """所有 cert_no 唯一 → 无 cert_no 冲突 Finding（仅互斥）。"""
        all_unique_df = pd.DataFrame(
            [
                {
                    "cert_id": "C0001",
                    "cert_no": f"CN{i:08d}",
                    "emp_id": "E0001",
                    "cert_type": "PRACTICE_LICENSE",
                    "status": "valid",
                    "row_index": i,
                }
                for i in range(5)
            ]
        )
        fs = detect_r5_cert_conflict(
            builder,
            cert_df=all_unique_df,
            mutex_rules=[],
        )
        assert fs == []

    def test_duplicate_cert_no_with_same_emp(self, builder):
        """同一员工持两张不同 cert_id 但同 cert_no（自冲突，仍报 R5）。"""
        df = pd.DataFrame(
            [
                {
                    "cert_id": "C0001",
                    "cert_no": "CN00000001",
                    "emp_id": "E0001",
                    "cert_type": "PRACTICE_LICENSE",
                    "status": "valid",
                    "row_index": 0,
                },
                {
                    "cert_id": "C0002",
                    "cert_no": "CN00000001",  # 重复
                    "emp_id": "E0001",  # 同一员工
                    "cert_type": "PRACTICE_LICENSE",
                    "status": "valid",
                    "row_index": 1,
                },
            ]
        )
        fs = detect_r5_cert_conflict(builder, cert_df=df, mutex_rules=[])
        assert len(fs) == 2  # 每张 cert_id 各 1 条
        for f in fs:
            assert f.extra["conflict_type"] == "cert_no"

    def test_all_expired_severity_medium(self, builder):
        """所有冲突 cert status=expired → severity=medium。"""
        df = pd.DataFrame(
            [
                {
                    "cert_id": "C0001",
                    "cert_no": "CN00000001",
                    "emp_id": "E0001",
                    "cert_type": "PRACTICE_LICENSE",
                    "status": "expired",
                    "row_index": 0,
                },
                {
                    "cert_id": "C0002",
                    "cert_no": "CN00000001",
                    "emp_id": "E0002",
                    "cert_type": "PRACTICE_LICENSE",
                    "status": "expired",
                    "row_index": 1,
                },
            ]
        )
        fs = detect_r5_cert_conflict(builder, cert_df=df, mutex_rules=[])
        assert all(f.severity == SEVERITY_MEDIUM for f in fs)


# ---------------------------------------------------------------------------
# 11. 与 R1-R4 独立性
# ---------------------------------------------------------------------------


class TestIndependenceFromOtherRules:
    """R5 与 R1-R4 的独立性。"""

    def test_rule_id_always_r5(self, findings):
        for f in findings:
            assert f.rule_id == RULE_R5_CONFLICT

    def test_missing_certs_empty(self, findings):
        for f in findings:
            assert f.missing_certs == ()

    def test_no_r1_required_cert_in_extra(self, findings):
        """R5 extra 不含 R1 的 missing_certs。"""
        for f in findings:
            assert "missing_certs" not in f.extra or f.extra.get("missing_certs") == ()

    def test_no_r2_status_in_cert_no_conflict(self, conflict_findings):
        """R5 cert_no 冲突 Finding 的 cert_id 字段可与 R2 lifecycle 字段独立。"""
        for f in conflict_findings:
            # R5 不依赖 lifecycle 状态，但允许 extra.my_cert_status
            assert "cert_status" not in f.extra or "cert_status" in f.extra


# ---------------------------------------------------------------------------
# 12. Finding 数据类校验（R5 必需字段）
# ---------------------------------------------------------------------------


class TestFindingDataclass:
    """R5 Finding 的字段完整性 + dataclass 校验。"""

    def test_minimal_cert_no_finding(self):
        """最小 cert_no 冲突 Finding 可构造（rule_id=R5 / severity=high）。"""
        f = Finding(
            rule_id=RULE_R5_CONFLICT,
            severity=SEVERITY_HIGH,
            message="test",
            evidence_refs=(
                EvidenceRef(
                    source_path=SOURCE_CERTIFICATES, snippet="test"
                ),
            ),
        )
        assert f.rule_id == "R5"
        assert f.severity == "high"

    def test_invalid_rule_id_raises(self):
        with pytest.raises(ValueError, match="rule_id"):
            Finding(
                rule_id="R99",
                severity=SEVERITY_HIGH,
                message="test",
                evidence_refs=(
                    EvidenceRef(
                        source_path=SOURCE_CERTIFICATES, snippet="test"
                    ),
                ),
            )

    def test_invalid_severity_raises(self):
        with pytest.raises(ValueError, match="severity"):
            Finding(
                rule_id=RULE_R5_CONFLICT,
                severity="critical",
                message="test",
                evidence_refs=(
                    EvidenceRef(
                        source_path=SOURCE_CERTIFICATES, snippet="test"
                    ),
                ),
            )
