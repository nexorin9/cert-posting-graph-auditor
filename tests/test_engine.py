"""RuleEngine 单元测试（T15）。

覆盖范围：
* 基础导入与公开符号
* 构造期参数校验
* 真实 mock 数据全量 R1-R5 跑通
* enabled_rules 裁剪
* 顶层过滤参数（emp_id / dept_id / post_code）透传
* filter() 多维过滤
* sort_findings() 三种排序 key
* RuleRunResult 汇总字段一致性
* RuleEngine 静态方法 summarize
* 便捷查询（employees_with_findings / departments_with_findings / top_offenders）
* 便捷函数 run_all_rules
* 单规则失败不应阻断其它规则（用 monkeypatch 模拟 R3 抛错）
"""
from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import List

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
    Finding,
)
from cert_audit.rules.engine import (
    ALL_RULES,
    DEFAULT_RULE_ORDER,
    RuleEngine,
    RuleEngineError,
    RuleRunResult,
    SEVERITY_RANK,
    run_all_rules,
    sort_findings,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

MOCK_DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "mock"
TODAY = date(2026, 6, 13)


@pytest.fixture(scope="module")
def dataset():
    return load_dataset(MOCK_DATA_DIR)


@pytest.fixture(scope="module")
def matrix(dataset):
    return PostCertMatrix.from_posts(dataset.posts, universal_certs={"FIRST_AID_CERT"})


@pytest.fixture(scope="module")
def builder(dataset, matrix):
    return GraphBuilder.from_dataset(dataset, matrix, today=TODAY)


@pytest.fixture(scope="module")
def engine(dataset, matrix, builder):
    return RuleEngine(dataset, matrix, builder, today=TODAY)


@pytest.fixture(scope="module")
def findings(engine):
    return engine.run_all()


# ---------------------------------------------------------------------------
# 1. 基础导入与公开符号
# ---------------------------------------------------------------------------


class TestImportsAndExports:
    def test_imports(self):
        from cert_audit.rules import RuleEngine, RuleEngineError, RuleRunResult
        from cert_audit.rules import sort_findings, run_all_rules
        from cert_audit.rules.engine import (
            ALL_RULES,
            DEFAULT_RULE_ORDER,
            SEVERITY_RANK,
        )

        assert RuleEngine is not None
        assert sort_findings is not None

    def test_default_rule_order(self):
        assert DEFAULT_RULE_ORDER == ("R1", "R2", "R3", "R4", "R5")

    def test_all_rules(self):
        assert ALL_RULES == frozenset({"R1", "R2", "R3", "R4", "R5"})

    def test_severity_rank(self):
        assert SEVERITY_RANK["high"] > SEVERITY_RANK["medium"] > SEVERITY_RANK["low"]

    def test_rule_engine_error_is_exception(self):
        assert issubclass(RuleEngineError, Exception)


# ---------------------------------------------------------------------------
# 2. 构造期参数校验
# ---------------------------------------------------------------------------


class TestConstruction:
    def test_missing_dataset_raises(self, matrix, builder):
        with pytest.raises(RuleEngineError, match="dataset"):
            RuleEngine(None, matrix, builder, today=TODAY)

    def test_missing_matrix_raises(self, dataset, builder):
        with pytest.raises(RuleEngineError, match="matrix"):
            RuleEngine(dataset, None, builder, today=TODAY)

    def test_missing_builder_raises(self, dataset, matrix):
        with pytest.raises(RuleEngineError, match="builder"):
            RuleEngine(dataset, matrix, None, today=TODAY)

    def test_today_default(self, dataset, matrix, builder):
        e = RuleEngine(dataset, matrix, builder)
        assert e.today == date.today()

    def test_today_type_check(self, dataset, matrix, builder):
        with pytest.raises(TypeError, match="date"):
            RuleEngine(dataset, matrix, builder, today="2026-06-13")

    def test_warn_days_clamped(self, dataset, matrix, builder):
        e = RuleEngine(dataset, matrix, builder, today=TODAY, warn_days=-5)
        assert e.warn_days == 0

    def test_repeat_threshold_clamped(self, dataset, matrix, builder):
        e = RuleEngine(
            dataset, matrix, builder, today=TODAY, repeat_threshold=0
        )
        assert e.repeat_threshold == 1

    def test_enabled_rules_invalid(self, dataset, matrix, builder):
        with pytest.raises(RuleEngineError, match="非法"):
            RuleEngine(
                dataset, matrix, builder, today=TODAY, enabled_rules=("R9",)
            )

    def test_enabled_rules_empty(self, dataset, matrix, builder):
        with pytest.raises(RuleEngineError, match="不能为空"):
            RuleEngine(
                dataset, matrix, builder, today=TODAY, enabled_rules=()
            )

    def test_enabled_rules_partial(self, dataset, matrix, builder):
        e = RuleEngine(
            dataset, matrix, builder, today=TODAY, enabled_rules=("R3", "R1")
        )
        # 保持 DEFAULT_RULE_ORDER 顺序
        assert e.enabled_rules == ("R1", "R3")

    def test_mutex_rules_default(self, dataset, matrix, builder):
        e = RuleEngine(dataset, matrix, builder, today=TODAY)
        assert len(e._mutex_rules) >= 1

    def test_mutex_rules_empty_disables_mutex(self, dataset, matrix, builder):
        e = RuleEngine(dataset, matrix, builder, today=TODAY, mutex_rules=[])
        assert e._mutex_rules == []

    def test_mutex_rules_invalid_type(self, dataset, matrix, builder):
        with pytest.raises(RuleEngineError, match="MutexRule"):
            RuleEngine(
                dataset, matrix, builder, today=TODAY, mutex_rules=[{"bad": "dict"}]
            )

    def test_last_result_initially_none(self, engine):
        assert engine.last_result is None

    def test_enabled_rules_property(self, engine):
        assert engine.enabled_rules == DEFAULT_RULE_ORDER


# ---------------------------------------------------------------------------
# 3. 真实 mock 数据全量 R1-R5 跑通
# ---------------------------------------------------------------------------


class TestRunAll:
    def test_run_all_returns_nonempty(self, engine, findings):
        assert isinstance(findings, list)
        assert len(findings) > 0

    def test_all_findings_are_finding(self, engine, findings):
        for f in findings:
            assert isinstance(f, Finding)

    def test_rule_ids_in_findings(self, engine, findings):
        rule_ids = {f.rule_id for f in findings}
        # 真实 mock 数据中 R1-R5 都可能触发
        for rid in RULE_IDS:
            assert rid in rule_ids, f"规则 {rid} 未触发"

    def test_severity_valid(self, engine, findings):
        for f in findings:
            assert f.severity in SEVERITIES

    def test_findings_cached(self, engine, findings):
        assert engine.last_result is not None
        assert engine.last_result.findings is findings

    def test_rule_failures_empty(self, engine, findings):
        assert engine.last_result.rule_failures == {}

    def test_total_equals_len_findings(self, engine, findings):
        assert engine.last_result.total == len(findings)

    def test_run_all_idempotent(self, engine):
        f1 = engine.run_all()
        f2 = engine.run_all()
        # 两次 run_all 应产生等价 Finding 列表（顺序与内容）
        # 因 frozen dataclass，直接 == 即可
        assert f1 == f2

    def test_findings_ordered_by_rule(self, engine, findings):
        """连续出现的 Finding 应在 rule 内保持原 detect 顺序；
        不同 rule 间遵循 R1→R5 顺序。"""
        rule_order = {r: i for i, r in enumerate(DEFAULT_RULE_ORDER)}
        seen_rules: list = []
        for f in findings:
            if not seen_rules or seen_rules[-1] != f.rule_id:
                seen_rules.append(f.rule_id)
        # 检查 R1 在 R2 之前，R2 在 R3 之前 ...
        for i in range(len(seen_rules) - 1):
            assert rule_order[seen_rules[i]] < rule_order[seen_rules[i + 1]]


# ---------------------------------------------------------------------------
# 4. enabled_rules 裁剪
# ---------------------------------------------------------------------------


class TestEnabledRules:
    def test_only_r1_r2(self, dataset, matrix, builder):
        e = RuleEngine(
            dataset, matrix, builder, today=TODAY, enabled_rules=("R1", "R2")
        )
        findings = e.run_all()
        rule_ids = {f.rule_id for f in findings}
        assert rule_ids.issubset({"R1", "R2"})

    def test_only_r5(self, dataset, matrix, builder):
        e = RuleEngine(
            dataset, matrix, builder, today=TODAY, enabled_rules=("R5",)
        )
        findings = e.run_all()
        rule_ids = {f.rule_id for f in findings}
        assert rule_ids.issubset({"R5"})

    def test_enabled_rules_preserved_in_result(self, dataset, matrix, builder):
        e = RuleEngine(
            dataset, matrix, builder, today=TODAY, enabled_rules=("R1", "R3")
        )
        e.run_all()
        assert e.last_result.enabled_rules == ("R1", "R3")


# ---------------------------------------------------------------------------
# 5. 顶层过滤参数透传
# ---------------------------------------------------------------------------


class TestTopLevelFilters:
    def test_emp_id_filter(self, dataset, matrix, builder):
        # R2 支持 emp_id 过滤（spec）；R1 不支持
        e_full = RuleEngine(dataset, matrix, builder, today=TODAY, enabled_rules=("R2",))
        f_all = e_full.run_all()
        if not f_all:
            pytest.skip("R2 未触发")
        sample_emp = f_all[0].emp_id
        e = RuleEngine(
            dataset, matrix, builder, today=TODAY, enabled_rules=("R2",)
        )
        f_filtered = e.run_all(emp_id=sample_emp)
        for f in f_filtered:
            assert f.emp_id == sample_emp

    def test_dept_id_filter(self, dataset, matrix, builder):
        e_full = RuleEngine(dataset, matrix, builder, today=TODAY, enabled_rules=("R1",))
        f_all = e_full.run_all()
        if not f_all:
            pytest.skip("R1 未触发")
        sample_dept = f_all[0].dept_id
        e = RuleEngine(
            dataset, matrix, builder, today=TODAY, enabled_rules=("R1",)
        )
        f_filtered = e.run_all(dept_id=sample_dept)
        for f in f_filtered:
            assert f.dept_id == sample_dept

    def test_post_code_filter(self, dataset, matrix, builder):
        e_full = RuleEngine(dataset, matrix, builder, today=TODAY, enabled_rules=("R1",))
        f_all = e_full.run_all()
        if not f_all:
            pytest.skip("R1 未触发")
        sample_post = f_all[0].post_code
        e = RuleEngine(
            dataset, matrix, builder, today=TODAY, enabled_rules=("R1",)
        )
        f_filtered = e.run_all(post_code=sample_post)
        for f in f_filtered:
            assert f.post_code == sample_post


# ---------------------------------------------------------------------------
# 6. filter() 多维过滤
# ---------------------------------------------------------------------------


class TestFilter:
    def test_filter_by_rule_id(self, engine, findings):
        f_r1 = engine.filter(findings, rule_id="R1")
        for f in f_r1:
            assert f.rule_id == "R1"

    def test_filter_by_emp_id(self, engine, findings):
        # 找一个有 Finding 的员工
        emps = [f.emp_id for f in findings if f.emp_id]
        if not emps:
            pytest.skip("无 emp_id Finding")
        sample = emps[0]
        f_emp = engine.filter(findings, emp_id=sample)
        assert all(f.emp_id == sample for f in f_emp)
        assert len(f_emp) > 0

    def test_filter_by_dept_id(self, engine, findings):
        depts = [f.dept_id for f in findings if f.dept_id]
        if not depts:
            pytest.skip("无 dept_id Finding")
        sample = depts[0]
        f_dept = engine.filter(findings, dept_id=sample)
        assert all(f.dept_id == sample for f in f_dept)
        assert len(f_dept) > 0

    def test_filter_by_severity(self, engine, findings):
        f_high = engine.filter(findings, severity="high")
        for f in f_high:
            assert f.severity == "high"

    def test_filter_multi_dimensions(self, engine, findings):
        f = engine.filter(findings, rule_id="R2", severity="high")
        for fi in f:
            assert fi.rule_id == "R2"
            assert fi.severity == "high"

    def test_filter_no_match(self, engine, findings):
        f = engine.filter(findings, emp_id="NONEXISTENT")
        assert f == []

    def test_filter_with_sort_severity(self, engine, findings):
        f = engine.filter(findings, rule_id="R2", sort="severity")
        if len(f) >= 2:
            # 第一条 severity 排序应 ≥ 第二条
            ranks = [SEVERITY_RANK[fi.severity] for fi in f]
            assert ranks == sorted(ranks, reverse=True)

    def test_filter_with_sort_rule(self, engine, findings):
        f = engine.filter(findings, sort="rule")
        if len(f) >= 2:
            rule_idx = [DEFAULT_RULE_ORDER.index(fi.rule_id) for fi in f]
            assert rule_idx == sorted(rule_idx)

    def test_filter_with_sort_emp(self, engine, findings):
        f = engine.filter(findings, sort="emp")
        if len(f) >= 2:
            emps = [fi.emp_id or "" for fi in f]
            assert emps == sorted(emps)

    def test_filter_returns_list(self, engine, findings):
        f = engine.filter(findings, rule_id="R1")
        assert isinstance(f, list)


# ---------------------------------------------------------------------------
# 7. sort_findings 三种 key
# ---------------------------------------------------------------------------


class TestSortFindings:
    def test_sort_by_severity(self, engine, findings):
        sorted_f = sort_findings(findings, key="severity")
        if len(sorted_f) >= 2:
            ranks = [SEVERITY_RANK[f.severity] for f in sorted_f]
            assert ranks == sorted(ranks, reverse=True)

    def test_sort_by_rule(self, engine, findings):
        sorted_f = sort_findings(findings, key="rule")
        if len(sorted_f) >= 2:
            rule_idx = [DEFAULT_RULE_ORDER.index(f.rule_id) for f in sorted_f]
            assert rule_idx == sorted(rule_idx)

    def test_sort_by_emp(self, engine, findings):
        sorted_f = sort_findings(findings, key="emp")
        if len(sorted_f) >= 2:
            emps = [f.emp_id or "" for f in sorted_f]
            assert emps == sorted(emps)

    def test_sort_invalid_key_raises(self, engine, findings):
        with pytest.raises(ValueError, match="key"):
            sort_findings(findings, key="bogus")

    def test_sort_does_not_mutate(self, engine, findings):
        original = list(findings)
        sort_findings(findings, key="severity")
        assert findings == original


# ---------------------------------------------------------------------------
# 8. RuleRunResult 字段
# ---------------------------------------------------------------------------


class TestRuleRunResult:
    def test_to_dict(self, engine, findings):
        d = engine.last_result.to_dict()
        assert d["total"] == len(findings)
        assert "by_rule" in d
        assert "by_severity" in d
        assert "by_employee" in d
        assert "by_department" in d
        assert "rule_failures" in d
        assert "enabled_rules" in d
        assert "today" in d
        assert d["today"] == TODAY.isoformat()
        assert "findings" in d
        assert len(d["findings"]) == len(findings)

    def test_by_rule_counts(self, engine, findings):
        r = engine.last_result
        for rule_id, count in r.by_rule.items():
            actual = sum(1 for f in findings if f.rule_id == rule_id)
            assert actual == count

    def test_by_severity_counts(self, engine, findings):
        r = engine.last_result
        for sev, count in r.by_severity.items():
            actual = sum(1 for f in findings if f.severity == sev)
            assert actual == count

    def test_by_employee_counts(self, engine, findings):
        r = engine.last_result
        for emp, count in r.by_employee.items():
            if emp == "(无员工)":
                actual = sum(1 for f in findings if not f.emp_id)
            else:
                actual = sum(1 for f in findings if f.emp_id == emp)
            assert actual == count

    def test_by_department_counts(self, engine, findings):
        r = engine.last_result
        for dept, count in r.by_department.items():
            if dept == "(无科室)":
                actual = sum(1 for f in findings if not f.dept_id)
            else:
                actual = sum(1 for f in findings if f.dept_id == dept)
            assert actual == count

    def test_today_in_result(self, engine, findings):
        assert engine.last_result.today == TODAY

    def test_warn_days_in_result(self, engine, findings):
        assert engine.last_result.warn_days == 90


# ---------------------------------------------------------------------------
# 9. RuleEngine 静态方法 summarize
# ---------------------------------------------------------------------------


class TestSummarize:
    def test_summarize_empty(self):
        s = RuleEngine.summarize([])
        assert s["total"] == 0
        assert all(v == 0 for v in s["by_rule"].values())
        assert all(v == 0 for v in s["by_severity"].values())

    def test_summarize_matches_run_all(self, engine, findings):
        s = RuleEngine.summarize(findings)
        r = engine.last_result
        assert s["total"] == r.total
        assert s["by_rule"] == r.by_rule
        assert s["by_severity"] == r.by_severity

    def test_summarize_keys(self, engine, findings):
        s = RuleEngine.summarize(findings)
        assert "total" in s
        assert "by_rule" in s
        assert "by_severity" in s
        for rid in RULE_IDS:
            assert rid in s["by_rule"]


# ---------------------------------------------------------------------------
# 10. 便捷查询
# ---------------------------------------------------------------------------


class TestConvenienceQueries:
    def test_employees_with_findings(self, engine, findings):
        emps = engine.employees_with_findings(findings)
        assert isinstance(emps, list)
        # 排序后不应有重复
        assert len(emps) == len(set(emps))
        # 与 last_result 一致
        from_set = {f.emp_id for f in findings if f.emp_id}
        assert set(emps) == from_set

    def test_employees_with_findings_default(self, engine):
        # 不传 findings → 用 last_result
        emps = engine.employees_with_findings()
        assert isinstance(emps, list)
        assert len(emps) > 0

    def test_departments_with_findings(self, engine, findings):
        depts = engine.departments_with_findings(findings)
        assert isinstance(depts, list)
        assert len(depts) == len(set(depts))
        from_set = {f.dept_id for f in findings if f.dept_id}
        assert set(depts) == from_set

    def test_top_offenders_employee(self, engine, findings):
        top = engine.top_offenders(findings, by="employee", top_n=5)
        assert isinstance(top, list)
        assert len(top) <= 5
        # 排序：count 降序
        counts = [c for _, c in top]
        assert counts == sorted(counts, reverse=True)

    def test_top_offenders_department(self, engine, findings):
        top = engine.top_offenders(findings, by="department", top_n=10)
        assert isinstance(top, list)
        assert len(top) <= 10
        counts = [c for _, c in top]
        assert counts == sorted(counts, reverse=True)

    def test_top_offenders_default(self, engine, findings):
        top = engine.top_offenders(findings)
        # 默认 by=employee
        assert isinstance(top, list)
        # 应有数据
        assert len(top) > 0

    def test_top_offenders_with_unrun_engine(self, dataset, matrix, builder):
        # 未 run_all 时调用 top_offenders
        e = RuleEngine(dataset, matrix, builder, today=TODAY)
        top = e.top_offenders()  # 无 last_result → 返回 []
        assert top == []


# ---------------------------------------------------------------------------
# 11. 便捷函数 run_all_rules
# ---------------------------------------------------------------------------


class TestRunAllRulesHelper:
    def test_basic(self, dataset, matrix, builder):
        findings = run_all_rules(dataset, matrix, builder, today=TODAY)
        assert isinstance(findings, list)
        assert len(findings) > 0

    def test_with_filters(self, dataset, matrix, builder):
        findings_all = run_all_rules(
            dataset, matrix, builder, today=TODAY, enabled_rules=("R1",)
        )
        # 用 dept_id 过滤
        depts = {f.dept_id for f in findings_all if f.dept_id}
        if not depts:
            pytest.skip("无 dept_id Finding")
        sample_dept = next(iter(depts))
        findings_filtered = run_all_rules(
            dataset, matrix, builder,
            today=TODAY,
            enabled_rules=("R1",),
            dept_id=sample_dept,
        )
        for f in findings_filtered:
            assert f.dept_id == sample_dept

    def test_with_custom_mutex(self, dataset, matrix, builder):
        from cert_audit.rules.r5_cert_conflict import MutexRule
        custom_rule = MutexRule(
            name="test_custom", type_a="PRACTICE_LICENSE", type_b="ICU_SPECIALTY"
        )
        findings_default = run_all_rules(
            dataset, matrix, builder, today=TODAY, enabled_rules=("R5",)
        )
        findings_custom = run_all_rules(
            dataset, matrix, builder, today=TODAY,
            enabled_rules=("R5",),
            mutex_rules=[custom_rule],
        )
        # 自定义规则可能与默认不同，因此数量可不同
        assert isinstance(findings_default, list)
        assert isinstance(findings_custom, list)

    def test_disabled_mutex(self, dataset, matrix, builder):
        findings = run_all_rules(
            dataset, matrix, builder, today=TODAY,
            enabled_rules=("R5",),
            mutex_rules=[],
        )
        # mutex_rules=[] → 互斥扫描禁用，但 cert_no 冲突仍会触发
        for f in findings:
            assert f.rule_id == "R5"


# ---------------------------------------------------------------------------
# 12. 错误恢复
# ---------------------------------------------------------------------------


class TestErrorRecovery:
    def test_rule_failure_does_not_break_others(
        self, dataset, matrix, builder, monkeypatch
    ):
        """单条规则 detect 抛异常时，其它规则应继续运行。"""

        from cert_audit.rules import engine as engine_mod

        original_r3 = engine_mod.detect_r3_type_mismatch

        def bad_r3(*args, **kwargs):
            raise RuntimeError("simulated R3 failure")

        monkeypatch.setattr(engine_mod, "detect_r3_type_mismatch", bad_r3)

        e = RuleEngine(dataset, matrix, builder, today=TODAY)
        findings = e.run_all()
        # R1 / R2 / R4 / R5 仍应触发
        rule_ids = {f.rule_id for f in findings}
        assert "R3" not in rule_ids
        assert "R1" in rule_ids
        assert "R2" in rule_ids
        # last_result 应记录失败
        assert "R3" in e.last_result.rule_failures
        assert "simulated R3 failure" in e.last_result.rule_failures["R3"]

    def test_rule_failure_full_crash(
        self, dataset, matrix, builder, monkeypatch
    ):
        """所有规则都失败时，findings 应为空 + 全部记录到 failures。"""

        from cert_audit.rules import engine as engine_mod

        def always_fail(*args, **kwargs):
            raise RuntimeError("boom")

        monkeypatch.setattr(engine_mod, "detect_r1_missing_cert", always_fail)
        monkeypatch.setattr(engine_mod, "detect_r2_expired_cert", always_fail)
        monkeypatch.setattr(engine_mod, "detect_r3_type_mismatch", always_fail)
        monkeypatch.setattr(engine_mod, "detect_r4_unauthorized_access", always_fail)
        monkeypatch.setattr(engine_mod, "detect_r5_cert_conflict", always_fail)

        e = RuleEngine(dataset, matrix, builder, today=TODAY)
        findings = e.run_all()
        assert findings == []
        assert len(e.last_result.rule_failures) == 5
        assert e.last_result.total == 0
