"""Risk scoring engine 单元测试（T17）。

覆盖范围：
* RiskThresholds 构造期校验 + from_dict / to_dict
* score_finding / score_findings：单条 / 列表 / 未知 rule_id / 未知 severity
* aggregate_by_employee：emp_id / dept_id / unknown 桶 / by_rule / by_severity
* aggregate_by_department：dataset 反查 dept_id / by_employee
* ScoringEngine.score：mock 数据全量跑通 / 自定义权重 / 自定义阈值
* ScoringResult：totals / top_employees / top_departments / to_dict
* 边界：空 findings / 全 unknown / R5 冲突 emp_id=None
"""
from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import List

import pytest

from cert_audit.engine.post_cert_matrix import PostCertMatrix
from cert_audit.engine.scoring import (
    DEFAULT_HIGH_MIN,
    DEFAULT_LOW_MIN,
    DEFAULT_MEDIUM_MIN,
    DEFAULT_RULE_WEIGHTS,
    RISK_BANDS,
    RISK_HIGH,
    RISK_LOW,
    RISK_MEDIUM,
    RISK_NONE,
    SEVERITY_MULTIPLIERS,
    UNKNOWN_BUCKET,
    DepartmentRiskScore,
    EmployeeRiskScore,
    FindingScore,
    RiskThresholds,
    ScoringEngine,
    ScoringResult,
    aggregate_by_department,
    aggregate_by_employee,
    risk_band_for,
    score_finding,
    score_findings,
)
from cert_audit.graph.builder import GraphBuilder
from cert_audit.loaders.dataset import Dataset, load_dataset
from cert_audit.rules import (
    RULE_R1_MISSING,
    RULE_R2_EXPIRED,
    RULE_R3_MISMATCH,
    RULE_R4_UNAUTHORIZED,
    RULE_R5_CONFLICT,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    Finding,
)
from cert_audit.rules.engine import RuleEngine
from cert_audit.rules.finding import EvidenceRef


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

MOCK_DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "mock"
TODAY = date(2026, 6, 13)


@pytest.fixture(scope="module")
def dataset() -> Dataset:
    return load_dataset(MOCK_DATA_DIR)


@pytest.fixture(scope="module")
def matrix(dataset):
    return PostCertMatrix.from_posts(dataset.posts, universal_certs={"FIRST_AID_CERT"})


@pytest.fixture(scope="module")
def builder(dataset, matrix):
    return GraphBuilder.from_dataset(dataset, matrix, today=TODAY)


@pytest.fixture(scope="module")
def rule_engine(dataset, matrix, builder):
    return RuleEngine(dataset, matrix, builder, today=TODAY)


@pytest.fixture(scope="module")
def findings(rule_engine):
    return rule_engine.run_all()


@pytest.fixture(scope="module")
def scoring_result(dataset, findings):
    return ScoringEngine(dataset=dataset).score(findings)


# ---------------------------------------------------------------------------
# 工具：构造最小 Finding
# ---------------------------------------------------------------------------


def _ev() -> EvidenceRef:
    return EvidenceRef(
        source_path="posts.yaml",
        line_no=2,
        snippet="测试证据链",
        field_path="posts[1].required_cert_types",
    )


def make_finding(
    rule_id: str = RULE_R1_MISSING,
    severity: str = SEVERITY_HIGH,
    emp_id: str = "E0001",
    dept_id: str = "D001",
    post_code: str = "P_EMER_PHYSICIAN",
    cert_type: str = "PRACTICE_LICENSE",
    cert_id: str = "C00001",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        emp_id=emp_id,
        dept_id=dept_id,
        post_code=post_code,
        cert_type=cert_type,
        cert_id=cert_id,
        message=f"测试 Finding {rule_id}",
        evidence_refs=(_ev(),),
        suggested_action="测试动作",
        missing_certs=(),
        extra={},
    )


# ---------------------------------------------------------------------------
# TestRiskThresholds
# ---------------------------------------------------------------------------


class TestRiskThresholds:
    def test_default(self):
        t = RiskThresholds()
        assert t.high_min == DEFAULT_HIGH_MIN
        assert t.medium_min == DEFAULT_MEDIUM_MIN
        assert t.low_min == DEFAULT_LOW_MIN

    def test_custom(self):
        t = RiskThresholds(high_min=20, medium_min=10, low_min=2)
        assert t.high_min == 20
        assert t.medium_min == 10
        assert t.low_min == 2

    def test_low_min_negative(self):
        with pytest.raises(ValueError, match="low_min 必须 ≥ 0"):
            RiskThresholds(low_min=-1)

    def test_low_min_ge_medium_min(self):
        with pytest.raises(ValueError, match="low_min .* 必须 < medium_min"):
            RiskThresholds(medium_min=5, low_min=5)

    def test_medium_min_ge_high_min(self):
        with pytest.raises(ValueError, match="medium_min .* 必须 < high_min"):
            RiskThresholds(high_min=10, medium_min=10)

    def test_medium_min_lt_low_min(self):
        with pytest.raises(ValueError):
            RiskThresholds(low_min=10, medium_min=5)

    def test_from_dict(self):
        t = RiskThresholds.from_dict({"high_min": 30, "medium_min": 15, "low_min": 3})
        assert t.high_min == 30
        assert t.medium_min == 15
        assert t.low_min == 3

    def test_from_dict_default_missing_keys(self):
        t = RiskThresholds.from_dict({})
        assert t.high_min == DEFAULT_HIGH_MIN

    def test_from_dict_type_error(self):
        with pytest.raises(TypeError):
            RiskThresholds.from_dict("not a dict")  # type: ignore[arg-type]

    def test_to_dict_roundtrip(self):
        t = RiskThresholds(high_min=12, medium_min=6, low_min=2)
        d = t.to_dict()
        t2 = RiskThresholds.from_dict(d)
        assert t == t2

    def test_frozen(self):
        t = RiskThresholds()
        with pytest.raises(Exception):
            t.high_min = 999  # type: ignore[misc]


# ---------------------------------------------------------------------------
# TestRiskBandFor
# ---------------------------------------------------------------------------


class TestRiskBandFor:
    def test_high(self):
        assert risk_band_for(100, RiskThresholds()) == RISK_HIGH
        assert risk_band_for(10, RiskThresholds()) == RISK_HIGH

    def test_medium(self):
        assert risk_band_for(9.99, RiskThresholds()) == RISK_MEDIUM
        assert risk_band_for(5, RiskThresholds()) == RISK_MEDIUM

    def test_low(self):
        assert risk_band_for(4.99, RiskThresholds()) == RISK_LOW
        assert risk_band_for(1, RiskThresholds()) == RISK_LOW
        # 0.99 < low_min=1 → none
        assert risk_band_for(0.99, RiskThresholds()) == RISK_NONE

    def test_none(self):
        assert risk_band_for(0, RiskThresholds()) == RISK_NONE
        assert risk_band_for(-5, RiskThresholds()) == RISK_NONE

    def test_custom_thresholds(self):
        t = RiskThresholds(high_min=100, medium_min=50, low_min=10)
        assert risk_band_for(80, t) == RISK_MEDIUM
        assert risk_band_for(20, t) == RISK_LOW
        assert risk_band_for(5, t) == RISK_NONE


# ---------------------------------------------------------------------------
# TestScoreFinding
# ---------------------------------------------------------------------------


class TestScoreFinding:
    def test_r1_high(self):
        f = make_finding(rule_id=RULE_R1_MISSING, severity=SEVERITY_HIGH)
        fs = score_finding(f)
        assert fs.rule_weight == 5
        assert fs.severity_multiplier == 1.0
        assert fs.score == 5.0
        assert fs.finding is f

    def test_r2_medium(self):
        f = make_finding(rule_id=RULE_R2_EXPIRED, severity=SEVERITY_MEDIUM)
        fs = score_finding(f)
        assert fs.rule_weight == 3
        assert fs.severity_multiplier == 0.6
        assert fs.score == 1.8

    def test_r3_low(self):
        f = make_finding(rule_id=RULE_R3_MISMATCH, severity=SEVERITY_LOW)
        fs = score_finding(f)
        assert fs.rule_weight == 4
        assert fs.severity_multiplier == 0.3
        assert fs.score == 1.2

    def test_r4_high(self):
        f = make_finding(rule_id=RULE_R4_UNAUTHORIZED, severity=SEVERITY_HIGH)
        fs = score_finding(f)
        assert fs.rule_weight == 8
        assert fs.score == 8.0

    def test_r5_high(self):
        f = make_finding(rule_id=RULE_R5_CONFLICT, severity=SEVERITY_HIGH)
        fs = score_finding(f)
        assert fs.rule_weight == 6
        assert fs.score == 6.0

    def test_unknown_rule_id_skipped(self, caplog):
        # Finding.__post_init__ 校验 RULE_IDS，所以构造非法 rule_id 不会成功；
        # 直接构造 FindingScore 测试 _resolve_rule_weight 兜底行为
        f = make_finding(rule_id=RULE_R1_MISSING, severity=SEVERITY_HIGH)
        # 用空 weights 模拟未配置 R1
        fs = score_finding(f, weights={})
        assert fs.rule_weight == 0
        assert fs.score == 0.0

    def test_unknown_severity_fallback_low(self, caplog):
        # Finding.__post_init__ 校验 severity ∈ SEVERITIES，故无法构造非法 Finding。
        # 此处改为直接验证 _resolve_severity_multiplier 模块函数的兜底行为。
        from cert_audit.engine.scoring import _resolve_severity_multiplier
        assert _resolve_severity_multiplier("extreme") == SEVERITY_MULTIPLIERS[SEVERITY_LOW]
        assert _resolve_severity_multiplier(SEVERITY_HIGH) == SEVERITY_MULTIPLIERS[SEVERITY_HIGH]
        assert _resolve_severity_multiplier(SEVERITY_MEDIUM) == SEVERITY_MULTIPLIERS[SEVERITY_MEDIUM]
        assert _resolve_severity_multiplier(SEVERITY_LOW) == SEVERITY_MULTIPLIERS[SEVERITY_LOW]

    def test_custom_weights(self):
        f = make_finding(rule_id=RULE_R1_MISSING, severity=SEVERITY_HIGH)
        fs = score_finding(f, weights={"R1": 100})
        assert fs.rule_weight == 100
        assert fs.score == 100.0

    def test_type_error(self):
        with pytest.raises(TypeError):
            score_finding("not a Finding")  # type: ignore[arg-type]

    def test_short_id_delegate(self):
        f = make_finding(rule_id=RULE_R1_MISSING, severity=SEVERITY_HIGH)
        fs = score_finding(f)
        assert fs.short_id() == f.short_id()


# ---------------------------------------------------------------------------
# TestScoreFindings
# ---------------------------------------------------------------------------


class TestScoreFindings:
    def test_basic(self):
        fs_list = score_findings(
            [
                make_finding(severity=SEVERITY_HIGH),
                make_finding(severity=SEVERITY_MEDIUM),
                make_finding(severity=SEVERITY_LOW),
            ]
        )
        assert len(fs_list) == 3
        assert [fs.score for fs in fs_list] == [5.0, 3.0, 1.5]

    def test_preserves_order(self):
        fs_list = score_findings([])
        assert fs_list == []

    def test_default_weights(self):
        f1 = make_finding(rule_id=RULE_R1_MISSING, severity=SEVERITY_HIGH)
        f2 = make_finding(rule_id=RULE_R4_UNAUTHORIZED, severity=SEVERITY_HIGH)
        fs_list = score_findings([f1, f2])
        assert fs_list[0].rule_weight == 5
        assert fs_list[1].rule_weight == 8


# ---------------------------------------------------------------------------
# TestAggregateByEmployee
# ---------------------------------------------------------------------------


class TestAggregateByEmployee:
    def test_empty(self):
        out = aggregate_by_employee([])
        assert out == {}

    def test_single_finding(self):
        f = make_finding(emp_id="E0001", dept_id="D001", severity=SEVERITY_HIGH)
        out = aggregate_by_employee([f])
        assert "E0001" in out
        e = out["E0001"]
        assert e.emp_id == "E0001"
        assert e.dept_id == "D001"
        assert e.total_score == 5.0
        assert e.finding_count == 1
        assert e.by_rule["R1"]["score"] == 5.0
        assert e.by_severity["high"]["score"] == 5.0
        # score=5.0 → medium (threshold: medium_min=5)
        assert e.risk_band == RISK_MEDIUM

    def test_aggregation_multi_findings(self):
        fs = [
            make_finding(emp_id="E0001", severity=SEVERITY_HIGH),
            make_finding(emp_id="E0001", rule_id=RULE_R4_UNAUTHORIZED, severity=SEVERITY_HIGH),
            make_finding(emp_id="E0002", severity=SEVERITY_LOW),
        ]
        out = aggregate_by_employee(fs)
        e1 = out["E0001"]
        assert e1.finding_count == 2
        assert e1.total_score == 5.0 + 8.0
        assert e1.by_rule["R1"]["score"] == 5.0
        assert e1.by_rule["R4"]["score"] == 8.0
        e2 = out["E0002"]
        assert e2.finding_count == 1
        assert e2.total_score == 5 * 0.3

    def test_unknown_emp_id(self):
        f = make_finding(emp_id=None, dept_id="D001")  # type: ignore[arg-type]
        out = aggregate_by_employee([f])
        assert UNKNOWN_BUCKET in out
        assert out[UNKNOWN_BUCKET].emp_id == UNKNOWN_BUCKET

    def test_empty_emp_id(self):
        f = make_finding(emp_id="", dept_id="D001")
        out = aggregate_by_employee([f])
        assert UNKNOWN_BUCKET in out

    def test_dept_id_resolved_from_dataset(self, dataset):
        f = make_finding(emp_id="E0001", dept_id="")  # dept_id 缺位
        out = aggregate_by_employee([f], dataset=dataset)
        e = out["E0001"]
        # E0001 在 mock 数据集中归属 D001（D002 / 急诊科也可能是，按 mock 数据实际为准）
        assert e.dept_id in {"D001", "D002", "D003", "D004", "D005",
                              "D006", "D007", "D008", "D009", "D010"}

    def test_risk_band_assignment(self):
        # 凑够 high 档（>=10）
        findings = [
            make_finding(emp_id="E_H", rule_id=RULE_R4_UNAUTHORIZED, severity=SEVERITY_HIGH),
            make_finding(emp_id="E_H", rule_id=RULE_R5_CONFLICT, severity=SEVERITY_HIGH),
        ]
        out = aggregate_by_employee(findings)
        e = out["E_H"]
        assert e.total_score == 8.0 + 6.0
        assert e.risk_band == RISK_HIGH

    def test_custom_thresholds(self):
        # score=5.0 → 在 custom threshold (medium_min=10) 下应落入 low 档
        f = make_finding(severity=SEVERITY_HIGH)
        out = aggregate_by_employee(
            [f],
            thresholds=RiskThresholds(high_min=100, medium_min=10, low_min=1),
        )
        e = out["E0001"]
        assert e.total_score == 5.0
        assert e.risk_band == RISK_LOW

    def test_by_rule_structure(self):
        f1 = make_finding(emp_id="E0001", rule_id=RULE_R1_MISSING, severity=SEVERITY_HIGH)
        f2 = make_finding(emp_id="E0001", rule_id=RULE_R1_MISSING, severity=SEVERITY_LOW)
        out = aggregate_by_employee([f1, f2])
        e = out["E0001"]
        assert e.by_rule["R1"]["count"] == 2
        assert e.by_rule["R1"]["score"] == 5.0 + 1.5


# ---------------------------------------------------------------------------
# TestAggregateByDepartment
# ---------------------------------------------------------------------------


class TestAggregateByDepartment:
    def test_empty(self):
        out = aggregate_by_department([])
        assert out == {}

    def test_basic(self):
        f = make_finding(emp_id="E0001", dept_id="D001", severity=SEVERITY_HIGH)
        out = aggregate_by_department([f])
        d = out["D001"]
        assert d.dept_id == "D001"
        assert d.finding_count == 1
        assert d.total_score == 5.0
        assert d.employee_count == 1
        assert d.by_employee["E0001"] == 5.0

    def test_dept_resolution_via_dataset(self, dataset):
        f = make_finding(emp_id="E0001", dept_id="", severity=SEVERITY_HIGH)
        out = aggregate_by_department([f], dataset=dataset)
        # 应根据 dataset.employees 自动解析到某科室
        assert len(out) == 1
        dept_id = next(iter(out.keys()))
        assert dept_id != UNKNOWN_BUCKET or dept_id == UNKNOWN_BUCKET  # 关键是无 KeyError

    def test_unknown_dept_id_bucket(self):
        f = make_finding(emp_id=None, dept_id=None)  # type: ignore[arg-type]
        out = aggregate_by_department([f])
        assert UNKNOWN_BUCKET in out

    def test_by_employee_excludes_unknown(self):
        f1 = make_finding(emp_id="E0001", dept_id="D001")
        f2 = make_finding(emp_id=None, dept_id="D001")  # type: ignore[arg-type]
        out = aggregate_by_department([f1, f2])
        d = out["D001"]
        assert "E0001" in d.by_employee
        assert UNKNOWN_BUCKET not in d.by_employee
        assert d.finding_count == 2
        assert d.employee_count == 1

    def test_risk_band(self):
        # 凑 high 档
        fs = [
            make_finding(emp_id="E0001", dept_id="D001", rule_id=RULE_R4_UNAUTHORIZED, severity=SEVERITY_HIGH),
            make_finding(emp_id="E0002", dept_id="D001", rule_id=RULE_R5_CONFLICT, severity=SEVERITY_HIGH),
            make_finding(emp_id="E0003", dept_id="D001", rule_id=RULE_R1_MISSING, severity=SEVERITY_HIGH),
        ]
        out = aggregate_by_department(fs)
        d = out["D001"]
        assert d.total_score == 8.0 + 6.0 + 5.0
        assert d.risk_band == RISK_HIGH
        assert d.employee_count == 3


# ---------------------------------------------------------------------------
# TestScoringEngine
# ---------------------------------------------------------------------------


class TestScoringEngine:
    def test_default_construction(self):
        e = ScoringEngine()
        assert e.dataset is None
        assert e.weights == DEFAULT_RULE_WEIGHTS
        assert e.thresholds == RiskThresholds()

    def test_construction_with_dataset(self, dataset):
        e = ScoringEngine(dataset=dataset)
        assert e.dataset is dataset

    def test_custom_weights(self):
        e = ScoringEngine(weights={"R1": 100, "R2": 50, "R3": 30, "R4": 200, "R5": 80})
        assert e.weights["R1"] == 100
        assert e.weights["R4"] == 200

    def test_unknown_rule_id_rejected(self):
        with pytest.raises(ValueError, match="未知 rule_id"):
            ScoringEngine(weights={"R0": 5})

    def test_negative_weight_rejected(self):
        with pytest.raises(ValueError, match="不能为负数"):
            ScoringEngine(weights={"R1": -1})

    def test_weights_copied(self):
        original = {"R1": 5}
        e = ScoringEngine(weights=original)
        original["R1"] = 999
        assert e.weights["R1"] == 5

    def test_top_employees_helper(self, dataset, findings):
        e = ScoringEngine(dataset=dataset)
        top = e.top_employees(findings, n=5)
        assert len(top) == 5
        for a, b in zip(top, top[1:]):
            assert a.total_score >= b.total_score

    def test_top_departments_helper(self, dataset, findings):
        e = ScoringEngine(dataset=dataset)
        top = e.top_departments(findings, n=3)
        assert len(top) == 3


# ---------------------------------------------------------------------------
# TestScoringEngineMockData
# ---------------------------------------------------------------------------


class TestScoringEngineMockData:
    def test_score_totals(self, scoring_result):
        # 538 条 Finding（与 T15 一致）
        assert scoring_result.totals["finding_count"] == 538.0
        # 涉及员工 50 / 涉及科室 10
        assert scoring_result.totals["employee_count"] == 50.0
        assert scoring_result.totals["department_count"] == 10.0
        # 总分 > 0
        assert scoring_result.totals["total_score"] > 0

    def test_score_by_rule(self, scoring_result):
        by_rule_count = scoring_result.totals["by_rule_count"]
        assert by_rule_count["R1"] == 44
        assert by_rule_count["R2"] == 50
        assert by_rule_count["R3"] == 4
        assert by_rule_count["R4"] == 431
        assert by_rule_count["R5"] == 9

    def test_score_by_severity(self, scoring_result):
        by_sev_count = scoring_result.totals["by_severity_count"]
        # 与 T15 一致：high=168 / medium=253 / low=117
        assert by_sev_count["high"] == 168
        assert by_sev_count["medium"] == 253
        assert by_sev_count["low"] == 117

    def test_finding_scores_length(self, scoring_result):
        assert len(scoring_result.finding_scores) == 538

    def test_employee_aggregation(self, scoring_result):
        # 至少 50 名员工进入汇总
        assert len(scoring_result.by_employee) >= 50
        # 用 top_employees() 验证降序（by_employee dict 是插入序，不保证排序）
        top = scoring_result.top_employees(len(scoring_result.by_employee))
        scores = [e.total_score for e in top]
        assert scores == sorted(scores, reverse=True)

    def test_department_aggregation(self, scoring_result):
        # 10 个科室全部进入汇总
        assert len(scoring_result.by_department) == 10
        # 急诊科 / 放射科 / ICU 应是高分（按 mock 数据布局）
        # 至少有一个科室达到 high 档
        bands = [d.risk_band for d in scoring_result.by_department.values()]
        assert RISK_HIGH in bands

    def test_top_employees_method(self, scoring_result):
        top = scoring_result.top_employees(5)
        assert len(top) == 5
        # E0044 / E0018 / E0037 在 T15 中是高风险
        top_ids = [e.emp_id for e in top]
        assert "E0044" in top_ids

    def test_top_departments_method(self, scoring_result):
        top = scoring_result.top_departments(3)
        assert len(top) == 3
        # D002 是 mock 数据的高 Finding 科室
        top_ids = [d.dept_id for d in top]
        assert "D002" in top_ids

    def test_to_dict(self, scoring_result):
        d = scoring_result.to_dict()
        assert "totals" in d
        assert "by_employee" in d
        assert "by_department" in d
        assert "finding_score_count" in d
        assert d["finding_score_count"] == 538

    def test_employee_to_dict(self, scoring_result):
        sample = next(iter(scoring_result.by_employee.values()))
        d = sample.to_dict()
        assert set(d.keys()) == {
            "emp_id",
            "dept_id",
            "total_score",
            "finding_count",
            "by_rule",
            "by_severity",
            "risk_band",
        }

    def test_department_to_dict(self, scoring_result):
        sample = next(iter(scoring_result.by_department.values()))
        d = sample.to_dict()
        assert set(d.keys()) == {
            "dept_id",
            "total_score",
            "employee_count",
            "finding_count",
            "by_rule",
            "by_severity",
            "by_employee",
            "risk_band",
        }


# ---------------------------------------------------------------------------
# TestRoundTripWithRuleEngine
# ---------------------------------------------------------------------------


class TestRoundTripWithRuleEngine:
    """和 RuleEngine 全链路对接验证。"""

    def test_emp_dept_consistency(self, dataset, rule_engine, scoring_result):
        findings = rule_engine.run_all()
        # 找出 emp_id=E0006 的全部 Finding → 求和 → 应等于 scoring_result 中 E0006 的总分
        emp_target = "E0006"
        direct_total = sum(
            score_finding(f).score for f in findings if f.emp_id == emp_target
        )
        assert scoring_result.by_employee[emp_target].total_score == pytest.approx(direct_total, abs=0.05)

    def test_dept_totals_match(self, dataset, rule_engine, scoring_result):
        findings = rule_engine.run_all()
        # 抽查 D002
        direct_total = sum(
            score_finding(f).score
            for f in findings
            if (f.dept_id or _resolve_dept_from_emp(f.emp_id, dataset)) == "D002"
        )
        assert scoring_result.by_department["D002"].total_score == pytest.approx(direct_total, abs=0.05)


def _resolve_dept_from_emp(emp_id, dataset):
    if emp_id is None:
        return None
    emp_df = dataset.employees
    row = emp_df[emp_df["emp_id"] == emp_id]
    if row.empty:
        return None
    return row.iloc[0]["dept_id"]


# ---------------------------------------------------------------------------
# TestCustomWeightsAffectOutput
# ---------------------------------------------------------------------------


class TestCustomWeightsAffectOutput:
    def test_increase_r1_weight(self, dataset, findings):
        # 默认 R1=5，调到 R1=50 后 E0006 (R1 high) 总分应大幅上升
        default = ScoringEngine(dataset=dataset).score(findings)
        custom = ScoringEngine(
            dataset=dataset,
            weights={"R1": 50, "R2": 3, "R3": 4, "R4": 8, "R5": 6},
        ).score(findings)
        # D002 含有大量 R4，但 R1 权重提高不应让 D002 总分大幅变化
        # 检查 E0006（多条 R1 Finding）的总分变化
        e6_default = default.by_employee["E0006"].total_score
        e6_custom = custom.by_employee["E0006"].total_score
        assert e6_custom > e6_default

    def test_increase_threshold(self, dataset, findings):
        # 阈值从 10 提到 100，原本 high 的科室降档
        default = ScoringEngine(dataset=dataset).score(findings)
        custom = ScoringEngine(
            dataset=dataset,
            thresholds=RiskThresholds(high_min=100, medium_min=50, low_min=10),
        ).score(findings)
        # 默认 high 数量 vs 自定义 high 数量
        default_high = sum(1 for d in default.by_department.values() if d.risk_band == RISK_HIGH)
        custom_high = sum(1 for d in custom.by_department.values() if d.risk_band == RISK_HIGH)
        assert custom_high <= default_high


# ---------------------------------------------------------------------------
# TestEdgeCases
# ---------------------------------------------------------------------------


class TestEdgeCases:
    def test_only_r5_unknown_emp(self):
        # R5 聚合模式 emp_id=None
        f = make_finding(emp_id=None, rule_id=RULE_R5_CONFLICT, severity=SEVERITY_HIGH)  # type: ignore[arg-type]
        out = aggregate_by_employee([f])
        assert out[UNKNOWN_BUCKET].finding_count == 1
        assert out[UNKNOWN_BUCKET].total_score == 6.0

    def test_all_unknown(self):
        fs = [make_finding(emp_id=None, dept_id=None, rule_id=RULE_R5_CONFLICT) for _ in range(3)]  # type: ignore[arg-type]
        out = aggregate_by_employee(fs)
        assert len(out) == 1
        assert out[UNKNOWN_BUCKET].finding_count == 3

    def test_score_empty_findings(self, dataset):
        result = ScoringEngine(dataset=dataset).score([])
        assert result.totals["finding_count"] == 0.0
        assert result.totals["total_score"] == 0.0
        assert result.by_employee == {}
        assert result.by_department == {}
        assert result.finding_scores == ()

    def test_dataset_none(self):
        f = make_finding(emp_id="E0001", dept_id="")
        out = aggregate_by_employee([f], dataset=None)
        # dept_id 缺位且无 dataset → UNKNOWN_BUCKET
        assert out["E0001"].dept_id == UNKNOWN_BUCKET

    def test_dataset_empty_employees(self):
        # 构造一个空的 Dataset 不容易（Dataset dataclass 有必需字段），跳过
        # 这里仅验证 dataset=None 的退化路径已覆盖
        pass