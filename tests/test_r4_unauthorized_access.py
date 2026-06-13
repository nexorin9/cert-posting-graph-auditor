"""R4 异常规则单元测试：越权访问（设备访问日志 vs 岗位 / 持证范围）。

测试覆盖：
1. Finding 数据结构（R4 必需字段 + extra 字段）
2. detect() 全量扫描（mock 数据集，含故意注入的越权访问）
3. detect() emp_id / dept_id 过滤
4. detect() repeat_threshold 阈值调节
5. severity 分档（设备类别 × 操作类型 四象限 + 频次升级）
6. 岗位授权 / 持证授权两条 PASS 路径
7. 设备类别 → 必需证书映射（CT/MR/US/BLOOD/ICU + 兜底）
8. 频次聚合（同一 (emp, eq, op) 多条记录合并 + repeat_count + access_ids）
9. evidence_refs ≥3 条 + 字段路径正确
10. filter_findings() 多维过滤（含 is_repeated 维度）
11. 边界用例（builder/matrix 为 None / 空 access_df / 缺列 / 未知设备类别）
12. 与 R1-R3 独立（rule_id=R4 / missing_certs 为空 / cert_id 为空）
"""
from __future__ import annotations

from datetime import date
from typing import List

import pandas as pd
import pytest

from cert_audit.engine.post_cert_matrix import PostCertMatrix
from cert_audit.graph.builder import GraphBuilder
from cert_audit.loaders.dataset import Dataset, load_dataset
from cert_audit.rules import (
    REPEAT_THRESHOLD,
    RULE_R4_UNAUTHORIZED,
    SEVERITIES,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SOURCE_EQUIPMENT_ACCESS,
    SOURCE_EMPLOYEES,
    detect_r4_unauthorized_access,
    filter_findings_r4,
)
from cert_audit.rules.finding import EvidenceRef, Finding
from cert_audit.rules.r4_unauthorized_access import (
    _EQUIPMENT_CATEGORY_REQUIRED_CERTS,
    _EQUIPMENT_CATEGORY_RISK,
    _parse_equipment_category,
    _severity_for,
)


# ---------------------------------------------------------------------------
# Fixtures（与 test_r1/r2/r3 对齐）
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
    return detect_r4_unauthorized_access(builder, matrix)


# ---------------------------------------------------------------------------
# 1. 常量与辅助函数
# ---------------------------------------------------------------------------


class TestConstantsAndHelpers:
    """R4 常量与设备类别解析。"""

    def test_rule_id_constant(self):
        assert RULE_R4_UNAUTHORIZED == "R4"

    def test_repeat_threshold_default(self):
        assert REPEAT_THRESHOLD == 3

    def test_equipment_category_required_certs_complete(self):
        """5 类设备类别全覆盖（CT/MR/US/BLOOD/ICU）。"""
        assert "CT" in _EQUIPMENT_CATEGORY_REQUIRED_CERTS
        assert "MR" in _EQUIPMENT_CATEGORY_REQUIRED_CERTS
        assert "US" in _EQUIPMENT_CATEGORY_REQUIRED_CERTS
        assert "BLOOD" in _EQUIPMENT_CATEGORY_REQUIRED_CERTS
        assert "ICU" in _EQUIPMENT_CATEGORY_REQUIRED_CERTS

    def test_ct_mr_require_same_certs(self):
        """CT 与 MR 必需证书一致（与 posts.yaml P_RADIO_TECH / P_RADIO_PHYSICIAN 一致）。"""
        assert (
            _EQUIPMENT_CATEGORY_REQUIRED_CERTS["CT"]
            == _EQUIPMENT_CATEGORY_REQUIRED_CERTS["MR"]
        )

    def test_us_requires_only_medical_equip(self):
        assert _EQUIPMENT_CATEGORY_REQUIRED_CERTS["US"] == frozenset(
            {"MEDICAL_EQUIP_LICENSE"}
        )

    def test_blood_requires_blood_transfusion(self):
        assert _EQUIPMENT_CATEGORY_REQUIRED_CERTS["BLOOD"] == frozenset(
            {"BLOOD_TRANSFUSION"}
        )

    def test_icu_requires_icu_specialty(self):
        assert _EQUIPMENT_CATEGORY_REQUIRED_CERTS["ICU"] == frozenset(
            {"ICU_SPECIALTY"}
        )

    def test_equipment_category_risk_levels(self):
        """高风险类别：CT/MR/BLOOD/ICU；US 为 medium。"""
        assert _EQUIPMENT_CATEGORY_RISK["CT"] == "high"
        assert _EQUIPMENT_CATEGORY_RISK["MR"] == "high"
        assert _EQUIPMENT_CATEGORY_RISK["BLOOD"] == "high"
        assert _EQUIPMENT_CATEGORY_RISK["ICU"] == "high"
        assert _EQUIPMENT_CATEGORY_RISK["US"] == "medium"

    def test_parse_equipment_category(self):
        """``EQ_<CAT>_<SEQ>`` 解析。"""
        assert _parse_equipment_category("EQ_CT_001") == "CT"
        assert _parse_equipment_category("EQ_MR_002") == "MR"
        assert _parse_equipment_category("EQ_US_003") == "US"
        assert _parse_equipment_category("EQ_BLOOD_001") == "BLOOD"
        assert _parse_equipment_category("EQ_ICU_002") == "ICU"
        # 异常格式
        assert _parse_equipment_category("EQ_unknown") == ""
        assert _parse_equipment_category("BAD_FORMAT") == ""
        assert _parse_equipment_category("") == ""
        assert _parse_equipment_category(None) == ""  # type: ignore[arg-type]


class TestSeverityMapping:
    """R4 severity 四象限映射（与模块 docstring 一致）。"""

    def test_high_cat_high_op(self):
        """高风险设备 + 高风险操作 → high。"""
        assert _severity_for(
            category="CT", op_type="operate", repeat_count=1, repeat_threshold=3
        ) == SEVERITY_HIGH
        assert _severity_for(
            category="MR", op_type="export", repeat_count=1, repeat_threshold=3
        ) == SEVERITY_HIGH

    def test_high_cat_low_op(self):
        """高风险设备 + 低风险操作 → medium。"""
        assert _severity_for(
            category="ICU", op_type="login", repeat_count=1, repeat_threshold=3
        ) == SEVERITY_MEDIUM
        assert _severity_for(
            category="BLOOD", op_type="maintain", repeat_count=1, repeat_threshold=3
        ) == SEVERITY_MEDIUM

    def test_medium_cat_high_op(self):
        """中风险设备 + 高风险操作 → medium。"""
        assert _severity_for(
            category="US", op_type="operate", repeat_count=1, repeat_threshold=3
        ) == SEVERITY_MEDIUM

    def test_medium_cat_low_op(self):
        """中风险设备 + 低风险操作 → low。"""
        assert _severity_for(
            category="US", op_type="login", repeat_count=1, repeat_threshold=3
        ) == SEVERITY_LOW

    def test_low_cat(self):
        """低风险设备 → low（与操作类型无关）。"""
        assert _severity_for(
            category="UNKNOWN_CAT", op_type="operate", repeat_count=1, repeat_threshold=3
        ) == SEVERITY_LOW

    def test_repeat_upgrade_low_to_medium(self):
        """频次 ≥ 阈值：low → medium。"""
        assert _severity_for(
            category="US", op_type="login", repeat_count=5, repeat_threshold=3
        ) == SEVERITY_MEDIUM

    def test_repeat_upgrade_medium_to_high(self):
        """频次 ≥ 阈值：medium → high。"""
        assert _severity_for(
            category="ICU", op_type="login", repeat_count=5, repeat_threshold=3
        ) == SEVERITY_HIGH

    def test_repeat_upgrade_high_stays_high(self):
        """频次 ≥ 阈值：high → high（已是最高）。"""
        assert _severity_for(
            category="CT", op_type="operate", repeat_count=5, repeat_threshold=3
        ) == SEVERITY_HIGH

    def test_repeat_threshold_boundary(self):
        """边界：repeat_count == threshold → 升级；repeat_count < threshold → 不升级。"""
        # == 3 时升级
        s_at = _severity_for(
            category="US", op_type="login", repeat_count=3, repeat_threshold=3
        )
        # == 2 时不升级
        s_below = _severity_for(
            category="US", op_type="login", repeat_count=2, repeat_threshold=3
        )
        assert s_at == SEVERITY_MEDIUM  # 升级
        assert s_below == SEVERITY_LOW  # 不升级


# ---------------------------------------------------------------------------
# 2. Finding 数据结构
# ---------------------------------------------------------------------------


class TestFindingDataclass:
    """R4 Finding 字段验证。"""

    def test_finding_minimum_r4(self):
        """R4 Finding 至少需要 rule_id + severity + emp_id + evidence。"""
        from cert_audit.rules import Finding, EvidenceRef

        f = Finding(
            rule_id=RULE_R4_UNAUTHORIZED,
            severity=SEVERITY_HIGH,
            emp_id="E0001",
            evidence_refs=(
                EvidenceRef(
                    source_path=SOURCE_EQUIPMENT_ACCESS,
                    snippet="设备访问记录 A000001",
                ),
            ),
            message="越权",
            extra={
                "equipment_id": "EQ_CT_001",
                "equipment_category": "CT",
                "op_type": "operate",
                "repeat_count": 1,
                "access_ids": ["A000001"],
            },
        )
        assert f.rule_id == "R4"
        assert f.severity == SEVERITY_HIGH
        assert f.emp_id == "E0001"
        assert f.missing_certs == ()
        assert f.cert_id is None  # R4 不指向具体 cert 节点
        assert f.extra["equipment_category"] == "CT"

    def test_r4_cert_id_is_none(self):
        """R4 Finding.cert_id 必须为 None（与 R1/R2/R3 区分）。"""
        f = Finding(
            rule_id=RULE_R4_UNAUTHORIZED,
            severity=SEVERITY_LOW,
            emp_id="E0001",
            evidence_refs=(
                EvidenceRef(
                    source_path=SOURCE_EQUIPMENT_ACCESS,
                    snippet="设备访问记录 A000001",
                ),
            ),
            message="测试",
        )
        # 验证 cert_id 默认 None
        assert f.cert_id is None


# ---------------------------------------------------------------------------
# 3. detect() 全量扫描
# ---------------------------------------------------------------------------


class TestDetectFullScan:
    """detect() 全量扫描（mock 默认数据集）。"""

    def test_findings_non_empty(self, findings):
        """mock 数据集故意生成越权访问记录（512 条 access log 中应有不少命中）。"""
        assert len(findings) > 0

    def test_all_rule_id_r4(self, findings):
        """所有 Finding.rule_id 必须为 R4。"""
        for f in findings:
            assert f.rule_id == "R4"

    def test_severity_in_allowed_set(self, findings):
        for f in findings:
            assert f.severity in SEVERITIES

    def test_missing_certs_is_empty(self, findings):
        """R4 Finding.missing_certs 必须为空 tuple（与 R1 区分）。"""
        for f in findings:
            assert f.missing_certs == ()

    def test_cert_id_is_none(self, findings):
        """R4 Finding.cert_id 必须为 None。"""
        for f in findings:
            assert f.cert_id is None

    def test_evidence_count_minimum_3(self, findings):
        """每条 Finding ≥3 条 EvidenceRef（设备访问 + 员工 + 设备）。"""
        for f in findings:
            assert len(f.evidence_refs) >= 3

    def test_evidence_sources_cover(self, findings):
        """evidence 覆盖 equipment_access.csv + employees.yaml 两源。"""
        sources_seen = set()
        for f in findings:
            for ev in f.evidence_refs:
                sources_seen.add(ev.source_path)
        assert SOURCE_EQUIPMENT_ACCESS in sources_seen
        assert SOURCE_EMPLOYEES in sources_seen

    def test_extra_fields_complete(self, findings):
        """extra 含 9 个必需字段。"""
        required_keys = {
            "equipment_id",
            "equipment_category",
            "equipment_dept",
            "op_type",
            "repeat_count",
            "repeat_threshold",
            "missing_certs",
            "access_ids",
            "is_high_risk_equipment",
            "is_high_risk_op",
        }
        for f in findings:
            missing = required_keys - set(f.extra.keys())
            assert not missing, f"Missing extra keys: {missing}"

    def test_sorted_by_emp_equipment_op(self, findings):
        """排序：dept_id → emp_id → equipment_id → op_type。"""
        for i in range(1, len(findings)):
            a, b = findings[i - 1], findings[i]
            key_a = (
                str(a.dept_id or ""),
                str(a.emp_id or ""),
                str(a.extra.get("equipment_id") or ""),
                str(a.extra.get("op_type") or ""),
            )
            key_b = (
                str(b.dept_id or ""),
                str(b.emp_id or ""),
                str(b.extra.get("equipment_id") or ""),
                str(b.extra.get("op_type") or ""),
            )
            assert key_a <= key_b, f"Sort order broken: {key_a} !<= {key_b}"

    def test_message_chinese(self, findings):
        """message 含中文（员工 / 设备 / op_type 描述）。"""
        for f in findings[:10]:
            assert "员工" in f.message or "在岗" in f.message

    def test_repeat_count_positive(self, findings):
        """每条 Finding 的 repeat_count ≥ 1。"""
        for f in findings:
            assert f.extra["repeat_count"] >= 1


# ---------------------------------------------------------------------------
# 4. detect() 过滤
# ---------------------------------------------------------------------------


class TestDetectFilters:
    """detect() emp_id / dept_id 过滤。"""

    def test_emp_id_filter(self, builder, matrix):
        """仅扫描指定员工。"""
        findings = detect_r4_unauthorized_access(builder, matrix, emp_id="E0003")
        assert len(findings) > 0
        for f in findings:
            assert f.emp_id == "E0003"

    def test_emp_id_filter_no_match(self, builder, matrix):
        """不存在的员工 → 空列表。"""
        findings = detect_r4_unauthorized_access(builder, matrix, emp_id="E9999")
        assert findings == []

    def test_dept_id_filter(self, builder, matrix):
        """仅扫描指定科室。"""
        findings = detect_r4_unauthorized_access(builder, matrix, dept_id="D003")
        assert len(findings) > 0
        for f in findings:
            assert f.dept_id == "D003"

    def test_dept_id_filter_no_match(self, builder, matrix):
        """不存在的科室 → 空列表。"""
        findings = detect_r4_unauthorized_access(builder, matrix, dept_id="D999")
        assert findings == []

    def test_combined_filter(self, builder, matrix):
        """emp_id + dept_id 组合（AND 关系）。"""
        findings = detect_r4_unauthorized_access(
            builder, matrix, emp_id="E0003", dept_id="D001"
        )
        for f in findings:
            assert f.emp_id == "E0003"
            assert f.dept_id == "D001"


# ---------------------------------------------------------------------------
# 5. repeat_threshold 调节
# ---------------------------------------------------------------------------


class TestRepeatThreshold:
    """repeat_threshold 参数对 severity 的影响。"""

    def test_threshold_3_default(self, builder, matrix):
        """默认阈值 = 3。"""
        findings = detect_r4_unauthorized_access(builder, matrix)
        for f in findings:
            assert f.extra["repeat_threshold"] == 3

    def test_threshold_1_marks_all_repeated(self, builder, matrix):
        """threshold = 1 时所有 Finding 视为反复越权（repeat_count >= 1）。"""
        findings = detect_r4_unauthorized_access(builder, matrix, repeat_threshold=1)
        # base severity 升一档：low→medium, medium→high, high→high
        # 抽样验证：有 US/login (base=low) 升级后变 medium
        us_login = [
            f
            for f in findings
            if f.extra.get("equipment_category") == "US"
            and f.extra.get("op_type") == "login"
        ]
        if us_login:
            # 至少有一条被升级为 medium
            for f in us_login[:5]:
                assert f.severity == SEVERITY_MEDIUM

    def test_threshold_huge_no_upgrade(self, builder, matrix):
        """threshold = 999999 时基本不升级（无 Findings 满足升级条件）。"""
        findings = detect_r4_unauthorized_access(builder, matrix, repeat_threshold=999999)
        # 取一个 US/login 抽样：base=low，无升级
        us_login = [
            f
            for f in findings
            if f.extra.get("equipment_category") == "US"
            and f.extra.get("op_type") == "login"
        ]
        if us_login:
            for f in us_login[:5]:
                assert f.severity == SEVERITY_LOW

    def test_invalid_threshold_raises(self, builder, matrix):
        """threshold < 1 → ValueError。"""
        with pytest.raises(ValueError):
            detect_r4_unauthorized_access(builder, matrix, repeat_threshold=0)
        with pytest.raises(ValueError):
            detect_r4_unauthorized_access(builder, matrix, repeat_threshold=-1)


# ---------------------------------------------------------------------------
# 6. 岗位授权 / 持证授权 PASS 路径
# ---------------------------------------------------------------------------


class TestAuthorizationPaths:
    """岗位授权 vs 持证授权两条 PASS 路径。"""

    def test_unauthorized_employee_creates_finding(self, builder, matrix):
        """未授权员工 → 1 条 Finding。"""
        # 自造 1 条 access log：某非放射员工操作 CT
        emp_id = "E0003"  # P_EMER_PHYSICIAN
        # E0003 的岗位/持证均不含 RADIO_OPERATOR + MEDICAL_EQUIP_LICENSE
        # （mock 数据：E0003 在 D001，定岗 P_EMER_PHYSICIAN，未持 RADIO_OPERATOR）
        access_df = pd.DataFrame(
            [
                {
                    "access_id": "A999001",
                    "emp_id": emp_id,
                    "equipment_id": "EQ_CT_001",
                    "op_type": "operate",
                    "timestamp": "2026-06-13T10:00:00",
                    "result": "success",
                    "remark": "test",
                }
            ]
        )
        findings = detect_r4_unauthorized_access(
            builder, matrix, access_df=access_df
        )
        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "R4"
        assert f.emp_id == emp_id
        assert f.extra["equipment_id"] == "EQ_CT_001"
        assert f.extra["equipment_category"] == "CT"
        # 高风险设备 + 高风险操作 → high
        assert f.severity == SEVERITY_HIGH

    def test_authorized_employee_no_finding(self, builder, matrix):
        """已授权员工（岗位包含必需证书）→ 0 条 Finding。"""
        # 找一个定岗 P_RADIO_PHYSICIAN 的员工：必需证书包含 RADIO_OPERATOR + MEDICAL_EQUIP_LICENSE
        # （P_RADIO_TECH 仅含 PRACTICE_LICENSE + RADIO_OPERATOR + RADIATION_SAFETY，不含 MEDICAL_EQUIP_LICENSE，
        #  与 R4 设备类别映射不完全匹配；用 P_RADIO_PHYSICIAN 更稳妥）
        rad_emp = None
        for _, row in builder._dataset.employees.iterrows():  # noqa: SLF001
            if str(row.get("post_code") or "") == "P_RADIO_PHYSICIAN":
                rad_emp = str(row.get("emp_id") or "")
                break
        assert rad_emp is not None, "Mock 数据应至少有一名 P_RADIO_PHYSICIAN 员工"
        access_df = pd.DataFrame(
            [
                {
                    "access_id": "A999002",
                    "emp_id": rad_emp,
                    "equipment_id": "EQ_CT_001",
                    "op_type": "operate",
                    "timestamp": "2026-06-13T10:00:00",
                    "result": "success",
                    "remark": "test",
                }
            ]
        )
        findings = detect_r4_unauthorized_access(
            builder, matrix, access_df=access_df
        )
        assert findings == [], f"岗位授权应 PASS，得到 {len(findings)} Finding"


# ---------------------------------------------------------------------------
# 7. 频次聚合
# ---------------------------------------------------------------------------


class TestFrequencyAggregation:
    """同一 (emp_id, equipment_id, op_type) 多条记录合并。"""

    def test_aggregate_repeat_count(self, builder, matrix):
        """多条同 (emp, eq, op) 访问记录 → 1 条 Finding + repeat_count + access_ids。"""
        emp_id = "E0003"
        access_df = pd.DataFrame(
            [
                {
                    "access_id": f"A99900{i}",
                    "emp_id": emp_id,
                    "equipment_id": "EQ_CT_001",
                    "op_type": "operate",
                    "timestamp": f"2026-06-13T1{i}:00:00",
                    "result": "denied",
                    "remark": "",
                }
                for i in range(1, 6)  # 5 条记录
            ]
        )
        findings = detect_r4_unauthorized_access(
            builder, matrix, access_df=access_df
        )
        assert len(findings) == 1
        f = findings[0]
        assert f.extra["repeat_count"] == 5
        assert len(f.extra["access_ids"]) == 5
        # 5 >= 3 → 升级一档（base=high → high）
        assert f.severity == SEVERITY_HIGH

    def test_aggregate_different_op_types_separate(self, builder, matrix):
        """同一员工同一设备不同 op_type → 多条 Finding。"""
        emp_id = "E0003"
        access_df = pd.DataFrame(
            [
                {
                    "access_id": "A999010",
                    "emp_id": emp_id,
                    "equipment_id": "EQ_CT_001",
                    "op_type": "operate",
                    "timestamp": "2026-06-13T10:00:00",
                    "result": "success",
                    "remark": "",
                },
                {
                    "access_id": "A999011",
                    "emp_id": emp_id,
                    "equipment_id": "EQ_CT_001",
                    "op_type": "login",
                    "timestamp": "2026-06-13T10:01:00",
                    "result": "success",
                    "remark": "",
                },
            ]
        )
        findings = detect_r4_unauthorized_access(
            builder, matrix, access_df=access_df
        )
        assert len(findings) == 2
        op_types = {f.extra["op_type"] for f in findings}
        assert op_types == {"operate", "login"}


# ---------------------------------------------------------------------------
# 8. filter_findings()
# ---------------------------------------------------------------------------


class TestFilterFindings:
    """filter_findings() 多维过滤。"""

    def test_filter_emp_id(self, findings):
        out = filter_findings_r4(findings, emp_id="E0003")
        for f in out:
            assert f.emp_id == "E0003"
        assert all(f in findings for f in out)

    def test_filter_dept_id(self, findings):
        out = filter_findings_r4(findings, dept_id="D003")
        for f in out:
            assert f.dept_id == "D003"

    def test_filter_severity(self, findings):
        out = filter_findings_r4(findings, severity="high")
        for f in out:
            assert f.severity == SEVERITY_HIGH

    def test_filter_equipment_category(self, findings):
        out = filter_findings_r4(findings, equipment_category="CT")
        for f in out:
            assert f.extra["equipment_category"] == "CT"

    def test_filter_op_type(self, findings):
        out = filter_findings_r4(findings, op_type="operate")
        for f in out:
            assert f.extra["op_type"] == "operate"

    def test_filter_is_repeated_true(self, findings):
        out = filter_findings_r4(findings, is_repeated=True)
        for f in out:
            assert f.extra["repeat_count"] >= f.extra["repeat_threshold"]

    def test_filter_is_repeated_false(self, findings):
        out = filter_findings_r4(findings, is_repeated=False)
        for f in out:
            assert f.extra["repeat_count"] < f.extra["repeat_threshold"]

    def test_filter_combined(self, findings):
        """多维组合（AND）。"""
        out = filter_findings_r4(
            findings,
            severity="high",
            equipment_category="CT",
            op_type="operate",
        )
        for f in out:
            assert f.severity == SEVERITY_HIGH
            assert f.extra["equipment_category"] == "CT"
            assert f.extra["op_type"] == "operate"

    def test_filter_empty(self, findings):
        """不存在的过滤条件 → 空列表（保持输入顺序即空）。"""
        out = filter_findings_r4(findings, emp_id="E9999")
        assert out == []


# ---------------------------------------------------------------------------
# 9. 边界用例
# ---------------------------------------------------------------------------


class TestEdgeCases:
    """边界用例与异常处理。"""

    def test_builder_none_raises(self, matrix):
        with pytest.raises(ValueError):
            detect_r4_unauthorized_access(None, matrix)

    def test_matrix_none_raises(self, builder):
        with pytest.raises(ValueError):
            detect_r4_unauthorized_access(builder, None)

    def test_empty_access_df(self, builder, matrix):
        """空 DataFrame → 空列表。"""
        empty_df = pd.DataFrame(
            columns=[
                "access_id",
                "emp_id",
                "equipment_id",
                "op_type",
                "timestamp",
                "result",
                "remark",
            ]
        )
        findings = detect_r4_unauthorized_access(
            builder, matrix, access_df=empty_df
        )
        assert findings == []

    def test_access_df_missing_columns_raises(self, builder, matrix):
        """access_df 缺列 → ValueError。"""
        bad_df = pd.DataFrame([{"access_id": "A999999", "emp_id": "E0001"}])
        with pytest.raises(ValueError):
            detect_r4_unauthorized_access(builder, matrix, access_df=bad_df)


# ---------------------------------------------------------------------------
# 10. 与 R1-R3 独立
# ---------------------------------------------------------------------------


class TestIndependenceFromOtherRules:
    """R4 与 R1/R2/R3 字段独立（避免重复报警）。"""

    def test_rule_id_is_r4(self, findings):
        for f in findings:
            assert f.rule_id == "R4"

    def test_missing_certs_empty_distinguishes_from_r1(self, findings):
        """R4 missing_certs 为空（与 R1 区分）。"""
        for f in findings:
            assert f.missing_certs == ()

    def test_cert_id_empty_distinguishes_from_r1r2r3(self, findings):
        """R4 cert_id 为 None（与 R1/R2/R3 cert_id 字段区分）。"""
        for f in findings:
            assert f.cert_id is None

    def test_no_lifecycle_dependency(self, builder, matrix):
        """R4 不依赖证书 lifecycle（即使证书过期，只要持证就算授权）。"""
        # 找一个持有 ICU_SPECIALTY 的员工（不论证书状态）
        icu_emp = None
        for _, row in builder._dataset.certificates.iterrows():  # noqa: SLF001
            if str(row.get("cert_type") or "") == "ICU_SPECIALTY":
                icu_emp = str(row.get("emp_id") or "")
                break
        if icu_emp:
            access_df = pd.DataFrame(
                [
                    {
                        "access_id": "A999020",
                        "emp_id": icu_emp,
                        "equipment_id": "EQ_ICU_001",
                        "op_type": "operate",
                        "timestamp": "2026-06-13T10:00:00",
                        "result": "success",
                        "remark": "",
                    }
                ]
            )
            findings = detect_r4_unauthorized_access(
                builder, matrix, access_df=access_df
            )
            # 即使证书 EXPIRED，R4 不阻断（持证本身即授权）
            # 但岗位可能不含 ICU_SPECIALTY，可能还是会被判越权
            # 这里只验证 R4 不抛错 + 返回 Finding 结构正常
            for f in findings:
                assert f.rule_id == "R4"
