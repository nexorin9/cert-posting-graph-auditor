"""tests/test_rich_report.py — T18 Rich CLI 报告层单元测试。

覆盖范围
--------

* 内部辅助函数：颜色映射 / 截断 / name_lookup
* ``render_main``：Group 渲染 + Panel 数量 + 文本含关键字段
* ``render_dept_panel``：按 dept_id 过滤 + 风险分正确
* ``render_employee_panel``：按 emp_id 过滤 + 风险分正确
* ``render_expiring_panel``：窗口过滤 + 状态标签
* ``print_main``：使用 record=True 的 Console 抓取文本

所有渲染函数均通过 ``Console(record=True, file=StringIO())`` 抓取 ANSI 文本，
去除颜色码后再做断言，避免不同 Rich 版本色码差异导致测试漂移。
"""

from __future__ import annotations

import io
import re
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import List, Optional

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from cert_audit.engine.scoring import (
    DEFAULT_RULE_WEIGHTS,
    RISK_HIGH,
    RISK_LOW,
    RISK_MEDIUM,
    RISK_NONE,
    RiskThresholds,
    ScoringEngine,
    ScoringResult,
)
from cert_audit.reports.rich_report import (
    DEFAULT_TOP_DEPT,
    DEFAULT_TOP_EMPLOYEE,
    DEFAULT_TOP_EXPIRING,
    RISK_COLOR,
    RULE_NAME_ZH,
    SEVERITY_COLOR,
    print_main,
    render_dept_panel,
    render_employee_panel,
    render_expiring_panel,
    render_main,
)
from cert_audit.rules.engine import RuleEngine
from cert_audit.rules.finding import (
    RULE_R1_MISSING,
    RULE_R2_EXPIRED,
    RULE_R3_MISMATCH,
    RULE_R4_UNAUTHORIZED,
    RULE_R5_CONFLICT,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    Finding,
    EvidenceRef,
)


# ---------------------------------------------------------------------------
# ANSI 颜色码去除（rich 在不同版本下色码格式可能不同）
# ---------------------------------------------------------------------------

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")


def strip_ansi(text: str) -> str:
    return ANSI_ESCAPE_RE.sub("", text)


def console_text(panel_or_group) -> str:
    """抓取 Rich 对象渲染出来的纯文本（去除 ANSI 颜色码）。"""
    buf = io.StringIO()
    con = Console(record=True, file=buf, force_terminal=False, width=200)
    con.print(panel_or_group)
    return strip_ansi(buf.getvalue())


# ---------------------------------------------------------------------------
# 假 Finding / Dataset 工厂
# ---------------------------------------------------------------------------


def make_finding(
    *,
    rule_id: str = RULE_R1_MISSING,
    severity: str = SEVERITY_HIGH,
    emp_id: Optional[str] = "E0001",
    post_code: Optional[str] = "P_NURSE_L1",
    dept_id: Optional[str] = "D001",
    cert_type: Optional[str] = "PRACTICE_LICENSE",
    cert_id: Optional[str] = "C00001",
    message: str = "测试 Finding",
    extra: Optional[dict] = None,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        emp_id=emp_id,
        post_code=post_code,
        dept_id=dept_id,
        cert_type=cert_type,
        cert_id=cert_id,
        message=message,
        evidence_refs=(EvidenceRef("certificates.yaml", 1, "test", "cert_id"),),
        suggested_action="测试整改",
        missing_certs=(),
        extra=extra or {},
    )


@dataclass
class FakeDataset:
    """最小可用的 Dataset 替身（仅提供 rich_report 需要的字段）。"""

    employees: object
    departments: object
    posts: object
    certificates: object

    def summary(self) -> dict:
        return {
            "employees": len(self.employees),
            "certificates": len(self.certificates),
            "posts": len(self.posts),
            "departments": len(self.departments),
        }


def make_fake_dataset() -> FakeDataset:
    """构造一份最小可用的假数据集（pandas DataFrame）。"""
    import pandas as pd

    employees = pd.DataFrame(
        [
            {"emp_id": "E0001", "name": "张伟", "dept_id": "D001",
             "post_code": "P_NURSE_L1", "post_start_date": "2020-01-01",
             "status": "active"},
            {"emp_id": "E0002", "name": "李娜", "dept_id": "D002",
             "post_code": "P_PHYSICIAN", "post_start_date": "2019-06-01",
             "status": "active"},
            {"emp_id": "E0003", "name": "王刚", "dept_id": "D001",
             "post_code": "P_RADIO_TECH", "post_start_date": "2018-03-15",
             "status": "active"},
        ]
    )
    departments = pd.DataFrame(
        [
            {"dept_id": "D001", "dept_name": "急诊科", "manager": "E0099",
             "risk_level": "high", "equipment_ids": [], "iso_required": True},
            {"dept_id": "D002", "dept_name": "内科", "manager": "E0098",
             "risk_level": "medium", "equipment_ids": [], "iso_required": True},
        ]
    )
    posts = pd.DataFrame(
        [
            {"post_code": "P_NURSE_L1", "dept_id": "D001",
             "post_name": "急诊科护士", "required_cert_types": ["PRACTICE_LICENSE"],
             "risk_level": "high"},
            {"post_code": "P_PHYSICIAN", "dept_id": "D002",
             "post_name": "内科医师", "required_cert_types": ["PRACTICE_LICENSE"],
             "risk_level": "medium"},
            {"post_code": "P_RADIO_TECH", "dept_id": "D001",
             "post_name": "放射技师", "required_cert_types": ["RADIO_OPERATOR"],
             "risk_level": "high"},
        ]
    )
    # 证书：含 1 张即将过期 + 1 张已过期 + 1 张正常
    certificates = pd.DataFrame(
        [
            {"cert_id": "C00001", "cert_no": "CN00100001", "emp_id": "E0001",
             "cert_type": "PRACTICE_LICENSE", "issue_date": "2018-01-01",
             "expire_date": "2026-07-15", "issuer": "卫生部", "status": "valid"},
            {"cert_id": "C00002", "cert_no": "CN00100002", "emp_id": "E0002",
             "cert_type": "PRACTICE_LICENSE", "issue_date": "2015-01-01",
             "expire_date": "2024-01-01", "issuer": "卫生部", "status": "valid"},
            {"cert_id": "C00003", "cert_no": "CN00100003", "emp_id": "E0003",
             "cert_type": "RADIO_OPERATOR", "issue_date": "2019-01-01",
             "expire_date": "2027-12-01", "issuer": "卫生部", "status": "valid"},
        ]
    )
    # 解析日期列为 datetime
    certificates["issue_date"] = pd.to_datetime(certificates["issue_date"])
    certificates["expire_date"] = pd.to_datetime(certificates["expire_date"])
    return FakeDataset(employees, departments, posts, certificates)


# ---------------------------------------------------------------------------
# 内部辅助函数
# ---------------------------------------------------------------------------


class TestColorMaps:
    """颜色映射常量"""

    def test_risk_color_all_bands(self):
        from cert_audit.engine.scoring import (
            RISK_HIGH, RISK_MEDIUM, RISK_LOW, RISK_NONE, UNKNOWN_BUCKET,
        )
        assert RISK_COLOR[RISK_HIGH] == "red"
        assert RISK_COLOR[RISK_MEDIUM] == "yellow"
        assert RISK_COLOR[RISK_LOW] == "green"
        assert RISK_COLOR[RISK_NONE] == "bright_black"
        assert RISK_COLOR[UNKNOWN_BUCKET] == "bright_black"

    def test_severity_color_all_levels(self):
        assert SEVERITY_COLOR[SEVERITY_HIGH] == "red"
        assert SEVERITY_COLOR[SEVERITY_MEDIUM] == "yellow"
        assert SEVERITY_COLOR[SEVERITY_LOW] == "green"

    def test_rule_name_zh_all_five(self):
        assert RULE_NAME_ZH[RULE_R1_MISSING] == "持证缺失"
        assert RULE_NAME_ZH[RULE_R2_EXPIRED] == "证书过期"
        assert RULE_NAME_ZH[RULE_R3_MISMATCH] == "类型错位"
        assert RULE_NAME_ZH[RULE_R4_UNAUTHORIZED] == "越权访问"
        assert RULE_NAME_ZH[RULE_R5_CONFLICT] == "证书冲突"


class TestShorten:
    """_shorten 截断"""

    def test_shorten_under_limit(self):
        from cert_audit.reports.rich_report import _shorten
        assert _shorten("abc", 10) == "abc"

    def test_shorten_at_limit(self):
        from cert_audit.reports.rich_report import _shorten
        s = "a" * 60
        assert _shorten(s, 60) == s

    def test_shorten_over_limit(self):
        from cert_audit.reports.rich_report import _shorten
        s = "a" * 80
        out = _shorten(s, 60)
        assert len(out) == 60
        assert out.endswith("…")

    def test_shorten_none(self):
        from cert_audit.reports.rich_report import _shorten
        assert _shorten(None, 10) == ""


class TestNameLookup:
    """_name_lookup 函数"""

    def test_none_dataset_returns_empty(self):
        from cert_audit.reports.rich_report import _name_lookup
        lookup = _name_lookup(None)
        assert lookup == {"dept": {}, "emp": {}, "post": {}}

    def test_fake_dataset_populates(self):
        from cert_audit.reports.rich_report import _name_lookup
        ds = make_fake_dataset()
        lookup = _name_lookup(ds)
        assert lookup["emp"]["E0001"] == "张伟"
        assert lookup["emp"]["E0002"] == "李娜"
        assert lookup["dept"]["D001"] == "急诊科"
        assert lookup["dept"]["D002"] == "内科"
        assert lookup["post"]["P_NURSE_L1"] == "急诊科护士"
        assert lookup["post"]["P_PHYSICIAN"] == "内科医师"


# ---------------------------------------------------------------------------
# render_main
# ---------------------------------------------------------------------------


class TestRenderMain:
    """render_main 主报告"""

    def test_render_main_empty_dataset(self):
        findings: List[Finding] = []
        group = render_main(findings, scoring=None, today=date(2026, 6, 13))
        text = console_text(group)
        assert "体检总览" in text
        assert "高风险科室" in text
        assert "高风险员工" in text
        assert "即将过期证书" in text
        assert "Finding 总数" in text
        assert "0" in text  # 总览中显示 Finding 总数 = 0

    def test_render_main_with_findings(self):
        findings = [
            make_finding(emp_id="E0001", dept_id="D001", severity=SEVERITY_HIGH),
            make_finding(rule_id=RULE_R2_EXPIRED, severity=SEVERITY_MEDIUM,
                         emp_id="E0002", dept_id="D002"),
            make_finding(rule_id=RULE_R5_CONFLICT, severity=SEVERITY_LOW,
                         emp_id="E0003", dept_id="D001"),
        ]
        group = render_main(findings, scoring=None, today=date(2026, 6, 13))
        text = console_text(group)
        assert "Finding 总数" in text
        assert "HIGH=1" in text  # 严重度分布
        assert "MEDIUM=1" in text
        assert "LOW=1" in text
        assert "R1(持证缺失)=1" in text
        assert "R2(证书过期)=1" in text
        assert "R5(证书冲突)=1" in text

    def test_render_main_today_default(self):
        # 不传 today → 应使用 date.today()
        group = render_main([], scoring=None)
        text = console_text(group)
        # 至少有一个 YYYY-MM-DD 格式的日期
        import re
        assert re.search(r"\d{4}-\d{2}-\d{2}", text) is not None

    def test_render_main_with_fake_dataset(self):
        ds = make_fake_dataset()
        findings = [
            make_finding(emp_id="E0001", dept_id="D001", severity=SEVERITY_HIGH),
            make_finding(rule_id=RULE_R2_EXPIRED, severity=SEVERITY_MEDIUM,
                         emp_id="E0002", dept_id="D002"),
        ]
        group = render_main(findings, scoring=None, today=date(2026, 6, 13),
                            dataset=ds, top_expiring=10)
        text = console_text(group)
        # 即将过期证书：C00001 expire 2026-07-15 → 距 2026-06-13 还有 32 天
        assert "C00001" in text
        assert "PRACTICE_LICENSE" in text

    def test_render_main_top_n_zero(self):
        """top_n=0 时不报异常，仅表格为空"""
        group = render_main([], scoring=None, top_dept=0, top_employee=0,
                            top_expiring=0, today=date(2026, 6, 13))
        text = console_text(group)
        assert "体检总览" in text

    def test_render_main_with_scoring(self):
        """含 ScoringResult 时显示总分 / 员工数 / 科室数"""
        findings = [
            make_finding(emp_id="E0001", dept_id="D001", severity=SEVERITY_HIGH),
            make_finding(rule_id=RULE_R2_EXPIRED, severity=SEVERITY_MEDIUM,
                         emp_id="E0002", dept_id="D002"),
        ]
        from cert_audit.engine.scoring import (
            EmployeeRiskScore, DepartmentRiskScore, FindingScore,
        )
        # FindingScore 需要 Finding 实例，不是 rule_id 字符串
        scores = [
            FindingScore(findings[0], rule_weight=5, severity_multiplier=1.0, score=5.0),
            FindingScore(findings[1], rule_weight=3, severity_multiplier=0.6, score=1.8),
        ]
        ds = make_fake_dataset()
        scoring_result = ScoringResult(
            by_employee={
                "E0001": EmployeeRiskScore("E0001", "D001", 5.0, 1, risk_band="medium"),
                "E0002": EmployeeRiskScore("E0002", "D002", 1.8, 1, risk_band="low"),
            },
            by_department={
                "D001": DepartmentRiskScore("D001", 5.0, 1, 1, risk_band="medium"),
                "D002": DepartmentRiskScore("D002", 1.8, 1, 1, risk_band="low"),
            },
            totals={
                "finding_count": 2,
                "total_score": 6.8,
                "employee_count": 2,
                "department_count": 2,
            },
            finding_scores=tuple(scores),
        )
        group = render_main(findings, scoring_result, today=date(2026, 6, 13),
                            dataset=ds)
        text = console_text(group)
        assert "6.80" in text or "6.8" in text  # 风险总分
        assert "涉及员工数" in text
        assert "涉及科室数" in text
        # TOP 科室 / 员工应展示中文名
        assert "急诊科" in text
        assert "内科" in text
        assert "张伟" in text


# ---------------------------------------------------------------------------
# render_dept_panel
# ---------------------------------------------------------------------------


class TestRenderDeptPanel:
    """render_dept_panel 科室详情"""

    def test_basic_render(self):
        findings = [
            make_finding(emp_id="E0001", dept_id="D001", severity=SEVERITY_HIGH),
            make_finding(rule_id=RULE_R2_EXPIRED, severity=SEVERITY_MEDIUM,
                         emp_id="E0002", dept_id="D002"),
        ]
        from cert_audit.engine.scoring import DepartmentRiskScore
        scoring = ScoringResult(
            by_department={
                "D001": DepartmentRiskScore("D001", 5.0, 1, 1, risk_band="medium"),
            },
            totals={"finding_count": 2, "total_score": 6.8,
                    "employee_count": 2, "department_count": 2},
            finding_scores=(),
        )
        panel = render_dept_panel("D001", findings, scoring, dataset=make_fake_dataset())
        text = console_text(panel)
        assert "D001" in text
        assert "急诊科" in text  # 中文名
        assert "5.00" in text or "5.0" in text  # 风险总分
        assert "medium" in text  # 风险档位
        # D001 有一条 Finding（E0001）
        assert "E0001" in text
        # D002 不应在该 panel 中出现
        assert "E0002" not in text

    def test_dept_not_in_scoring(self):
        """dept_id 不在 scoring 中 → 显示"—（无评分）"占位"""
        findings = []
        panel = render_dept_panel("D999", findings, None)
        text = console_text(panel)
        assert "D999" in text
        assert "无评分" in text

    def test_dept_unknown(self):
        """dept_id 不在 dataset 中 → 显示"(未知)"占位"""
        findings = [make_finding(dept_id="D999")]
        panel = render_dept_panel("D999", findings, None)
        text = console_text(panel)
        assert "未知" in text

    def test_filter_by_dept(self):
        """自动按 dept_id 过滤 findings"""
        findings = [
            make_finding(emp_id="E0001", dept_id="D001"),
            make_finding(emp_id="E0002", dept_id="D002"),
            make_finding(emp_id="E0003", dept_id="D001"),
        ]
        panel = render_dept_panel("D001", findings, None)
        text = console_text(panel)
        assert "E0001" in text
        assert "E0003" in text
        assert "E0002" not in text
        # "本室 Finding 数" 应为 2
        assert "2 条" in text


# ---------------------------------------------------------------------------
# render_employee_panel
# ---------------------------------------------------------------------------


class TestRenderEmployeePanel:
    """render_employee_panel 员工画像"""

    def test_basic_render(self):
        findings = [
            make_finding(emp_id="E0001", dept_id="D001",
                         post_code="P_NURSE_L1", severity=SEVERITY_HIGH),
            make_finding(emp_id="E0001", rule_id=RULE_R2_EXPIRED,
                         dept_id="D001", post_code="P_NURSE_L1",
                         severity=SEVERITY_MEDIUM),
        ]
        from cert_audit.engine.scoring import EmployeeRiskScore
        scoring = ScoringResult(
            by_employee={
                "E0001": EmployeeRiskScore("E0001", "D001", 6.8, 2,
                                           by_rule={RULE_R1_MISSING: {"score": 5.0, "count": 1},
                                                    RULE_R2_EXPIRED: {"score": 1.8, "count": 1}},
                                           risk_band="medium"),
            },
            totals={"finding_count": 2, "total_score": 6.8,
                    "employee_count": 1, "department_count": 1},
            finding_scores=(),
        )
        panel = render_employee_panel("E0001", findings, scoring, dataset=make_fake_dataset())
        text = console_text(panel)
        assert "E0001" in text
        assert "张伟" in text
        assert "急诊科" in text
        assert "急诊科护士" in text
        assert "6.80" in text or "6.8" in text
        assert "medium" in text
        # 至少展示 2 条 Finding
        assert text.count("R1") + text.count("R2") >= 2

    def test_employee_unknown(self):
        """emp_id 不在 dataset 中 → 显示"(未知)"占位"""
        panel = render_employee_panel("E9999", [], None)
        text = console_text(panel)
        assert "E9999" in text
        assert "未知" in text

    def test_no_scoring_employee(self):
        """emp_id 不在 scoring.by_employee → 显示"—（无评分）"占位"""
        panel = render_employee_panel("E0001", [], None, dataset=make_fake_dataset())
        text = console_text(panel)
        assert "无评分" in text

    def test_r4_equipment_in_extra(self):
        """R4 越权访问时 cert_id 为空 → 从 extra.equipment_id 取值"""
        findings = [
            make_finding(rule_id=RULE_R4_UNAUTHORIZED, emp_id="E0001", dept_id="D001",
                         cert_id=None, cert_type=None,
                         extra={"equipment_id": "EQ_CT_001", "op_type": "operate"}),
        ]
        panel = render_employee_panel("E0001", findings, None, dataset=make_fake_dataset())
        text = console_text(panel)
        assert "EQ_CT_001" in text

    def test_filter_only_self_findings(self):
        """仅展示本人 Finding（不展示他人）"""
        findings = [
            make_finding(emp_id="E0001"),
            make_finding(emp_id="E0002"),
        ]
        panel = render_employee_panel("E0001", findings, None, dataset=make_fake_dataset())
        text = console_text(panel)
        assert "E0002" not in text


# ---------------------------------------------------------------------------
# render_expiring_panel
# ---------------------------------------------------------------------------


class TestRenderExpiringPanel:
    """render_expiring_panel 即将过期证书"""

    def test_basic_render(self):
        ds = make_fake_dataset()
        # today=2026-06-13, C00001 expire 2026-07-15 → 剩余 32 天 → 应展示
        panel = render_expiring_panel(ds, today=date(2026, 6, 13))
        text = console_text(panel)
        assert "C00001" in text
        assert "张伟" in text  # 中文名
        assert "PRACTICE_LICENSE" in text
        # C00002 expire 2024-01-01 → 已过期 → 不在 EXPIRING_SOON
        assert "C00002" not in text

    def test_window_days(self):
        ds = make_fake_dataset()
        # 缩小窗口到 7 天 → C00001 剩余 32 天 → 不展示
        panel = render_expiring_panel(ds, today=date(2026, 6, 13), days=7)
        text = console_text(panel)
        assert "C00001" not in text
        # 文案中应标注窗口 ≤ 7 天
        assert "7 天" in text

    def test_filter_by_emp_id(self):
        ds = make_fake_dataset()
        panel = render_expiring_panel(ds, today=date(2026, 6, 13), emp_id="E0002")
        text = console_text(panel)
        # E0002 的 C00002 已过期，不在 EXPIRING_SOON；E0002 没其他即将过期证书
        assert "(无即将过期" in text

    def test_top_n_limit(self):
        ds = make_fake_dataset()
        panel = render_expiring_panel(ds, today=date(2026, 6, 13), top_n=0)
        text = console_text(panel)
        assert "(无即将过期" in text  # top_n=0 → 空

    def test_emp_id_with_expiring(self):
        ds = make_fake_dataset()
        panel = render_expiring_panel(ds, today=date(2026, 6, 13), emp_id="E0001")
        text = console_text(panel)
        assert "C00001" in text
        assert "E0001" in text


# ---------------------------------------------------------------------------
# print_main 便捷函数
# ---------------------------------------------------------------------------


class TestPrintMain:
    """print_main 便捷函数"""

    def test_print_main_writes_to_console(self):
        buf = io.StringIO()
        console = Console(file=buf, force_terminal=False, width=200)
        findings = [make_finding()]
        print_main(findings, None, today=date(2026, 6, 13), console=console)
        text = strip_ansi(buf.getvalue())
        assert "体检总览" in text
        assert "Finding 总数" in text


# ---------------------------------------------------------------------------
# 真实 mock 数据集成（可选，依赖 data/mock/ 已存在）
# ---------------------------------------------------------------------------


class TestRealMockIntegration:
    """真实 mock 数据集成（仅当 data/mock/ 存在时执行）"""

    @pytest.fixture(scope="class")
    def real_pipeline(self):
        data_dir = ROOT / "data" / "mock"
        if not data_dir.exists():
            pytest.skip("data/mock/ 不存在，跳过真实集成测试")
        from cert_audit.loaders.dataset import load_dataset
        from cert_audit.graph.builder import GraphBuilder
        from cert_audit.engine.post_cert_matrix import PostCertMatrix, CertAliasMap

        dataset = load_dataset(data_dir)
        alias_map = CertAliasMap.from_dict({"universal_certs": ["FIRST_AID_CERT"]})
        matrix = PostCertMatrix.from_posts(dataset.posts, alias_map=alias_map)
        builder = GraphBuilder.from_dataset(dataset, matrix, today=date(2026, 6, 13))
        engine = RuleEngine(dataset, matrix, builder, today=date(2026, 6, 13))
        findings = engine.run_all()
        scoring_engine = ScoringEngine(dataset)
        scoring = scoring_engine.score(findings)
        return dataset, findings, scoring

    def test_real_main_render(self, real_pipeline):
        dataset, findings, scoring = real_pipeline
        group = render_main(findings, scoring, today=date(2026, 6, 13),
                            dataset=dataset, top_dept=5, top_employee=5, top_expiring=10)
        text = console_text(group)
        assert "体检总览" in text
        assert "高风险科室" in text
        assert "高风险员工" in text
        assert "即将过期证书" in text
        # 真实数据应包含中文姓名 / 科室名
        assert len(text) > 1000  # 至少 1KB 文本

    def test_real_dept_panel(self, real_pipeline):
        dataset, findings, scoring = real_pipeline
        # 取一个真实科室
        if not scoring.by_department:
            pytest.skip("无科室评分，跳过")
        dept_id = next(iter(scoring.by_department.keys()))
        panel = render_dept_panel(dept_id, findings, scoring, dataset=dataset)
        text = console_text(panel)
        assert dept_id in text

    def test_real_employee_panel(self, real_pipeline):
        dataset, findings, scoring = real_pipeline
        # 取一个真实员工
        if not scoring.by_employee:
            pytest.skip("无员工评分，跳过")
        emp_id = next(iter(scoring.by_employee.keys()))
        panel = render_employee_panel(emp_id, findings, scoring, dataset=dataset)
        text = console_text(panel)
        assert emp_id in text
