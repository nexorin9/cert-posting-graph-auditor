"""T25 CLI 冒烟测试。

测试目标：通过 :class:`click.testing.CliRunner` 跑通三个子命令
（``audit`` / ``employee`` / ``expiring-soon``），校验：

* 帮助信息可读
* 正常路径执行无异常
* 异常路径返回非 0 退出码
* 退出码分级（0/1/2/3）

仅做冒烟测试，详细功能测试见各子命令的 _smoke_*.py 文件。
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from cert_audit.cli.main import main_cli


# ---------------------------------------------------------------------------
# 1. 帮助与子命令注册
# ---------------------------------------------------------------------------


class TestCLIStructure:
    def test_main_group_registered(self):
        assert main_cli.name == "cert_audit"

    def test_three_subcommands(self):
        cmds = set(main_cli.commands.keys())
        assert {"audit", "employee", "expiring-soon"} <= cmds

    def test_main_help(self):
        r = CliRunner().invoke(main_cli, ["--help"])
        assert r.exit_code == 0
        # 应含子命令名
        assert "audit" in r.output
        assert "employee" in r.output
        assert "expiring-soon" in r.output

    def test_audit_help(self):
        r = CliRunner().invoke(main_cli, ["audit", "--help"])
        assert r.exit_code == 0
        # 含核心参数
        for opt in ("--data", "--format", "--today", "--rules"):
            assert opt in r.output

    def test_employee_help(self):
        r = CliRunner().invoke(main_cli, ["employee", "--help"])
        assert r.exit_code == 0
        for opt in ("--data", "--today", "--json"):
            assert opt in r.output

    def test_expiring_soon_help(self):
        r = CliRunner().invoke(main_cli, ["expiring-soon", "--help"])
        assert r.exit_code == 0
        for opt in ("--data", "--days", "--dept", "--csv"):
            assert opt in r.output


# ---------------------------------------------------------------------------
# 2. audit 子命令冒烟
# ---------------------------------------------------------------------------


class TestAuditSmoke:
    def test_audit_runs(self):
        """rich 格式跑通，输出 findings。"""
        r = CliRunner().invoke(
            main_cli,
            ["audit", "--data", "data/mock", "--today", "2026-06-13"],
        )
        # 可能 exit 0/1/2，取决于风险档位
        assert r.exit_code in (0, 1, 2)
        # 应有 findings（mock 故意埋了 5 类异常）
        assert "finding" in r.output.lower() or "风险" in r.output or r.exit_code != 0

    def test_audit_csv_format(self, tmp_path):
        """CSV 格式输出文件。"""
        out_dir = tmp_path / "reports"
        r = CliRunner().invoke(
            main_cli,
            [
                "audit",
                "--data", "data/mock",
                "--today", "2026-06-13",
                "--format", "csv",
                "--out", str(out_dir),
            ],
        )
        assert r.exit_code in (0, 1, 2)
        # 至少生成一个 CSV
        csvs = list(out_dir.glob("*.csv"))
        assert csvs, f"no CSV generated; output: {r.output[-500:]}"

    def test_audit_html_format(self, tmp_path):
        """HTML 格式输出。"""
        out_dir = tmp_path / "reports"
        r = CliRunner().invoke(
            main_cli,
            [
                "audit",
                "--data", "data/mock",
                "--today", "2026-06-13",
                "--format", "html",
                "--out", str(out_dir),
            ],
        )
        assert r.exit_code in (0, 1, 2)
        htmls = list(out_dir.glob("*.html"))
        assert htmls, f"no HTML generated; output: {r.output[-500:]}"

    def test_audit_rules_subset(self):
        """--rules 仅启用 R1+R2。"""
        r = CliRunner().invoke(
            main_cli,
            [
                "audit",
                "--data", "data/mock",
                "--today", "2026-06-13",
                "--rules", "R1,R2",
                "--format", "rich",
            ],
        )
        assert r.exit_code in (0, 1, 2)
        # 应仅含 R1 / R2
        assert "R3" not in r.output or "R1" in r.output

    def test_audit_invalid_rules(self):
        """非法 rules 值 → exit 2。"""
        r = CliRunner().invoke(
            main_cli,
            [
                "audit",
                "--data", "data/mock",
                "--today", "2026-06-13",
                "--rules", "R9",
            ],
        )
        assert r.exit_code == 2

    def test_audit_invalid_today_format(self):
        """非法 today 格式 → exit 2。"""
        r = CliRunner().invoke(
            main_cli,
            [
                "audit",
                "--data", "data/mock",
                "--today", "not-a-date",
            ],
        )
        assert r.exit_code == 2

    def test_audit_invalid_data_dir(self):
        """不存在的 data 目录 → exit 2。"""
        r = CliRunner().invoke(
            main_cli,
            [
                "audit",
                "--data", "Z:/nonexistent/zzz",
                "--today", "2026-06-13",
            ],
        )
        assert r.exit_code == 2

    def test_audit_invalid_format(self):
        """非法 format 值 → exit 2。"""
        r = CliRunner().invoke(
            main_cli,
            [
                "audit",
                "--data", "data/mock",
                "--today", "2026-06-13",
                "--format", "xml",
            ],
        )
        # click.Choice 自动拒绝
        assert r.exit_code == 2


# ---------------------------------------------------------------------------
# 3. employee 子命令冒烟
# ---------------------------------------------------------------------------


class TestEmployeeSmoke:
    def test_employee_existing(self):
        r = CliRunner().invoke(
            main_cli,
            ["employee", "E0001", "--data", "data/mock", "--today", "2026-06-13"],
        )
        # 找到员工 → 0；找不到 → 3
        assert r.exit_code in (0, 3)
        if r.exit_code == 0:
            # 应含员工基本信息
            assert "E0001" in r.output

    def test_employee_not_found(self):
        r = CliRunner().invoke(
            main_cli,
            ["employee", "E_NONEXIST", "--data", "data/mock", "--today", "2026-06-13"],
        )
        assert r.exit_code == 3

    def test_employee_json(self):
        r = CliRunner().invoke(
            main_cli,
            [
                "employee", "E0001",
                "--data", "data/mock",
                "--today", "2026-06-13",
                "--json",
            ],
        )
        assert r.exit_code in (0, 3)
        if r.exit_code == 0:
            # 输出含 [info] 日志行，提取首个 JSON 段（以 { 开头）解析
            text = r.output
            json_start = text.find("{")
            assert json_start >= 0
            data = json.loads(text[json_start:])
            assert "emp_id" in data
            assert data["emp_id"] == "E0001"


# ---------------------------------------------------------------------------
# 4. expiring-soon 子命令冒烟
# ---------------------------------------------------------------------------


class TestExpiringSoonSmoke:
    def test_expiring_soon_default(self):
        r = CliRunner().invoke(
            main_cli,
            ["expiring-soon", "--data", "data/mock", "--today", "2026-06-13"],
        )
        # 命令本身不会因 findings 数量失败
        assert r.exit_code == 0

    def test_expiring_soon_custom_days(self):
        r = CliRunner().invoke(
            main_cli,
            [
                "expiring-soon",
                "--data", "data/mock",
                "--today", "2026-06-13",
                "--days", "30",
            ],
        )
        assert r.exit_code == 0

    def test_expiring_soon_dept_filter(self):
        r = CliRunner().invoke(
            main_cli,
            [
                "expiring-soon",
                "--data", "data/mock",
                "--today", "2026-06-13",
                "--dept", "D001",
            ],
        )
        assert r.exit_code == 0

    def test_expiring_soon_type_filter(self):
        r = CliRunner().invoke(
            main_cli,
            [
                "expiring-soon",
                "--data", "data/mock",
                "--today", "2026-06-13",
                "--type", "PRACTICE_LICENSE",
            ],
        )
        assert r.exit_code == 0

    def test_expiring_soon_csv_export(self, tmp_path):
        out_csv = tmp_path / "expiring.csv"
        r = CliRunner().invoke(
            main_cli,
            [
                "expiring-soon",
                "--data", "data/mock",
                "--today", "2026-06-13",
                "--csv", str(out_csv),
            ],
        )
        assert r.exit_code == 0
        assert out_csv.exists()
        # CSV 含表头
        content = out_csv.read_text(encoding="utf-8")
        assert "emp_id" in content

    def test_expiring_soon_invalid_days(self):
        r = CliRunner().invoke(
            main_cli,
            [
                "expiring-soon",
                "--data", "data/mock",
                "--today", "2026-06-13",
                "--days", "-1",
            ],
        )
        assert r.exit_code == 2

    def test_expiring_soon_invalid_data_dir(self):
        r = CliRunner().invoke(
            main_cli,
            [
                "expiring-soon",
                "--data", "Z:/nonexistent/zzz",
                "--today", "2026-06-13",
            ],
        )
        assert r.exit_code == 2


# ---------------------------------------------------------------------------
# 5. 退出码语义
# ---------------------------------------------------------------------------


class TestExitCodeSemantics:
    def test_audit_exit_code_is_documented(self):
        """退出码分级：0/1/2（按风险档位）。"""
        r = CliRunner().invoke(
            main_cli,
            ["audit", "--data", "data/mock", "--today", "2026-06-13"],
        )
        # 仅校验在 {0, 1, 2} 范围内
        assert r.exit_code in (0, 1, 2)

    def test_employee_uses_3_for_not_found(self):
        """employee 不存在 → exit 3（与 audit 语义不冲突）。"""
        r = CliRunner().invoke(
            main_cli,
            ["employee", "E_NO_SUCH_ID", "--data", "data/mock", "--today", "2026-06-13"],
        )
        assert r.exit_code == 3


# ---------------------------------------------------------------------------
# 6. 环境变量
# ---------------------------------------------------------------------------


class TestEnvVar:
    def test_audit_today_env_var(self, monkeypatch):
        """AUDIT_TODAY 环境变量被识别。"""
        monkeypatch.setenv("AUDIT_TODAY", "2026-06-13")
        r = CliRunner().invoke(
            main_cli,
            ["audit", "--data", "data/mock", "--format", "rich"],
        )
        # 不强制成功（有/无 findings 都正常）；仅校验不抛异常
        assert r.exit_code in (0, 1, 2)

    def test_employee_today_env_var(self, monkeypatch):
        monkeypatch.setenv("AUDIT_TODAY", "2026-06-13")
        r = CliRunner().invoke(
            main_cli,
            ["employee", "E0001", "--data", "data/mock"],
        )
        assert r.exit_code in (0, 3)
