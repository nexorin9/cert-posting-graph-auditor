"""证据链追踪器：在 Finding 上追加证据 + 导出可粘贴的中文引文 / JSON。

设计动机
--------

R1-R5 规则层在生成 Finding 时已附带 ``evidence_refs``（spec 要求至少 1 条），
但**飞检 / 等级评审场景下**仍需要三类能力：

1. **补全证据**：聚合场景（R4 同 ``(emp, eq, op)`` 多条 access log 合并为 1 条
   Finding）下，规则层会生成「首条 + 概要」，需要把后续同组记录的
   ``access_id`` / ``timestamp`` 补到 ``evidence_refs``，确保「逐人逐证」可追溯。
2. **导出中文引文**：医院整改通知 / 月度台账 / 等保材料需要「中文 snippet +
   源文件 + 行号」的标准格式，可直接粘贴进 Word / 邮件正文（**避免**西式
   法庭 / 律政叙事，仅做事实摘录 + 来源标注）。
3. **批量导出 JSON**：飞检核查时一次性导出全部 Finding 的证据链到单文件，
   便于外部审计系统回放与检索。

设计取舍
--------

* **Tracker 自身无状态**：不持有 Finding 列表，仅作为「补全 + 格式化工具」，
  与 ``Finding`` frozen 约束兼容。批量导出在静态方法 :func:`export_all` 完成。
* **attach 接受 dict / DataFrame row / 任意对象**：源数据形态由上游决定，
  本模块只负责从 ``source_payload`` 中按 ``field_path`` 取值（找不到则空串），
  不假设 payload 是 DataFrame 还是 dict。
* **中文 snippet 自动生成**：若调用方未提供 ``snippet``，会基于 ``source_path``
  + ``field_path`` + ``source_payload`` 自动生成可读摘要（≤120 字，含中英标点）。
* **EvidenceRef 不可变**：返回新 EvidenceRef，不修改原 Finding 的 tuple
  （frozen 约束要求）。如需修改，需构造新 Finding。

边界处理
--------

* ``source_path`` 为空字符串 → 抛 ``ValueError``（源数据必须可定位）。
* ``line_no`` 非正整数 → 抛 ``ValueError``。
* ``finding`` 为 ``None`` → 抛 ``TypeError``。
* ``export_evidence_chain`` 对无 evidence_refs 的 Finding → 返回「（无证据）」
  提示，不抛错（与 finding.py 的 warning 语义一致）。
* 批量 ``export_all`` 支持 ``Path`` / 字符串路径，写入 UTF-8（无 BOM，避免破坏
  JSON 解析）。
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any, Iterable, List, Mapping, Optional, Sequence, Union

from cert_audit.rules.finding import EvidenceRef, Finding

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# 常量：snippet 自动生成
# ---------------------------------------------------------------------------

#: 单条 snippet 的最大字符数（与 finding.py: EvidenceRef.docstring 一致）
SNIPPET_MAX_CHARS = 120

#: 批量导出 JSON 的缩进
JSON_INDENT = 2
#: JSON ensure_ascii=False（保留中文，减小体积 + 便于人工 review）
JSON_ENSURE_ASCII = False

#: Finding 无 evidence 时的占位提示
NO_EVIDENCE_PLACEHOLDER = "（无证据链）"


# ---------------------------------------------------------------------------
# Tracker
# ---------------------------------------------------------------------------


@dataclass
class EvidenceTracker:
    """证据链追踪器：补全 + 导出工具。

    Attributes
    ----------
    default_snippet_max:
        自动生成 snippet 时的最大字符数。默认 :data:`SNIPPET_MAX_CHARS`。
    prefer_chinese:
        snippet 优先输出中文字段名（``True``）或原始英文（``False``）。
        默认 ``True``，与国内医务科 / 信息科阅读习惯一致。
    """

    default_snippet_max: int = SNIPPET_MAX_CHARS
    prefer_chinese: bool = True

    # ------------------------------------------------------------------ attach

    def attach(
        self,
        finding: Finding,
        source_payload: Any,
        source_path: str,
        line_no: Optional[int] = None,
        field_path: str = "",
        snippet: str = "",
    ) -> EvidenceRef:
        """从 ``source_payload`` 提取一行 / 一字段的事实，构造新的 :class:`EvidenceRef`。

        本方法**不修改** ``finding``（frozen 约束）。如需在 Finding 上追加证据，
        请在调用方用 ``dataclasses.replace(finding, evidence_refs=finding.evidence_refs + (ref,))``
        重新构造 Finding。

        Parameters
        ----------
        finding:
            目标 Finding（仅用于日志上下文 / 完整性校验，不修改）。
        source_payload:
            源数据单元：dict / pandas.Series / 任意对象（找不到字段时退化）。
        source_path:
            源数据文件路径（如 ``"posts.yaml"`` / ``"equipment_access.csv"``）。
        line_no:
            数据行号（1-based；``None`` 表示聚合 / 多源场景）。
        field_path:
            字段路径，如 ``"posts[5].required_cert_types[0]"``。空串表示整行。
        snippet:
            调用方已准备好的中文摘要；空串时由本方法自动生成。

        Returns
        -------
        EvidenceRef
            新构造的证据引用。

        Raises
        ------
        TypeError
            ``finding`` 为 ``None``。
        ValueError
            ``source_path`` 为空 / ``line_no`` 非正整数。
        """
        if finding is None:
            raise TypeError("EvidenceTracker.attach: finding 不能为 None")
        if not source_path:
            raise ValueError("EvidenceTracker.attach: source_path 不能为空")
        if line_no is not None and (not isinstance(line_no, int) or line_no < 1):
            raise ValueError(
                f"EvidenceTracker.attach: line_no 必须是正整数或 None，得到 {line_no!r}"
            )

        if not snippet:
            snippet = self._auto_snippet(source_payload, source_path, field_path)

        ref = EvidenceRef(
            source_path=source_path,
            line_no=line_no,
            snippet=self._truncate_snippet(snippet),
            field_path=field_path,
        )

        logger.debug(
            "evidence.attach finding=%s source=%s line=%s field=%s",
            finding.short_id(),
            source_path,
            line_no,
            field_path,
        )
        return ref

    # ------------------------------------------------------------------ 文本导出

    def export_evidence_chain(
        self,
        finding: Finding,
        *,
        include_header: bool = True,
        bullet: str = "  - ",
    ) -> str:
        """导出单条 Finding 的证据链为可粘贴的中文文本片段。

        输出格式（默认 ``include_header=True``）::

            [R1] 员工 E0006（张晨）在岗 P_EMER_NURSE，缺少 FIRST_AID_CERT
              证据链（共 2 条）：
              - posts.yaml:2  posts[2].required_cert_types
                  岗位 P_EMER_NURSE（急诊科护士）声明必需证书：FIRST_AID_CERT
              - employees.yaml:6  employees[6].post_code
                  员工 E0006（张晨）当前定岗 P_EMER_NURSE，归属 D001

        Parameters
        ----------
        finding:
            目标 Finding。
        include_header:
            是否在首行输出 ``[R?...]`` + 标题（默认 ``True``）。
        bullet:
            每条 evidence 的前缀（默认 ``"  - "``，2 空格缩进 + 短横线）。

        Returns
        -------
        str
            多行字符串，行尾不带 ``"\\n"``。
        """
        lines: List[str] = []
        if include_header:
            header = f"[{finding.rule_id}] {finding.message}".rstrip()
            lines.append(header)

        refs = finding.evidence_refs
        if not refs:
            lines.append(f"{bullet}{NO_EVIDENCE_PLACEHOLDER}")
            return "\n".join(lines)

        if include_header:
            lines.append(f"  证据链（共 {len(refs)} 条）：")
        for i, ref in enumerate(refs, 1):
            line_no_str = f"{ref.line_no}" if ref.line_no is not None else "（聚合）"
            location = f"{ref.source_path}:{line_no_str}"
            if ref.field_path:
                location = f"{location}  {ref.field_path}"
            lines.append(f"{bullet}#{i} {location}")
            if ref.snippet:
                # snippet 缩进对齐到 location 起点之后
                lines.append(f"{bullet}    {ref.snippet}")

        return "\n".join(lines)

    # ------------------------------------------------------------------ 批量导出

    @staticmethod
    def export_all(
        findings: Sequence[Finding],
        out_path: Union[str, Path],
        *,
        tracker: Optional["EvidenceTracker"] = None,
        indent: int = JSON_INDENT,
    ) -> Path:
        """把全部 Finding 的证据链导出到单文件 JSON（飞检核查用）。

        JSON 结构::

            {
              "version": "1.0",
              "finding_count": <int>,
              "findings": [
                {
                  "rule_id": "R1",
                  "severity": "high",
                  "emp_id": "E0001",
                  "post_code": "P_NURSE_L1",
                  "dept_id": "D001",
                  "cert_type": "FIRST_AID_CERT",
                  "message": "...",
                  "evidence_chain": [
                    {
                      "source_path": "posts.yaml",
                      "line_no": 2,
                      "field_path": "posts[2].required_cert_types",
                      "snippet": "..."
                    },
                    ...
                  ]
                },
                ...
              ]
            }

        Parameters
        ----------
        findings:
            Finding 列表（任意顺序；调用方负责排序）。
        out_path:
            输出文件路径（字符串或 :class:`Path`）。父目录不存在会自动创建。
        tracker:
            可选 Tracker 实例（用于复用配置；None 时使用临时默认 Tracker）。
        indent:
            JSON 缩进空格数（默认 :data:`JSON_INDENT`）。

        Returns
        -------
        Path
            已写入文件的绝对路径。
        """
        out = Path(out_path)
        out.parent.mkdir(parents=True, exist_ok=True)

        _tracker = tracker or EvidenceTracker()
        payload = {
            "version": "1.0",
            "finding_count": len(findings),
            "findings": [_tracker._finding_to_export_dict(f) for f in findings],
        }
        out.write_text(
            json.dumps(payload, indent=indent, ensure_ascii=JSON_ENSURE_ASCII),
            encoding="utf-8",
        )
        logger.info(
            "evidence.export_all wrote %d findings to %s", len(findings), out
        )
        return out.resolve()

    @staticmethod
    def export_all_text(
        findings: Sequence[Finding],
        out_path: Union[str, Path],
        *,
        tracker: Optional["EvidenceTracker"] = None,
    ) -> Path:
        """把全部 Finding 的证据链导出到单文件纯文本（医务科 review 用）。

        每两条 Finding 之间空一行；最大可读性。
        """
        out = Path(out_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        _tracker = tracker or EvidenceTracker()
        text = "\n\n".join(
            _tracker.export_evidence_chain(f, include_header=True) for f in findings
        )
        out.write_text(text, encoding="utf-8")
        logger.info(
            "evidence.export_all_text wrote %d findings to %s", len(findings), out
        )
        return out.resolve()

    # ------------------------------------------------------------------ 内部

    def _finding_to_export_dict(self, finding: Finding) -> dict:
        """Finding → JSON dict（含 evidence_chain 字段）。"""
        d = finding.to_dict()
        # 字段重命名 evidence_refs → evidence_chain（更贴近医院术语）
        d["evidence_chain"] = d.pop("evidence_refs")
        return d

    def _auto_snippet(
        self, source_payload: Any, source_path: str, field_path: str
    ) -> str:
        """从 source_payload 提取一行 / 一字段的摘要。

        支持的 payload 形态：

        * ``Mapping``（dict）→ 取 ``field_path`` 路径的值
        * ``pandas.Series`` → 当作 Mapping 处理（**不**继承自 collections.abc.Mapping）
        * ``str`` / ``int`` / ``float`` / ``date`` / ``datetime`` / ``bool`` → 经
          :meth:`_summarize_value` 渲染（含日期"日期 YYYY-MM-DD"格式）
        * ``None`` → 返回空串
        * 其他对象 → ``str(obj)``（退化）
        """
        if source_payload is None:
            return ""

        # pandas.Series 不是 Mapping 子类；按 dict-like 显式处理
        if _IS_PANDAS_AVAILABLE and isinstance(source_payload, pd_Series):  # type: ignore[name-defined]
            value = self._resolve_field_path(source_payload.to_dict(), field_path)
            return self._summarize_value(value, source_path)

        # dict / Mapping 走路径解析
        if isinstance(source_payload, Mapping):
            value = self._resolve_field_path(source_payload, field_path)
            if value is None or (isinstance(value, str) and not value):
                value = source_payload
            return self._summarize_value(value, source_path)

        # 标量 / 日期 / 字符串 / 数字 → 统一走 _summarize_value 渲染
        if isinstance(source_payload, (str, int, float, bool, datetime, date)):
            return self._summarize_value(source_payload, source_path)

        # 退化：其他对象 → str()
        return self._truncate_snippet(str(source_payload))

    @staticmethod
    def _resolve_field_path(payload: Mapping[str, Any], field_path: str) -> Any:
        """简单实现：``"a.b[0].c"`` → ``payload["a"]["b"][0]["c"]``。

        不支持复杂表达式（filter / projection）；不支持 ``?`` 谓词。
        失败时返回 ``None``。
        """
        if not field_path:
            return None
        # 去掉首尾 [ ]（如 "[0].a"）
        cur: Any = payload
        # 按 [. 或 [ 分割
        import re

        tokens = re.findall(r"[^.\[\]]+|\[\d+\]", field_path)
        for tok in tokens:
            if tok.startswith("[") and tok.endswith("]"):
                idx = int(tok[1:-1])
                if not isinstance(cur, (list, tuple)):
                    return None
                if idx < 0 or idx >= len(cur):
                    return None
                cur = cur[idx]
            else:
                if not isinstance(cur, Mapping):
                    return None
                if tok not in cur:
                    return None
                cur = cur[tok]
        return cur

    def _summarize_value(self, value: Any, source_path: str) -> str:
        """把 ``value`` 渲染为中文摘要。"""
        if value is None:
            return ""

        if isinstance(value, Mapping):
            # 取前 3 对 key=value 渲染
            items = list(value.items())[:3]
            inner = "、".join(f"{k}={self._format_scalar(v)}" for k, v in items)
            return self._truncate_snippet(f"行内容：{inner}")

        if isinstance(value, (list, tuple)):
            inner = "、".join(self._format_scalar(v) for v in list(value)[:5])
            return self._truncate_snippet(f"列表：[{inner}]")

        if isinstance(value, (datetime, date, pd_Timestamp)):
            return self._truncate_snippet(f"日期 {value:%Y-%m-%d}")

        return self._truncate_snippet(self._format_scalar(value))

    @staticmethod
    def _format_scalar(v: Any) -> str:
        if v is None:
            return "空"
        if isinstance(v, float):
            return f"{v:g}"
        return str(v).strip()

    def _truncate_snippet(self, text: str) -> str:
        if not text:
            return ""
        text = text.strip()
        if len(text) <= self.default_snippet_max:
            return text
        # 中文/全角按 1 字符算；省略号用 ASCII "..."
        return text[: self.default_snippet_max - 3].rstrip() + "..."


# 延迟导入：避免 pandas 不存在时拖累 import
try:
    import pandas as pd  # type: ignore

    pd_Timestamp = pd.Timestamp  # type: ignore
    pd_Series = pd.Series  # type: ignore
    _IS_PANDAS_AVAILABLE = True
except ImportError:  # pragma: no cover - pandas 必有（requirements.txt）
    pd_Timestamp = datetime  # type: ignore
    pd_Series = None  # type: ignore
    _IS_PANDAS_AVAILABLE = False


# ---------------------------------------------------------------------------
# 便捷函数（无 Tracker 实例时直接调用）
# ---------------------------------------------------------------------------


def attach(
    finding: Finding,
    source_payload: Any,
    source_path: str,
    line_no: Optional[int] = None,
    field_path: str = "",
    snippet: str = "",
) -> EvidenceRef:
    """EvidenceTracker.attach 的便捷函数（默认 Tracker）。"""
    return _DEFAULT_TRACKER.attach(
        finding,
        source_payload,
        source_path,
        line_no=line_no,
        field_path=field_path,
        snippet=snippet,
    )


def export_evidence_chain(finding: Finding, **kwargs: Any) -> str:
    """EvidenceTracker.export_evidence_chain 的便捷函数。"""
    return _DEFAULT_TRACKER.export_evidence_chain(finding, **kwargs)


# 单例默认 Tracker（无状态，可安全共享）
_DEFAULT_TRACKER = EvidenceTracker()


__all__ = [
    "EvidenceTracker",
    "SNIPPET_MAX_CHARS",
    "JSON_INDENT",
    "JSON_ENSURE_ASCII",
    "NO_EVIDENCE_PLACEHOLDER",
    "attach",
    "export_evidence_chain",
]
