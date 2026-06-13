"""证书生命周期引擎：将单张或整张证书台账划分为四态之一。

状态语义
--------

``CertificateStatus`` 共四态，对应医院 / 医务科日常管理的常见口径：

* ``VALID`` — 距到期日 > ``warn_days``，无需任何动作。
* ``EXPIRING_SOON`` — 距到期日 ∈ ``[0, warn_days]``，应列入复证清单并跟进复证进度。
  默认 ``warn_days = 90``（与院感 / 质控科季度复检周期对齐）。
* ``EXPIRED`` — 到期日 < ``today``。该证书已失效，原则上不允许再单独作为
  「持证上岗」证据；规则 R2 / R3 会基于此态生成 Finding。
* ``INVALID_DATE`` — ``expire_date`` 缺失 / 不可解析 / 类型为 ``NaT``。视为
  数据质量问题，不进入统计；规则层若遇到此态可单独生成「数据完整性」Finding
  （不在 R1-R5 范围内，留待 v1.1 扩展）。

边界处理
--------

* 当天有效证书 → ``VALID``（剩余天数 1..warn_days 落入 ``EXPIRING_SOON``，
  ``> warn_days`` 落入 ``VALID``）。``expire_date == today`` 视为
  ``EXPIRING_SOON``（剩余 0 天），与医院实际流程（到期当天往往来不及复证）
  保持一致；如需「到期当天仍有效」可改 ``<=``。
* ``expire_date < issue_date``：由 :mod:`cert_audit.loaders.dataset` 在加载期
  直接跳过，本模块不做兜底校验。
* ``pd.NaT`` / ``None`` / 空字符串 → ``INVALID_DATE``。

设计目标
--------

1. **可向量化**：``classify_dataframe`` 一次性给整张 DataFrame 标注 ``status`` /
   ``days_to_expiry``，避免规则层做 Python 循环。
2. **可复现**：所有判定均使用传入的 ``today``，无 ``datetime.today()`` 隐式依赖，
   便于审计回放（飞检核查时可指定任意基准日复跑）。
3. **可解释**：分类结果保留 ``cert_id`` 与 ``days_to_expiry``（正数=剩余天数，
   0=当天到期，负数=已过期绝对值天数），便于整改清单说明。
"""

from __future__ import annotations

import enum
import logging
from dataclasses import dataclass
from datetime import date, datetime
from typing import Optional, Union

import pandas as pd

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# 常量与枚举
# ---------------------------------------------------------------------------

DEFAULT_WARN_DAYS: int = 90
"""默认预警窗口（天）：证书到期前 90 天进入 ``EXPIRING_SOON``。"""

# 证书表必含的字段名（与 config/schema.md certificates 表对齐）
COL_CERT_ID = "cert_id"
COL_EXPIRE_DATE = "expire_date"
COL_ISSUE_DATE = "issue_date"
COL_CERT_TYPE = "cert_type"
COL_EMP_ID = "emp_id"


class CertificateStatus(enum.Enum):
    """证书生命周期状态。"""

    VALID = "valid"
    EXPIRING_SOON = "expiring_soon"
    EXPIRED = "expired"
    INVALID_DATE = "invalid_date"


# ---------------------------------------------------------------------------
# 单张证书分类
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CertClassification:
    """单张证书的分类结果（不可变，便于做集合 / dict key）。

    Attributes
    ----------
    cert_id:
        证书 PK（``cert_id``）；若输入未提供则为 ``""``。
    status:
        :class:`CertificateStatus` 四态之一。
    days_to_expiry:
        距到期日天数（正值=剩余天数，0=当天到期，负值=已过期 N 天）。
        当 ``status == INVALID_DATE`` 时固定为 ``None``。
    """

    cert_id: str
    status: CertificateStatus
    days_to_expiry: Optional[int]

    def is_actionable(self) -> bool:
        """是否需要人工动作（预警或已过期）。"""
        return self.status in (CertificateStatus.EXPIRING_SOON, CertificateStatus.EXPIRED)


def _to_date(value: Union[date, datetime, pd.Timestamp, str, None]) -> Optional[date]:
    """把任意日期类输入统一为 ``datetime.date``；无法解析则返回 ``None``。"""
    if value is None:
        return None
    # pandas NaT
    if isinstance(value, pd.Timestamp):
        if pd.isna(value):
            return None
        return value.date()
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        try:
            return datetime.strptime(s, "%Y-%m-%d").date()
        except ValueError:
            try:
                return pd.to_datetime(s).date()
            except (ValueError, TypeError):
                return None
    # 其它类型（int/float/Decimal/...）：先尝试 pandas 兜底
    try:
        ts = pd.to_datetime(value)
        if pd.isna(ts):
            return None
        return ts.date()
    except (ValueError, TypeError):
        return None


def classify(
    expire_date: Union[date, datetime, pd.Timestamp, str, None],
    today: date,
    warn_days: int = DEFAULT_WARN_DAYS,
    cert_id: str = "",
) -> CertClassification:
    """判定单张证书的生命周期状态。

    Parameters
    ----------
    expire_date:
        到期日；接受 ``date`` / ``datetime`` / ``pd.Timestamp`` / ISO 字符串 /
        ``None`` / ``pd.NaT``。
    today:
        基准日（由调用方传入，便于回放审计）。
    warn_days:
        预警窗口（天），默认 90。
    cert_id:
        证书 PK，可选；仅用于返回对象携带上下文，便于日志。

    Returns
    -------
    :class:`CertClassification`

    Notes
    -----
    * 当 ``warn_days < 0`` 时，按 0 处理（视同「今天即到期」）。
    * 当 ``today`` 不是 ``date`` 时，自动转为 ``date``（避免 Timestamp 时区漂移）。
    """
    if warn_days < 0:
        warn_days = 0

    if not isinstance(today, date) or isinstance(today, datetime):
        today = _to_date(today) or date.today()  # 兜底，但优先相信调用方

    exp = _to_date(expire_date)
    if exp is None:
        return CertClassification(
            cert_id=cert_id,
            status=CertificateStatus.INVALID_DATE,
            days_to_expiry=None,
        )

    delta_days = (exp - today).days
    if delta_days < 0:
        status = CertificateStatus.EXPIRED
    elif delta_days <= warn_days:
        status = CertificateStatus.EXPIRING_SOON
    else:
        status = CertificateStatus.VALID

    return CertClassification(
        cert_id=cert_id,
        status=status,
        days_to_expiry=delta_days,
    )


# ---------------------------------------------------------------------------
# DataFrame 级别批量分类
# ---------------------------------------------------------------------------


def classify_dataframe(
    cert_df: pd.DataFrame,
    today: date,
    warn_days: int = DEFAULT_WARN_DAYS,
) -> pd.DataFrame:
    """给整张证书 DataFrame 标注 ``status`` / ``days_to_expiry`` 两列。

    Parameters
    ----------
    cert_df:
        证书表，需含 ``cert_id`` 与 ``expire_date`` 两列。
    today:
        基准日。
    warn_days:
        预警窗口（默认 90）。

    Returns
    -------
    pd.DataFrame
        ``cert_df`` 的浅拷贝，新增两列：

        * ``status`` : :class:`CertificateStatus`（pandas ``category`` dtype）
        * ``days_to_expiry`` : ``Int64``（可空整数；``INVALID_DATE`` 行填 ``<NA>``）
    """
    if cert_df is None or len(cert_df) == 0:
        # 返回空 schema，便于上层 union
        out = pd.DataFrame(
            columns=list(cert_df.columns) + ["status", "days_to_expiry"] if cert_df is not None else [
                COL_CERT_ID, COL_EXPIRE_DATE, "status", "days_to_expiry"
            ]
        )
        return out

    if COL_CERT_ID not in cert_df.columns or COL_EXPIRE_DATE not in cert_df.columns:
        raise ValueError(
            f"cert_df 必须包含 {COL_CERT_ID!r} 与 {COL_EXPIRE_DATE!r} 列；"
            f"实际列={list(cert_df.columns)}"
        )

    out = cert_df.copy()

    # 统一 today 为 date（避免 Timestamp 时区漂移）
    if isinstance(today, pd.Timestamp):
        today_d = today.date()
    elif isinstance(today, datetime):
        today_d = today.date()
    else:
        today_d = today

    # 先把 expire_date 转成 python date 列，便于向量化
    expire_col = out[COL_EXPIRE_DATE]
    # NaT/None 会被 to_datetime 保留为 NaT；用 _to_date 做最终 fallback
    parsed = expire_col.apply(lambda v: _to_date(v))

    # 计算 days_to_expiry
    days = parsed.apply(lambda d: (d - today_d).days if d is not None else None)

    def _status(d: Optional[date]) -> CertificateStatus:
        if d is None:
            return CertificateStatus.INVALID_DATE
        delta = (d - today_d).days
        if delta < 0:
            return CertificateStatus.EXPIRED
        if delta <= warn_days:
            return CertificateStatus.EXPIRING_SOON
        return CertificateStatus.VALID

    out["status"] = parsed.apply(_status).astype("category")
    # Int64 支持 <NA>，便于 JSON 序列化时输出 null
    out["days_to_expiry"] = pd.array(days, dtype="Int64")

    return out


# ---------------------------------------------------------------------------
# 便捷过滤
# ---------------------------------------------------------------------------


def list_expiring(
    cert_df: pd.DataFrame,
    today: date,
    days: int = DEFAULT_WARN_DAYS,
) -> pd.DataFrame:
    """返回未来 ``days`` 天内即将过期的证书（按剩余天数升序）。

    Parameters
    ----------
    cert_df:
        证书表（同 :func:`classify_dataframe` 要求）。
    today:
        基准日。
    days:
        预警窗口（默认 90）。注意：与 :func:`classify` 的 ``warn_days`` 同义，
        参数名不同仅为贴近 CLI ``--days`` 习惯。

    Returns
    -------
    pd.DataFrame
        仅含 ``status == EXPIRING_SOON`` 的行；含 ``days_to_expiry`` 列（已排序）；
        ``INVALID_DATE`` / ``EXPIRED`` / ``VALID`` 一律不返回。
    """
    annotated = classify_dataframe(cert_df, today, warn_days=days)
    mask = annotated["status"] == CertificateStatus.EXPIRING_SOON
    sub = annotated.loc[mask].copy()
    if not sub.empty:
        sub = sub.sort_values("days_to_expiry", kind="mergesort").reset_index(drop=True)
    return sub


def list_expired(
    cert_df: pd.DataFrame,
    today: date,
) -> pd.DataFrame:
    """返回已过期的证书（按过期天数降序，即最近过期在前）。

    Returns
    -------
    pd.DataFrame
        仅含 ``status == EXPIRED`` 的行；含 ``days_to_expiry`` 列（负值，已排序
        为「过期最久的在前」，便于审计优先关注）。
    """
    annotated = classify_dataframe(cert_df, today)
    mask = annotated["status"] == CertificateStatus.EXPIRED
    sub = annotated.loc[mask].copy()
    if not sub.empty:
        # days_to_expiry 是负值；升序 = 过期最久的在前（数值最小）
        sub = sub.sort_values("days_to_expiry", kind="mergesort").reset_index(drop=True)
    return sub


def summarize(cert_df: pd.DataFrame, today: date, warn_days: int = DEFAULT_WARN_DAYS) -> dict:
    """统计四态计数（便于 CLI 顶栏与 HTML 报告概览）。

    Returns
    -------
    dict
        形如 ``{'valid': 12, 'expiring_soon': 3, 'expired': 5,
        'invalid_date': 0, '_total': 20}``，键稳定，便于报告层直接引用。
    """
    annotated = classify_dataframe(cert_df, today, warn_days=warn_days)
    counts = {s.value: 0 for s in CertificateStatus}
    if not annotated.empty:
        vc = annotated["status"].value_counts()
        for k, v in vc.items():
            # k 可能是 enum 或 str（取决于 pandas 版本/categorical dtype）
            key = k.value if hasattr(k, "value") else str(k)
            if key in counts:
                counts[key] = int(v)
    counts["_total"] = int(len(annotated))
    return counts


__all__ = [
    "CertificateStatus",
    "CertClassification",
    "DEFAULT_WARN_DAYS",
    "classify",
    "classify_dataframe",
    "list_expiring",
    "list_expired",
    "summarize",
]
