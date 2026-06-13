"""YAML 配置加载器（ConfigLoader / Config）。

设计动机
--------

整个体检器的「可配置面」集中在 :class:`Config` 上：医务科 / 信息科可以根据本院
实际情况调整证书别名（如「执业医师证」→ ``PRACTICE_LICENSE``）、互斥规则
（如麻醉护士证与麻醉师执业证互斥）、规则权重（R4 越权访问是否需要被放大）、
风险阈值（飞检前重点关注名单的最低分）。所有运行时差异应通过 ``Config`` 一处
收敛，而不是散落在规则 / 评分 / 报告模块。

层级与默认值
------------

YAML 配置分 5 个顶层节，每节都有合理默认值，未给出的键直接走默认：

* ``cert_aliases`` — 证书口语/简称 → 枚举值映射；空 dict 表示无别名。
* ``universal_certs`` — 跨岗位通用证书集合（如 ``FIRST_AID_CERT``）。
* ``mutex_rules`` — 互斥证书规则列表，每条含 ``name / type_a / type_b``；
  不在 YAML 中给出 → 使用 :data:`cert_audit.rules.r5_cert_conflict.DEFAULT_MUTEX_RULES`
  默认集合。
* ``rule_weights`` — 五类规则的权重；缺哪个键 → 用 ``scoring.DEFAULT_RULE_WEIGHTS``。
* ``risk_thresholds`` — 风险档位阈值（``high_min`` / ``medium_min`` / ``low_min``）。
* ``warn_days`` — 证书到期预警天数，默认 90。

环境变量覆盖
------------

为方便 CI / 临时复跑，以下环境变量可在加载完 YAML 后再次覆盖：

* ``AUDIT_DATA_DIR`` — 数据目录（覆盖 :attr:`Config.data_dir`）
* ``AUDIT_OUT_DIR`` — 报告输出目录（覆盖 :attr:`Config.out_dir`）
* ``AUDIT_WARN_DAYS`` — 预警天数（覆盖 :attr:`Config.warn_days`，须为正整数）
* ``AUDIT_TODAY`` — 基准日期（``YYYY-MM-DD``），用于回放历史飞检核查；
  留空表示运行时取 ``date.today()``。

环境变量覆盖仅作为「应急开关」；日常使用以 YAML 为准。

校验
----

* 权重键只接受 R1/R2/R3/R4/R5 之外的会抛 :class:`ConfigValidationError`。
* 权重值必须 ≥ 0。
* 阈值必须满足 ``high_min > medium_min > low_min ≥ 0``。
* 别名映射若发现循环（A → B 且 B → A）→ :class:`ConfigValidationError`。
* 互斥规则 ``type_a`` / ``type_b`` 必须非空；同名规则（``name`` 重复）会报警告
  并合并 / 去重。

使用方式
--------

>>> from pathlib import Path
>>> from cert_audit.config_loader import load_config
>>> cfg = load_config(Path("config/audit_config.yaml"))   # doctest: +SKIP
>>> cfg.rule_weights["R4"]
8
>>> cfg.warn_days
90

若路径不存在 / 不是合法 YAML / 顶层不是 dict → :class:`ConfigLoadError`。
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import yaml

from cert_audit.engine.scoring import (
    DEFAULT_HIGH_MIN,
    DEFAULT_LOW_MIN,
    DEFAULT_MEDIUM_MIN,
    DEFAULT_RULE_WEIGHTS,
    RiskThresholds,
)
from cert_audit.engine.post_cert_matrix import CertAliasMap
from cert_audit.rules.finding import (
    RULE_IDS,
    RULE_R1_MISSING,
    RULE_R2_EXPIRED,
    RULE_R3_MISMATCH,
    RULE_R4_UNAUTHORIZED,
    RULE_R5_CONFLICT,
)
from cert_audit.rules.r5_cert_conflict import (
    DEFAULT_MUTEX_RULES,
    MutexRule,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# 异常
# ---------------------------------------------------------------------------


class ConfigLoadError(Exception):
    """配置文件加载失败：路径不存在 / YAML 解析失败 / 顶层不是 dict。"""


class ConfigValidationError(Exception):
    """配置内容语义错误：权重非法 / 阈值倒序 / 别名循环 / 互斥规则冲突等。"""


# ---------------------------------------------------------------------------
# 顶层数据类
# ---------------------------------------------------------------------------


#: 默认预警窗口（天）：证书到期前 N 天进入 ``EXPIRING_SOON``。
DEFAULT_WARN_DAYS: int = 90

#: 默认数据目录（相对项目根）
DEFAULT_DATA_DIR: str = "data/mock"

#: 默认输出目录
DEFAULT_OUT_DIR: str = "reports"


@dataclass(frozen=True)
class Config:
    """体检器统一配置（来自 ``config/audit_config.yaml`` + 环境变量覆盖）。

    Attributes
    ----------
    alias_map:
        证书口语/简称 → 枚举值的归一化映射（含 ``universal_certs``）。
    mutex_rules:
        互斥证书规则列表；为 ``()`` 时表示「禁用互斥扫描」。
    rule_weights:
        五类规则的权重；缺键时回退到 :data:`DEFAULT_RULE_WEIGHTS`。
    risk_thresholds:
        风险档位阈值；缺省时使用 :class:`RiskThresholds` 默认值。
    warn_days:
        证书到期预警天数（> 0）。
    data_dir:
        数据目录（字符串，相对或绝对）；CLI 层负责拼接。
    out_dir:
        报告输出目录（字符串）；CLI 层负责拼接。
    source_path:
        配置文件实际路径（None 表示「使用纯默认值构造」）。
    """

    alias_map: CertAliasMap = field(default_factory=CertAliasMap.empty)
    mutex_rules: Tuple[MutexRule, ...] = ()
    rule_weights: Dict[str, int] = field(default_factory=dict)
    risk_thresholds: RiskThresholds = field(default_factory=RiskThresholds)
    warn_days: int = DEFAULT_WARN_DAYS
    data_dir: str = DEFAULT_DATA_DIR
    out_dir: str = DEFAULT_OUT_DIR
    source_path: Optional[str] = None

    def __post_init__(self) -> None:
        """构造期校验：rule_weights 至少覆盖全部 RULE_IDS。"""

        # rule_weights 必须包含全部 RULE_IDS（保证运行时零分支）
        missing = [r for r in RULE_IDS if r not in self.rule_weights]
        if missing:
            raise ConfigValidationError(
                f"Config.rule_weights 缺少规则权重：{missing}。"
                f" 已提供的键：{sorted(self.rule_weights.keys())}。"
            )
        # 权重值必须非负整数（防御 YAML 写成字符串 / 浮点）
        for rid, w in self.rule_weights.items():
            if not isinstance(w, int) or isinstance(w, bool) or w < 0:
                raise ConfigValidationError(
                    f"Config.rule_weights[{rid!r}] 必须是 ≥ 0 的整数，得到 {w!r}"
                )
        # warn_days 必须 > 0
        if not isinstance(self.warn_days, int) or isinstance(self.warn_days, bool) or self.warn_days <= 0:
            raise ConfigValidationError(
                f"Config.warn_days 必须是 > 0 的整数，得到 {self.warn_days!r}"
            )
        # mutex_rules 内部去重（同 name 视为同规则）
        seen_names = set()
        deduped: List[MutexRule] = []
        for r in self.mutex_rules:
            if r.name in seen_names:
                logger.warning(
                    "Config.mutex_rules 发现重复规则名 %r，已去重（保留首条）",
                    r.name,
                )
                continue
            seen_names.add(r.name)
            deduped.append(r)
        object.__setattr__(self, "mutex_rules", tuple(deduped))

    # ------------------------------------------------------------------ 工具

    def mutex_rules_list(self) -> List[MutexRule]:
        """返回 ``mutex_rules`` 的 list 视图（便于传给 ``r5.detect(..., mutex_rules=...)``）。"""
        return list(self.mutex_rules)

    def get_weight(self, rule_id: str) -> int:
        """获取规则权重；rule_id 不在 RULE_IDS → 返回 0 并 warning。"""
        if rule_id not in RULE_IDS:
            logger.warning("Config.get_weight 接收到非 R1-R5 的 rule_id=%r", rule_id)
            return 0
        return int(self.rule_weights[rule_id])

    def to_dict(self) -> Dict[str, Any]:
        """转可 JSON / YAML 序列化的 dict（便于配置回写 / diff）。"""
        return {
            "cert_aliases": dict(self.alias_map.aliases),
            "universal_certs": sorted(self.alias_map.universal_certs),
            "mutex_rules": [
                {"name": r.name, "type_a": r.type_a, "type_b": r.type_b}
                for r in self.mutex_rules
            ],
            "rule_weights": dict(self.rule_weights),
            "risk_thresholds": self.risk_thresholds.to_dict(),
            "warn_days": self.warn_days,
            "data_dir": self.data_dir,
            "out_dir": self.out_dir,
            "source_path": self.source_path,
        }

    @classmethod
    def defaults(cls) -> "Config":
        """构造纯默认配置（不读 YAML、不读环境变量）；便于测试。"""
        return cls(
            alias_map=CertAliasMap.empty(),
            mutex_rules=tuple(DEFAULT_MUTEX_RULES),
            rule_weights=dict(DEFAULT_RULE_WEIGHTS),
            risk_thresholds=RiskThresholds(),
            warn_days=DEFAULT_WARN_DAYS,
            data_dir=DEFAULT_DATA_DIR,
            out_dir=DEFAULT_OUT_DIR,
            source_path=None,
        )


# ---------------------------------------------------------------------------
# 顶层加载入口
# ---------------------------------------------------------------------------


def load_config(
    path: Optional[Path | str] = None,
    *,
    apply_env: bool = True,
) -> Config:
    """加载 YAML 配置 + 环境变量覆盖，返回 :class:`Config`。

    Parameters
    ----------
    path:
        配置文件路径；为 ``None`` 或路径不存在 → 使用 :meth:`Config.defaults`，
        但仍走环境变量覆盖（``apply_env=True`` 时）。
    apply_env:
        是否应用 ``AUDIT_*`` 环境变量覆盖；测试场景可关闭。

    Returns
    -------
    Config:
        校验通过的统一配置对象。

    Raises
    ------
    ConfigLoadError:
        YAML 解析失败 / 顶层不是 dict。
    ConfigValidationError:
        权重 / 阈值 / 别名 / 互斥规则语义错误。

    Notes
    -----
    加载顺序：**YAML 解析 → 字段归一 → 校验 → 环境变量覆盖 → 二次校验**。
    若 YAML 与 env 同时设置同一字段，env 优先级更高（CI 临时切换友好）。
    """

    raw: Dict[str, Any] = {}
    source_path: Optional[str] = None

    if path is not None:
        p = Path(path)
        if p.exists() and p.is_file():
            try:
                text = p.read_text(encoding="utf-8")
            except OSError as exc:
                raise ConfigLoadError(
                    f"无法读取配置文件 {p}：{exc}"
                ) from exc
            try:
                loaded = yaml.safe_load(text)
            except yaml.YAMLError as exc:
                raise ConfigLoadError(
                    f"配置文件 {p} 不是合法 YAML：{exc}"
                ) from exc
            if loaded is None:
                loaded = {}
            if not isinstance(loaded, dict):
                raise ConfigLoadError(
                    f"配置文件 {p} 顶层必须是 dict，得到 {type(loaded).__name__}"
                )
            raw = loaded
            source_path = str(p)
            logger.info("ConfigLoader 加载 %s，键：%s", p, sorted(raw.keys()))
        else:
            logger.warning(
                "ConfigLoader 配置文件 %s 不存在或不是文件，使用默认值", p
            )

    # 1) 解析 cert_aliases / universal_certs
    alias_map = _parse_alias_map(raw)

    # 2) 解析 mutex_rules（YAML 缺失 → 使用 DEFAULT_MUTEX_RULES）
    mutex_rules = _parse_mutex_rules(raw.get("mutex_rules"))

    # 3) 解析 rule_weights（缺失的键 → DEFAULT_RULE_WEIGHTS 兜底）
    rule_weights = _parse_rule_weights(raw.get("rule_weights"))

    # 4) 解析 risk_thresholds
    risk_thresholds = _parse_risk_thresholds(raw.get("risk_thresholds"))

    # 5) warn_days
    warn_days = _parse_warn_days(raw.get("warn_days"))

    # 6) data_dir / out_dir
    data_dir = str(raw.get("data_dir", DEFAULT_DATA_DIR))
    out_dir = str(raw.get("out_dir", DEFAULT_OUT_DIR))

    # ---- 环境变量覆盖（CI / 临时复跑） ----
    if apply_env:
        env_data_dir = os.environ.get("AUDIT_DATA_DIR")
        if env_data_dir:
            logger.info("环境变量 AUDIT_DATA_DIR=%r 覆盖 data_dir", env_data_dir)
            data_dir = env_data_dir
        env_out_dir = os.environ.get("AUDIT_OUT_DIR")
        if env_out_dir:
            logger.info("环境变量 AUDIT_OUT_DIR=%r 覆盖 out_dir", env_out_dir)
            out_dir = env_out_dir
        env_warn_days = os.environ.get("AUDIT_WARN_DAYS")
        if env_warn_days:
            try:
                wd = int(env_warn_days)
                if wd > 0:
                    logger.info("环境变量 AUDIT_WARN_DAYS=%r 覆盖 warn_days", env_warn_days)
                    warn_days = wd
                else:
                    logger.warning(
                        "环境变量 AUDIT_WARN_DAYS=%r 不是正整数，忽略", env_warn_days
                    )
            except ValueError:
                logger.warning(
                    "环境变量 AUDIT_WARN_DAYS=%r 不是整数，忽略", env_warn_days
                )

    cfg = Config(
        alias_map=alias_map,
        mutex_rules=tuple(mutex_rules),
        rule_weights=rule_weights,
        risk_thresholds=risk_thresholds,
        warn_days=warn_days,
        data_dir=data_dir,
        out_dir=out_dir,
        source_path=source_path,
    )
    logger.info(
        "ConfigLoader 构造完成：source=%s, warn_days=%d, mutex_rules=%d, "
        "weights=%s, thresholds=%s",
        cfg.source_path or "<defaults>",
        cfg.warn_days,
        len(cfg.mutex_rules),
        cfg.rule_weights,
        cfg.risk_thresholds.to_dict(),
    )
    return cfg


# ---------------------------------------------------------------------------
# 子解析函数
# ---------------------------------------------------------------------------


def _parse_alias_map(raw: Mapping[str, Any]) -> CertAliasMap:
    """从 YAML dict 解析 :class:`CertAliasMap`；同时校验别名无循环。

    期望的 YAML 结构：

    .. code-block:: yaml

        cert_aliases:
          执业医师证: PRACTICE_LICENSE      # ← key 是口语/简称，value 是枚举
          执业护士证: PRACTICE_LICENSE
        universal_certs:
          - FIRST_AID_CERT                 # ← 也可放在 cert_aliases 之下

    Notes
    -----
    ``CertAliasMap.from_dict`` 的入参语义是「顶层含 ``cert_aliases``/``aliases``
    键」，与本函数传入的「已经是别名 dict」的语义不同；因此本函数直接显式构造
    :class:`CertAliasMap`，避免误把 key 当成嵌套键吞掉。
    """

    section = raw.get("cert_aliases") or raw.get("aliases")
    if not section:
        return CertAliasMap.empty()

    if not isinstance(section, Mapping):
        raise ConfigValidationError(
            f"cert_aliases 必须是 dict，得到 {type(section).__name__}"
        )

    # 直接构造（__post_init__ 已做归一 + 循环检测）
    try:
        alias_map = CertAliasMap(
            aliases={str(k): str(v) for k, v in section.items()},
            universal_certs=frozenset(),
        )
    except ValueError as exc:
        raise ConfigValidationError(f"cert_aliases 不合法：{exc}") from exc

    # universal_certs 兼容顶层放 / cert_aliases 内放
    universal: Iterable[str]
    if "universal_certs" in section:
        universal = section.get("universal_certs") or ()
    else:
        universal = raw.get("universal_certs") or ()

    if universal:
        merged = alias_map.universal_certs | frozenset(
            str(x).strip().upper() for x in universal
        )
        alias_map = CertAliasMap(
            aliases=alias_map.aliases,
            universal_certs=merged,
        )

    logger.info(
        "ConfigLoader 解析 cert_aliases：%d 条别名 + %d 条 universal_certs",
        len(alias_map.aliases),
        len(alias_map.universal_certs),
    )
    return alias_map


def _parse_mutex_rules(section: Any) -> List[MutexRule]:
    """从 YAML 列表解析 :class:`MutexRule` 列表；section 缺失 → 默认规则。"""

    if section is None:
        logger.info(
            "ConfigLoader mutex_rules 缺失，使用 DEFAULT_MUTEX_RULES（%d 条）",
            len(DEFAULT_MUTEX_RULES),
        )
        return list(DEFAULT_MUTEX_RULES)

    if not isinstance(section, list):
        raise ConfigValidationError(
            f"mutex_rules 必须是 list，得到 {type(section).__name__}"
        )

    rules: List[MutexRule] = []
    for idx, item in enumerate(section):
        if not isinstance(item, Mapping):
            raise ConfigValidationError(
                f"mutex_rules[{idx}] 必须是 dict，得到 {type(item).__name__}"
            )
        try:
            rule = MutexRule(
                name=str(item.get("name", "")).strip(),
                type_a=str(item.get("type_a", "")).strip(),
                type_b=str(item.get("type_b", "")).strip(),
            )
        except ValueError as exc:
            raise ConfigValidationError(
                f"mutex_rules[{idx}] 不合法：{exc}"
            ) from exc
        rules.append(rule)
    logger.info("ConfigLoader 解析 mutex_rules：%d 条", len(rules))
    return rules


def _parse_rule_weights(section: Any) -> Dict[str, int]:
    """从 YAML dict 解析规则权重；缺失的键 → :data:`DEFAULT_RULE_WEIGHTS`。"""

    out: Dict[str, int] = {}
    if section is None:
        out.update(DEFAULT_RULE_WEIGHTS)
        logger.info("ConfigLoader rule_weights 缺失，使用默认权重")
    else:
        if not isinstance(section, Mapping):
            raise ConfigValidationError(
                f"rule_weights 必须是 dict，得到 {type(section).__name__}"
            )
        # 先复制默认，再覆盖
        out.update(DEFAULT_RULE_WEIGHTS)
        for rid, w in section.items():
            rid_u = str(rid).strip().upper()
            if rid_u not in RULE_IDS:
                raise ConfigValidationError(
                    f"rule_weights 含未知规则 {rid_u!r}（允许：{RULE_IDS}）"
                )
            try:
                w_int = int(w)
            except (TypeError, ValueError) as exc:
                raise ConfigValidationError(
                    f"rule_weights[{rid_u}] 必须是整数，得到 {w!r}"
                ) from exc
            if w_int < 0:
                raise ConfigValidationError(
                    f"rule_weights[{rid_u}] 必须 ≥ 0，得到 {w_int}"
                )
            out[rid_u] = w_int
        logger.info(
            "ConfigLoader 解析 rule_weights：覆盖后=%s",
            {k: out[k] for k in RULE_IDS},
        )
    return out


def _parse_risk_thresholds(section: Any) -> RiskThresholds:
    """从 YAML dict 解析风险档位阈值；缺失 → :class:`RiskThresholds` 默认。"""

    if section is None:
        logger.info(
            "ConfigLoader risk_thresholds 缺失，使用默认："
            f"high≥{DEFAULT_HIGH_MIN}/medium≥{DEFAULT_MEDIUM_MIN}/low≥{DEFAULT_LOW_MIN}"
        )
        return RiskThresholds()

    if not isinstance(section, Mapping):
        raise ConfigValidationError(
            f"risk_thresholds 必须是 dict，得到 {type(section).__name__}"
        )
    try:
        return RiskThresholds.from_dict(section)
    except ValueError as exc:
        raise ConfigValidationError(f"risk_thresholds 不合法：{exc}") from exc


def _parse_warn_days(section: Any) -> int:
    """从 YAML 标量解析预警天数；缺失 → :data:`DEFAULT_WARN_DAYS`。"""

    if section is None:
        return DEFAULT_WARN_DAYS
    try:
        wd = int(section)
    except (TypeError, ValueError) as exc:
        raise ConfigValidationError(
            f"warn_days 必须是正整数，得到 {section!r}"
        ) from exc
    if wd <= 0:
        raise ConfigValidationError(f"warn_days 必须 > 0，得到 {wd}")
    return wd


__all__ = [
    "Config",
    "ConfigLoadError",
    "ConfigValidationError",
    "DEFAULT_DATA_DIR",
    "DEFAULT_OUT_DIR",
    "DEFAULT_WARN_DAYS",
    "load_config",
]
