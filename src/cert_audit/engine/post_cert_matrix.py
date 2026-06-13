"""岗位-证书需求矩阵：根据 posts.yaml 构建 post_code ↔ cert_type 的双向查询。

设计动机
--------

医务科/人事科日常回答三类问题：

1. 「某岗位需要持哪些证？」→ ``required_for_post(post_code)``
2. 「某岗位是否必须某证书？」→ ``is_required(post_code, cert_type)``
3. 「某证书通常用于哪些岗位？」→ ``posts_holding_cert(cert_type)``

本模块把 ``posts.yaml`` 的 ``required_cert_types`` list 列一次性构建为双向索引，
规则层（R1 持证缺失 / R3 类型错位 / R4 越权访问范围判定）均以此为唯一事实来源，
避免在多处重新解析 YAML 后口径不一致。

证书类型别名
------------

现实中山「执业证」与「执业医师证」、「急救证」与「FIRST_AID_CERT」等口语/简称
会混用。规则层若严格按枚举值比对，会大量误报。模块通过 :class:`CertAliasMap`
支持两类映射：

* **canonical 别名**：把口语化写法归一到枚举值（如 ``执业医师证 → PRACTICE_LICENSE``）
* **universal 白名单**：某些证书允许多岗通用（如 ``FIRST_AID_CERT`` 在所有
  ``risk_level >= medium`` 岗位被视为隐含必需），通过 ``universal_certs`` 入参
  在 ``required_for_post`` 阶段自动合并。

边界处理
--------

* ``posts_df`` 为空 / 缺失必需列 → 构造为空矩阵，所有查询返回 ``False`` / ``[]``，
  并通过 ``logger.warning`` 提示，避免上游因空数据崩溃。
* ``post_code`` / ``cert_type`` 含未在 :data:`cert_audit.loaders.dataset.CERT_TYPES`
  集合内的值（loader 仅 warning 但保留）→ 原样保留，不做归一化也不抛错，
  便于 mock 阶段注入「非常规类型」异常。
* ``required_cert_types`` 单元格不是 list（loader 已规范化）→ 视为 ``[]``。
* ``CertAliasMap`` 检测到循环映射（``A → B`` 且 ``B → A``）→ 启动期 ``ValueError``。
"""

from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Iterable, Mapping

import pandas as pd

from cert_audit.loaders.dataset import CERT_TYPES

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# 常量：post_cert_matrix 期望的列名（与 config/schema.md v1.0 对齐）
# ---------------------------------------------------------------------------

COL_POST_CODE = "post_code"
COL_REQUIRED_CERT_TYPES = "required_cert_types"
COL_RISK_LEVEL = "risk_level"
COL_DEPT_ID = "dept_id"
COL_POST_NAME = "post_name"


# ---------------------------------------------------------------------------
# 证书类型别名映射
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CertAliasMap:
    """证书类型口语/简称 → 枚举值的归一化映射。

    Attributes
    ----------
    aliases:
        形如 ``{"执业医师证": "PRACTICE_LICENSE", "first_aid": "FIRST_AID_CERT"}``。
        key 不区分大小写；构造时统一转大写+去空格。
    universal_certs:
        跨岗位通用的证书集合，查询 ``required_for_post`` 时会自动并入。
        例如 ``{"FIRST_AID_CERT", "PRACTICE_LICENSE"}``。
    """

    aliases: Mapping[str, str] = field(default_factory=dict)
    universal_certs: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        # key 归一化（大写 + strip + 替换空白为下划线），便于 YAML 配置侧写法宽松
        norm = {}
        for raw, canon in (self.aliases or {}).items():
            k = _normalize_cert_key(raw)
            if not k:
                continue
            v = str(canon).strip().upper()
            if not v:
                continue
            norm[k] = v
        object.__setattr__(self, "aliases", norm)

        # universal_certs 归一为大写 frozenset
        u = frozenset(str(x).strip().upper() for x in (self.universal_certs or ()))
        object.__setattr__(self, "universal_certs", u)

        # 检测循环：A → B → A
        for k, v in norm.items():
            if v in norm and norm[v] == k and k != v:
                raise ValueError(
                    f"CertAliasMap 检测到循环别名：{k!r} ↔ {v!r}，请去除其一"
                )

    def normalize(self, cert_type: str) -> str:
        """把口语/简称归一为枚举值；不在映射表中则原样返回（已 strip+upper）。"""
        if cert_type is None:
            return ""
        s = str(cert_type).strip()
        if not s:
            return ""
        s_norm = _normalize_cert_key(s)
        if s_norm in self.aliases:
            return self.aliases[s_norm]
        # 大写匹配（兼容 "practice_license" 这种 snake 大小写混乱输入）
        return s.upper()

    @classmethod
    def empty(cls) -> "CertAliasMap":
        """空映射（占位 / 测试用）。"""
        return cls(aliases={}, universal_certs=frozenset())

    @classmethod
    def from_dict(cls, data: Mapping | None) -> "CertAliasMap":
        """从 YAML/JSON 风格的 dict 构造，未传或字段缺失使用空值。"""
        if not data:
            return cls.empty()
        aliases = data.get("cert_aliases") or data.get("aliases") or {}
        universal = data.get("universal_certs") or data.get("universals") or []
        return cls(aliases=dict(aliases), universal_certs=frozenset(universal))


def _normalize_cert_key(s: str) -> str:
    """证书类型 key 归一化：大写 + strip + 空白替下划线。"""
    return str(s).strip().upper().replace(" ", "_").replace("-", "_")


# ---------------------------------------------------------------------------
# 岗位-证书需求矩阵
# ---------------------------------------------------------------------------


class PostCertMatrix:
    """岗位 ↔ 证书类型 双向查询矩阵（不可变）。

    构造方式
    --------

    >>> matrix = PostCertMatrix.from_posts(posts_df)                  # 默认无别名
    >>> matrix = PostCertMatrix.from_posts(posts_df, alias_map=am)     # 自定义别名
    >>> matrix = PostCertMatrix.from_posts(posts_df, universal_certs={"FIRST_AID_CERT"})

    Attributes (公开只读)
    --------------------

    * ``post_to_required`` : ``dict[str, frozenset[str]]`` — post_code → 必需证书集合
    * ``cert_to_posts`` : ``dict[str, frozenset[str]]`` — cert_type → 适用岗位集合
    * ``post_to_dept`` : ``dict[str, str]`` — post_code → dept_id（便于规则层定位）
    * ``post_to_risk`` : ``dict[str, str]`` — post_code → risk_level
    * ``post_to_name`` : ``dict[str, str]`` — post_code → 中文岗位名
    * ``alias_map`` : :class:`CertAliasMap` — 别名映射（可能为空）
    """

    __slots__ = (
        "post_to_required",
        "cert_to_posts",
        "post_to_dept",
        "post_to_risk",
        "post_to_name",
        "alias_map",
    )

    def __init__(
        self,
        post_to_required: Mapping[str, Iterable[str]],
        cert_to_posts: Mapping[str, Iterable[str]],
        post_to_dept: Mapping[str, str],
        post_to_risk: Mapping[str, str],
        post_to_name: Mapping[str, str],
        alias_map: CertAliasMap | None = None,
    ) -> None:
        # 归一为 frozenset（不可变，便于做 set 比较）
        self.post_to_required: dict[str, frozenset[str]] = {
            str(k): frozenset(v) for k, v in post_to_required.items()
        }
        self.cert_to_posts: dict[str, frozenset[str]] = {
            str(k): frozenset(v) for k, v in cert_to_posts.items()
        }
        self.post_to_dept: dict[str, str] = dict(post_to_dept)
        self.post_to_risk: dict[str, str] = dict(post_to_risk)
        self.post_to_name: dict[str, str] = dict(post_to_name)
        self.alias_map: CertAliasMap = alias_map or CertAliasMap.empty()

    # ------------------------------------------------------------------
    # 构造入口
    # ------------------------------------------------------------------

    @classmethod
    def from_posts(
        cls,
        posts_df: pd.DataFrame,
        alias_map: CertAliasMap | None = None,
        universal_certs: Iterable[str] | None = None,
    ) -> "PostCertMatrix":
        """从 ``load_posts`` 输出的 DataFrame 构建矩阵。

        Parameters
        ----------
        posts_df:
            含 ``post_code`` / ``required_cert_types`` 列的 DataFrame；
            ``dept_id`` / ``risk_level`` / ``post_name`` 列若存在会被记录。
        alias_map:
            可选别名映射；为 ``None`` 时构造空映射。
        universal_certs:
            跨岗位通用证书集合（与 alias_map.universal_certs 合并）。

        Notes
        -----
        * ``posts_df`` 为 ``None`` / 空 → 返回空矩阵（所有查询返回 ``False`` / ``[]``）
        * ``required_cert_types`` 单元格非 list → 视为 ``[]``
        * 证书类型若未在 :data:`CERT_TYPES` 内 → 原样保留（loader 已 warning）
        * 若 ``alias_map`` 与 ``universal_certs`` 同时传入，union 合并
        """
        # 处理 None / 空
        if posts_df is None or len(posts_df) == 0:
            logger.warning(
                "PostCertMatrix.from_posts 接收到空 posts_df，构造空矩阵。"
                " 所有 required 查询将返回空集。"
            )
            return cls(
                post_to_required={},
                cert_to_posts={},
                post_to_dept={},
                post_to_risk={},
                post_to_name={},
                alias_map=alias_map or CertAliasMap.empty(),
            )

        # 必需列校验
        missing_cols = [
            c
            for c in (COL_POST_CODE, COL_REQUIRED_CERT_TYPES)
            if c not in posts_df.columns
        ]
        if missing_cols:
            raise ValueError(
                f"posts_df 缺少必需列 {missing_cols}；实际列={list(posts_df.columns)}"
            )

        # 别名 map 合并 universal_certs
        if alias_map is None:
            alias_map = CertAliasMap.empty()
        if universal_certs:
            merged_universal = alias_map.universal_certs | frozenset(
                str(x).strip().upper() for x in universal_certs
            )
            alias_map = CertAliasMap(
                aliases=alias_map.aliases,
                universal_certs=merged_universal,
            )

        post_to_required: dict[str, set[str]] = {}
        cert_to_posts: dict[str, set[str]] = defaultdict(set)
        post_to_dept: dict[str, str] = {}
        post_to_risk: dict[str, str] = {}
        post_to_name: dict[str, str] = {}

        for _, row in posts_df.iterrows():
            post_code = str(row[COL_POST_CODE]).strip()
            if not post_code:
                continue

            # required_cert_types 可能为 list 或其它（loader 已规范化）
            raw_required = row[COL_REQUIRED_CERT_TYPES]
            if isinstance(raw_required, (list, tuple, set, frozenset)):
                required_list = list(raw_required)
            elif raw_required is None or (isinstance(raw_required, float) and pd.isna(raw_required)):
                required_list = []
            else:
                # 字符串（极端兜底）：按逗号分割
                required_list = [s.strip() for s in str(raw_required).split(",") if s.strip()]

            # 归一化 + 过滤空字符串
            required_norm: set[str] = set()
            for c in required_list:
                n = alias_map.normalize(c)
                if n:
                    required_norm.add(n)
            # 合并 universal_certs
            required_norm |= set(alias_map.universal_certs)

            post_to_required[post_code] = required_norm
            for c in required_norm:
                cert_to_posts[c].add(post_code)

            if COL_DEPT_ID in posts_df.columns:
                v = row.get(COL_DEPT_ID)
                if v is not None and not (isinstance(v, float) and pd.isna(v)):
                    post_to_dept[post_code] = str(v).strip()
            if COL_RISK_LEVEL in posts_df.columns:
                v = row.get(COL_RISK_LEVEL)
                if v is not None and not (isinstance(v, float) and pd.isna(v)):
                    post_to_risk[post_code] = str(v).strip()
            if COL_POST_NAME in posts_df.columns:
                v = row.get(COL_POST_NAME)
                if v is not None and not (isinstance(v, float) and pd.isna(v)):
                    post_to_name[post_code] = str(v).strip()

        return cls(
            post_to_required=post_to_required,
            cert_to_posts=dict(cert_to_posts),
            post_to_dept=post_to_dept,
            post_to_risk=post_to_risk,
            post_to_name=post_to_name,
            alias_map=alias_map,
        )

    # ------------------------------------------------------------------
    # 查询接口（核心 4 个 + 2 个辅助）
    # ------------------------------------------------------------------

    def is_required(self, post_code: str, cert_type: str) -> bool:
        """``post_code`` 岗位是否必须持有 ``cert_type`` 证书（含别名归一）。

        * ``post_code`` 不存在 → 返回 ``False``
        * ``cert_type`` 为空 → 返回 ``False``
        * 名称会先经过 :meth:`CertAliasMap.normalize`
        """
        if not post_code or not cert_type:
            return False
        required = self.post_to_required.get(str(post_code))
        if not required:
            return False
        return self.alias_map.normalize(cert_type) in required

    def required_for_post(self, post_code: str) -> list[str]:
        """返回 ``post_code`` 岗位必需的证书类型列表（排序稳定）。

        * ``post_code`` 不存在 → 返回 ``[]``
        * 已自动并入 ``alias_map.universal_certs``
        """
        if not post_code:
            return []
        required = self.post_to_required.get(str(post_code))
        if not required:
            return []
        return sorted(required)

    def posts_holding_cert(self, cert_type: str) -> list[str]:
        """返回所有「必需 ``cert_type``」的岗位列表（排序稳定，反向查询）。

        * ``cert_type`` 为空 → 返回 ``[]``
        * 已用 :meth:`CertAliasMap.normalize` 归一
        """
        if not cert_type:
            return []
        norm = self.alias_map.normalize(cert_type)
        posts = self.cert_to_posts.get(norm)
        if not posts:
            return []
        return sorted(posts)

    # ------------------------------------------------------------------
    # 辅助接口（规则层常用）
    # ------------------------------------------------------------------

    def missing_for_post(self, post_code: str, held_types: Iterable[str]) -> list[str]:
        """计算 ``post_code`` 岗位缺少哪些必需证书（在必需集合但不在 ``held_types``）。

        Parameters
        ----------
        post_code:
            岗位代码。
        held_types:
            员工实际持有的证书类型集合（可为任意可迭代）。

        Returns
        -------
        list[str]
            缺少的证书类型列表（已排序）。若岗位不存在或员工持证齐全，返回 ``[]``。
        """
        required = self.required_for_post(post_code)
        if not required:
            return []
        held_norm = {self.alias_map.normalize(c) for c in held_types if c}
        held_norm.discard("")
        return [c for c in required if c not in held_norm]

    def post_codes(self) -> list[str]:
        """返回所有岗位代码（排序）。"""
        return sorted(self.post_to_required.keys())

    def cert_types_covered(self) -> list[str]:
        """返回矩阵中所有「被岗位声明为必需」的证书类型（排序）。"""
        return sorted(self.cert_to_posts.keys())

    def summary(self) -> dict:
        """统计信息（便于 CLI / 报告顶部展示）。"""
        return {
            "post_count": len(self.post_to_required),
            "cert_count": len(self.cert_to_posts),
            "alias_count": len(self.alias_map.aliases),
            "universal_certs": sorted(self.alias_map.universal_certs),
        }

    # ------------------------------------------------------------------
    # 序列化
    # ------------------------------------------------------------------

    def to_dict(self) -> dict:
        """导出为可 JSON 序列化的 dict（用于报告 / 配置审计回放）。"""
        return {
            "post_to_required": {k: sorted(v) for k, v in self.post_to_required.items()},
            "cert_to_posts": {k: sorted(v) for k, v in self.cert_to_posts.items()},
            "post_to_dept": dict(self.post_to_dept),
            "post_to_risk": dict(self.post_to_risk),
            "post_to_name": dict(self.post_to_name),
            "alias_map": {
                "aliases": dict(self.alias_map.aliases),
                "universal_certs": sorted(self.alias_map.universal_certs),
            },
        }

    def __repr__(self) -> str:  # pragma: no cover - 仅调试用
        s = self.summary()
        return (
            f"PostCertMatrix(posts={s['post_count']}, "
            f"certs={s['cert_count']}, aliases={s['alias_count']})"
        )


__all__ = [
    "CertAliasMap",
    "PostCertMatrix",
    "COL_POST_CODE",
    "COL_REQUIRED_CERT_TYPES",
    "COL_RISK_LEVEL",
    "COL_DEPT_ID",
    "COL_POST_NAME",
]