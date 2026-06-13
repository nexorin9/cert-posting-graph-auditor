"""T07 岗位-证书需求矩阵单元测试。

测试目标：覆盖 :mod:`cert_audit.engine.post_cert_matrix` 的核心查询与别名映射，
便于医务科 / 人事科复跑「某岗位需要持哪些证？」「某证书通常用于哪些岗？」。

被测对象：

* :class:`CertAliasMap` —— 证书类型口语/简称归一化（含循环检测）
* :class:`PostCertMatrix` —— 岗位 ↔ 证书类型 双向查询矩阵
"""
from __future__ import annotations

import pandas as pd
import pytest

from cert_audit.engine.post_cert_matrix import (
    CertAliasMap,
    PostCertMatrix,
)


# ---------------------------------------------------------------------------
# 工具：构造最小 posts DataFrame
# ---------------------------------------------------------------------------


def _posts_df(rows):
    """把 ``[(post_code, required_certs, ...), ...]`` 转为 DataFrame。"""
    data = []
    for row in rows:
        if len(row) == 2:
            pc, req = row
            data.append({
                "post_code": pc,
                "required_cert_types": list(req),
                "dept_id": "",
                "post_name": "",
                "risk_level": "",
            })
        else:
            pc, req, dept, name, risk = row
            data.append({
                "post_code": pc,
                "required_cert_types": list(req),
                "dept_id": dept,
                "post_name": name,
                "risk_level": risk,
            })
    return pd.DataFrame(data)


# ---------------------------------------------------------------------------
# 1. CertAliasMap 基础
# ---------------------------------------------------------------------------


class TestCertAliasMapBasics:
    def test_empty(self):
        """空映射 → 空字典 + 空 frozenset。"""
        m = CertAliasMap.empty()
        assert m.aliases == {}
        assert m.universal_certs == frozenset()

    def test_from_dict_empty(self):
        """from_dict 接受 None 与空 dict。"""
        assert CertAliasMap.from_dict(None).aliases == {}
        assert CertAliasMap.from_dict({}).aliases == {}

    def test_from_dict_with_aliases(self):
        """从 dict 加载 aliases。"""
        m = CertAliasMap.from_dict({
            "cert_aliases": {"执业医师证": "PRACTICE_LICENSE"},
            "universal_certs": ["FIRST_AID_CERT"],
        })
        assert m.normalize("执业医师证") == "PRACTICE_LICENSE"
        assert "FIRST_AID_CERT" in m.universal_certs

    def test_from_dict_missing_keys(self):
        """缺失 key 时用空值兜底。"""
        m = CertAliasMap.from_dict({"foo": "bar"})
        assert m.aliases == {}
        assert m.universal_certs == frozenset()

    def test_from_dict_alternate_keys(self):
        """支持 ``aliases`` / ``universals`` 别名 key。"""
        m = CertAliasMap.from_dict({
            "aliases": {"X": "Y"},
            "universals": ["Z"],
        })
        assert m.normalize("X") == "Y"
        assert "Z" in m.universal_certs


# ---------------------------------------------------------------------------
# 2. CertAliasMap.normalize() 归一化语义
# ---------------------------------------------------------------------------


class TestCertAliasNormalize:
    def test_basic_alias(self):
        """口语 → 枚举。"""
        m = CertAliasMap(aliases={"执业医师证": "PRACTICE_LICENSE"})
        assert m.normalize("执业医师证") == "PRACTICE_LICENSE"

    def test_case_insensitive(self):
        """key 不区分大小写。"""
        m = CertAliasMap(aliases={"first_aid": "FIRST_AID_CERT"})
        assert m.normalize("FIRST_AID") == "FIRST_AID_CERT"
        assert m.normalize("First_Aid") == "FIRST_AID_CERT"

    def test_whitespace_and_dash(self):
        """key 侧空白与 ``-`` 归一为 ``_``（构造时归一化）。"""
        m = CertAliasMap(aliases={"first aid-cert": "FIRST_AID_CERT"})
        # key 在构造期已归一化为 FIRST_AID_CERT
        assert "FIRST_AID_CERT" in m.aliases
        # 查询时输入须能归一为 FIRST_AID_CERT 才命中
        assert m.normalize("first aid-cert") == "FIRST_AID_CERT"

    def test_alias_lookup_requires_full_match(self):
        """alias 命中需要 key 完全归一一致。"""
        m = CertAliasMap(aliases={"first aid-cert": "FIRST_AID_CERT"})
        # 不完整键 → 走 passthrough（仅大写）
        assert m.normalize("first-aid") == "FIRST-AID"
        assert m.normalize("first aid") == "FIRST AID"

    def test_unknown_passthrough_upper(self):
        """未知 key → 原样大写返回（不在映射表）。"""
        m = CertAliasMap(aliases={"执业医师证": "PRACTICE_LICENSE"})
        assert m.normalize("unknown_cert") == "UNKNOWN_CERT"

    def test_none_returns_empty(self):
        """None → ""。"""
        m = CertAliasMap.empty()
        assert m.normalize(None) == ""

    def test_empty_string_returns_empty(self):
        """空字符串 → ""。"""
        m = CertAliasMap.empty()
        assert m.normalize("") == ""

    def test_whitespace_only(self):
        """纯空白 → ""。"""
        m = CertAliasMap.empty()
        assert m.normalize("   ") == ""


# ---------------------------------------------------------------------------
# 3. CertAliasMap 循环检测
# ---------------------------------------------------------------------------


class TestCertAliasMapCycle:
    def test_cycle_raises(self):
        """A→B 且 B→A 启动期 ValueError。"""
        with pytest.raises(ValueError, match="循环别名"):
            CertAliasMap(aliases={"A": "B", "B": "A"})

    def test_self_loop_ok(self):
        """A→A 视为同义（归一化），不报错。"""
        # 注：自映射在归一化时是 identity，无害
        m = CertAliasMap(aliases={"A": "A"})
        assert m.normalize("A") == "A"

    def test_long_chain_no_cycle(self):
        """A→B→C（D 不在映射内）不构成循环。"""
        # 注意：归一化时只看 key 是否在 aliases 中。如果 C 不在 aliases 中，
        # 那么 B→C 不会形成循环
        m = CertAliasMap(aliases={"A": "B", "B": "C"})
        assert m.normalize("A") == "B"  # 第一层就停


# ---------------------------------------------------------------------------
# 4. PostCertMatrix.from_posts() 基础构造
# ---------------------------------------------------------------------------


class TestFromPostsBasics:
    def test_empty_df_returns_empty_matrix(self, caplog):
        """空 DataFrame → 空矩阵（warning，不抛错）。"""
        with caplog.at_level("WARNING"):
            m = PostCertMatrix.from_posts(pd.DataFrame())
        assert m.post_to_required == {}
        assert m.cert_to_posts == {}
        assert m.post_codes() == []

    def test_none_returns_empty_matrix(self, caplog):
        with caplog.at_level("WARNING"):
            m = PostCertMatrix.from_posts(None)  # type: ignore[arg-type]
        assert m.post_to_required == {}

    def test_missing_required_columns_raises(self):
        """缺少 post_code / required_cert_types 列 → ValueError。"""
        df = pd.DataFrame({"foo": [1]})
        with pytest.raises(ValueError, match="post_code|required_cert_types"):
            PostCertMatrix.from_posts(df)

    def test_basic_construction(self):
        """基本构造：2 岗位 / 3 证书。"""
        df = _posts_df([
            ("P_US_TECH", ["PRACTICE_LICENSE", "EQUIPMENT_LICENSE"]),
            ("P_NURSE",   ["PRACTICE_LICENSE"]),
        ])
        m = PostCertMatrix.from_posts(df)
        assert m.post_to_required["P_US_TECH"] == frozenset(
            ["PRACTICE_LICENSE", "EQUIPMENT_LICENSE"]
        )
        assert m.post_to_required["P_NURSE"] == frozenset(["PRACTICE_LICENSE"])

    def test_cert_to_posts_inverse(self):
        """cert_to_posts 反向索引正确。"""
        df = _posts_df([
            ("P1", ["A"]),
            ("P2", ["A", "B"]),
        ])
        m = PostCertMatrix.from_posts(df)
        assert set(m.cert_to_posts["A"]) == {"P1", "P2"}
        assert m.cert_to_posts["B"] == frozenset(["P2"])

    def test_dept_name_risk_recorded(self):
        """dept_id / post_name / risk_level 被记录。"""
        df = _posts_df([
            ("P1", ["A"], "D001", "超声医师", "high"),
        ])
        m = PostCertMatrix.from_posts(df)
        assert m.post_to_dept["P1"] == "D001"
        assert m.post_to_name["P1"] == "超声医师"
        assert m.post_to_risk["P1"] == "high"

    def test_empty_required_list(self):
        """required_cert_types 为空 → 该岗位无必需证。"""
        df = _posts_df([("P0", [])])
        m = PostCertMatrix.from_posts(df)
        assert m.post_to_required["P0"] == frozenset()

    def test_blank_post_code_skipped(self):
        """post_code 为空字符串 → 跳过（不报错）。"""
        df = pd.DataFrame({
            "post_code": ["", "P1"],
            "required_cert_types": [["A"], ["B"]],
        })
        m = PostCertMatrix.from_posts(df)
        assert m.post_to_required == {"P1": frozenset(["B"])}


# ---------------------------------------------------------------------------
# 5. PostCertMatrix 别名合并
# ---------------------------------------------------------------------------


class TestAliasIntegration:
    def test_alias_normalize_required(self):
        """is_required 在别名归一后生效。"""
        df = _posts_df([("P1", ["PRACTICE_LICENSE"])])
        m = PostCertMatrix.from_posts(
            df, alias_map=CertAliasMap(aliases={"执业医师证": "PRACTICE_LICENSE"})
        )
        assert m.is_required("P1", "执业医师证") is True
        assert m.is_required("P1", "PRACTICE_LICENSE") is True

    def test_universal_certs_merged(self):
        """universal_certs 自动并入每个岗位的必需集合。"""
        df = _posts_df([("P1", ["A"]), ("P2", [])])
        m = PostCertMatrix.from_posts(
            df, alias_map=CertAliasMap(universal_certs=frozenset(["U"]))
        )
        assert m.required_for_post("P1") == ["A", "U"]
        assert m.required_for_post("P2") == ["U"]

    def test_universal_certs_via_param(self):
        """from_posts 的 universal_certs 参数也会合并。"""
        df = _posts_df([("P1", [])])
        m = PostCertMatrix.from_posts(df, universal_certs={"U"})
        assert m.required_for_post("P1") == ["U"]

    def test_alias_map_and_universal_combined(self):
        """alias_map.universal_certs 与 from_posts 参数 union 合并。"""
        df = _posts_df([("P1", [])])
        am = CertAliasMap(universal_certs=frozenset(["U1"]))
        m = PostCertMatrix.from_posts(df, alias_map=am, universal_certs={"U2"})
        assert set(m.required_for_post("P1")) == {"U1", "U2"}

    def test_required_strings_via_alias(self):
        """required_cert_types 中的口语值被归一。"""
        df = _posts_df([("P1", ["执业医师证"])])
        am = CertAliasMap(aliases={"执业医师证": "PRACTICE_LICENSE"})
        m = PostCertMatrix.from_posts(df, alias_map=am)
        assert m.required_for_post("P1") == ["PRACTICE_LICENSE"]


# ---------------------------------------------------------------------------
# 6. PostCertMatrix 查询接口
# ---------------------------------------------------------------------------


class TestQueryAPI:
    @pytest.fixture
    def matrix(self):
        df = _posts_df([
            ("P_US_TECH", ["PRACTICE_LICENSE", "EQUIPMENT_LICENSE"]),
            ("P_NURSE",   ["PRACTICE_LICENSE"]),
            ("P_RAD",     ["RADIATION_SAFETY", "PRACTICE_LICENSE"]),
        ])
        return PostCertMatrix.from_posts(df)

    def test_is_required_true(self, matrix):
        assert matrix.is_required("P_US_TECH", "PRACTICE_LICENSE") is True

    def test_is_required_false(self, matrix):
        assert matrix.is_required("P_NURSE", "RADIATION_SAFETY") is False

    def test_is_required_unknown_post(self, matrix):
        assert matrix.is_required("P_UNKNOWN", "PRACTICE_LICENSE") is False

    def test_is_required_empty_inputs(self, matrix):
        assert matrix.is_required("", "PRACTICE_LICENSE") is False
        assert matrix.is_required("P_US_TECH", "") is False

    def test_required_for_post_sorted(self, matrix):
        """返回列表应稳定排序。"""
        result = matrix.required_for_post("P_US_TECH")
        assert result == sorted(result)
        assert set(result) == {"PRACTICE_LICENSE", "EQUIPMENT_LICENSE"}

    def test_required_for_post_unknown(self, matrix):
        assert matrix.required_for_post("P_UNKNOWN") == []
        assert matrix.required_for_post("") == []

    def test_posts_holding_cert(self, matrix):
        result = matrix.posts_holding_cert("PRACTICE_LICENSE")
        # 3 个岗位都需要 PRACTICE_LICENSE
        assert set(result) == {"P_US_TECH", "P_NURSE", "P_RAD"}

    def test_posts_holding_cert_unique(self, matrix):
        result = matrix.posts_holding_cert("EQUIPMENT_LICENSE")
        assert result == ["P_US_TECH"]

    def test_posts_holding_cert_unknown(self, matrix):
        assert matrix.posts_holding_cert("UNKNOWN_CERT") == []
        assert matrix.posts_holding_cert("") == []

    def test_posts_holding_cert_with_alias(self, matrix):
        """别名归一后能正确反向查询。"""
        am = CertAliasMap(aliases={"执业医师证": "PRACTICE_LICENSE"})
        m2 = PostCertMatrix.from_posts(
            _posts_df([("P1", ["PRACTICE_LICENSE"])]), alias_map=am
        )
        assert m2.posts_holding_cert("执业医师证") == ["P1"]


# ---------------------------------------------------------------------------
# 7. missing_for_post / post_codes / cert_types_covered / summary
# ---------------------------------------------------------------------------


class TestMatrixHelpers:
    def test_missing_for_post_all_held(self):
        df = _posts_df([("P1", ["A", "B"])])
        m = PostCertMatrix.from_posts(df)
        assert m.missing_for_post("P1", ["A", "B"]) == []
        assert m.missing_for_post("P1", ["A", "B", "C"]) == []

    def test_missing_for_post_one_missing(self):
        df = _posts_df([("P1", ["A", "B", "C"])])
        m = PostCertMatrix.from_posts(df)
        assert m.missing_for_post("P1", ["A"]) == ["B", "C"]

    def test_missing_for_post_empty_held(self):
        df = _posts_df([("P1", ["A"])])
        m = PostCertMatrix.from_posts(df)
        assert m.missing_for_post("P1", []) == ["A"]

    def test_missing_for_post_unknown_post(self):
        df = _posts_df([("P1", ["A"])])
        m = PostCertMatrix.from_posts(df)
        assert m.missing_for_post("P_UNKNOWN", ["A"]) == []

    def test_missing_for_post_skips_empty_strings(self):
        df = _posts_df([("P1", ["A"])])
        m = PostCertMatrix.from_posts(df)
        assert m.missing_for_post("P1", ["", "A"]) == []

    def test_post_codes(self):
        df = _posts_df([("P2", []), ("P1", [])])
        m = PostCertMatrix.from_posts(df)
        assert m.post_codes() == ["P1", "P2"]

    def test_cert_types_covered(self):
        df = _posts_df([("P1", ["A", "B"]), ("P2", ["A"])])
        m = PostCertMatrix.from_posts(df)
        assert m.cert_types_covered() == ["A", "B"]

    def test_summary(self):
        df = _posts_df([
            ("P1", ["A"], "D1", "医生", "high"),
            ("P2", ["B"], "D1", "护士", "medium"),
        ])
        am = CertAliasMap(universal_certs=frozenset(["A"]))
        m = PostCertMatrix.from_posts(df, alias_map=am)
        s = m.summary()
        assert s["post_count"] == 2
        assert s["cert_count"] == 2
        assert s["alias_count"] == 0
        assert s["universal_certs"] == ["A"]


# ---------------------------------------------------------------------------
# 8. 序列化
# ---------------------------------------------------------------------------


class TestSerialization:
    def test_to_dict_round_trip(self):
        df = _posts_df([
            ("P1", ["A", "B"], "D1", "超声医师", "high"),
        ])
        m = PostCertMatrix.from_posts(df)
        d = m.to_dict()
        # 字段稳定
        assert "post_to_required" in d
        assert "cert_to_posts" in d
        assert "post_to_dept" in d
        assert "post_to_risk" in d
        assert "post_to_name" in d
        assert "alias_map" in d
        # JSON 兼容
        import json
        json.dumps(d, ensure_ascii=False)

    def test_repr_contains_counts(self):
        df = _posts_df([("P1", ["A"]), ("P2", ["B"])])
        m = PostCertMatrix.from_posts(df)
        s = repr(m)
        assert "PostCertMatrix" in s
        assert "posts=2" in s
        assert "certs=2" in s
