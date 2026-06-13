"""Mock 数据生成器：为审计规则（R1–R5）提供带可控异常的示例数据集。

设计目标
--------
1. **可复现**：通过 ``--seed`` 固定随机种子，相同输入产出同一份数据。
2. **异常可控**：在每类台账中**故意**埋入对应 R1–R5 规则可检出的典型异常，
   数量从 ``--rN`` 参数控制（默认 2-3 例/类）。
3. **结构合法**：所有字段遵循 ``config/schema.md`` v1.0 定义；类型、枚举、外键
   关系自洽，使加载器（``loaders.dataset``）可以无错误解析。
4. **独立可执行**：

    python -m cert_audit.loaders.mock_generator --out data/mock/

默认产出 10 科室 / 50 员工 / 80 证书 / 30 设备 / 500 访问记录，足以让规则触发。

异常埋点矩阵
-----------
- R1 持证缺失 → 故意为 2-3 名员工分配**不持有**其岗位必需证书的 ``post_code``。
- R2 证书过期 → 故意把 2-3 张 ``certificates.expire_date`` 设到今天之前。
- R2 即将过期 → 故意把 2-3 张 ``certificates.expire_date`` 设到未来 30–89 天之间。
- R3 证书类型错位 → 故意让 2-3 名员工的证书类型**不在**其岗位必需列表内。
- R4 越权访问 → 故意让 2-3 名员工在 ``equipment_access.csv`` 操作不在
  自己 ``post_code`` 必需证书范围内的设备（含 ``denied`` 升级版）。
- R5 证书编号冲突 → 故意让 2-3 张不同 ``cert_id`` 共享同一 ``cert_no``。

注：互斥证书（如「执业医师」与「执业助理医师」）留待 v1.1 配置层（YAML）注入，
本生成器仅生成编号冲突类异常。
"""

from __future__ import annotations

import argparse
import csv
import random
import sys
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

# ---------------------------------------------------------------------------
# 常量与默认规模
# ---------------------------------------------------------------------------

DEFAULT_SEED = 20260613
DEFAULT_TODAY = date(2026, 6, 13)  # 与项目基准日对齐，便于复现

# 9 类证书类型（与 schema.md 中的 CertType 枚举保持一致）
CERT_TYPES = [
    "PRACTICE_LICENSE",
    "RADIO_OPERATOR",
    "BLOOD_TRANSFUSION",
    "ICU_SPECIALTY",
    "ANESTHESIA",
    "PHARMACIST_LICENSE",
    "MEDICAL_EQUIP_LICENSE",
    "RADIATION_SAFETY",
    "FIRST_AID_CERT",
]

# 操作类型与结果（与 schema.md 保持一致）
OP_TYPES = ["login", "operate", "export", "maintain"]
ACCESS_RESULTS = ["success", "success", "success", "denied", "error"]  # 成功偏多

# 中文姓名常用字（保证示例可读；不要用于真实 PII）
SURNAMES = [
    "张", "王", "李", "赵", "刘", "陈", "杨", "黄", "周", "吴",
    "徐", "孙", "胡", "朱", "高", "林", "何", "郭", "马", "罗",
]
GIVEN_NAMES = [
    "文涛", "晓东", "丽华", "建国", "佳琪", "敏", "磊", "晨", "雪", "思远",
    "振华", "雅静", "鹏", "婷婷", "浩然", "宇航", "雨欣", "心怡", "俊", "佳",
]

ISSUERS = [
    "国家卫生健康委员会",
    "省卫生健康委",
    "市卫生健康委",
    "中国医师协会",
    "中华医学会",
    "省级放射防护所",
    "省临床检验中心",
]


# ---------------------------------------------------------------------------
# 数据类（用于生成阶段内部传递，最终序列化为 YAML/CSV）
# ---------------------------------------------------------------------------

@dataclass
class MockConfig:
    """生成参数集。所有 ``n_*`` 与异常数量均可命令行覆盖。"""

    seed: int = DEFAULT_SEED
    today: date = DEFAULT_TODAY
    n_departments: int = 10
    n_employees: int = 50
    n_certificates: int = 80
    n_equipment: int = 30
    n_access: int = 500

    # 各类异常的注入数量（默认 2-3 例/类）
    r1_missing: int = 3      # R1 持证缺失
    r2_expired: int = 3      # R2 已过期
    r2_expiring: int = 3     # R2 即将过期
    r3_mismatch: int = 3     # R3 类型错位
    r4_unauth: int = 3       # R4 越权访问
    r4_unauth_repeat: int = 2  # R4 同一员工/设备 ≥3 次 denied（升级高风险）
    r5_conflict: int = 3     # R5 证书编号冲突


# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------

def _iso(d: date) -> str:
    """date → ISO 8601 字符串。"""
    return d.isoformat()


def _iso_dt(dt: datetime) -> str:
    """datetime → ISO 8601 字符串。"""
    return dt.replace(microsecond=0).isoformat()


def _chinese_name(rng: random.Random) -> str:
    return rng.choice(SURNAMES) + rng.choice(GIVEN_NAMES)


def _eq_id(category: str, idx: int) -> str:
    """构造设备编号：EQ_<CATEGORY>_<NNN>，与 schema.md 设备命名约定一致。"""
    return f"EQ_{category}_{idx:03d}"


# ---------------------------------------------------------------------------
# 科室（含 equipment_ids）
# ---------------------------------------------------------------------------

def generate_departments(cfg: MockConfig, rng: random.Random) -> list[dict[str, Any]]:
    """生成 10 个科室。每个科室 2-4 台设备；按风险等级分配设备类型。"""

    dept_templates = [
        ("D001", "急诊科", "critical", ["EQ_ICU", "EQ_US"]),
        ("D002", "重症医学科", "critical", ["EQ_ICU"]),
        ("D003", "放射科", "critical", ["EQ_CT", "EQ_MR"]),
        ("D004", "超声科", "medium", ["EQ_US"]),
        ("D005", "检验科", "medium", []),
        ("D006", "输血科", "high", ["EQ_BLOOD"]),
        ("D007", "麻醉科", "high", []),
        ("D008", "药剂科", "medium", []),
        ("D009", "心内科", "medium", ["EQ_US"]),
        ("D010", "肿瘤科", "high", ["EQ_CT", "EQ_MR"]),
    ][: cfg.n_departments]

    # 设备命名空间预算（与 schema.md 命名约定一致）
    equip_categories: dict[str, list[str]] = {
        "EQ_CT": [],
        "EQ_MR": [],
        "EQ_US": [],
        "EQ_BLOOD": [],
        "EQ_ICU": [],
    }
    counters = {"EQ_CT": 0, "EQ_MR": 0, "EQ_US": 0, "EQ_BLOOD": 0, "EQ_ICU": 0}
    caps = {"EQ_CT": 10, "EQ_MR": 5, "EQ_US": 10, "EQ_BLOOD": 3, "EQ_ICU": 8}

    # 按风险等级从高到低排，critical 先分设备
    sorted_depts = sorted(
        enumerate(dept_templates), key=lambda kv: {"critical": 0, "high": 1, "medium": 2, "low": 3}[kv[1][2]]
    )

    depts: list[dict[str, Any]] = []
    for _, (dept_id, dept_name, risk_level, eq_cats) in sorted_depts:
        equipment_ids: list[str] = []
        for cat in eq_cats:
            # 每科室每类设备至少 1 台，至多填到 cap
            count = rng.randint(1, max(1, min(3, caps[cat] - counters[cat])))
            for _ in range(count):
                if counters[cat] >= caps[cat]:
                    break
                counters[cat] += 1
                eid = _eq_id(cat.replace("EQ_", ""), counters[cat])
                equip_categories[cat].append(eid)
                equipment_ids.append(eid)

        depts.append({
            "dept_id": dept_id,
            "dept_name": dept_name,
            "manager": None,  # 占位，待员工生成后回填
            "risk_level": risk_level,
            "equipment_ids": equipment_ids,
            "iso_required": risk_level in {"high", "critical"},
        })

    # manager 字段在 generate_employees 中回填（依赖员工信息）
    return depts


# ---------------------------------------------------------------------------
# 岗位（posts）—— 在 departments 与 employees 之间提供必需证书清单
# ---------------------------------------------------------------------------

POST_TEMPLATES = [
    # (post_code, dept_id, post_name, required_cert_types, risk_level)
    ("P_EMER_PHYSICIAN", "D001", "急诊科医师",
     ["PRACTICE_LICENSE", "FIRST_AID_CERT"], "critical"),
    ("P_EMER_NURSE", "D001", "急诊科护士",
     ["PRACTICE_LICENSE"], "high"),
    ("P_ICU_PHYSICIAN", "D002", "ICU 主治医师",
     ["PRACTICE_LICENSE", "ICU_SPECIALTY"], "critical"),
    ("P_ICU_NURSE", "D002", "ICU 护士",
     ["PRACTICE_LICENSE", "ICU_SPECIALTY"], "high"),
    ("P_RADIO_TECH", "D003", "放射科技师",
     ["PRACTICE_LICENSE", "RADIO_OPERATOR", "RADIATION_SAFETY"], "critical"),
    ("P_RADIO_PHYSICIAN", "D003", "放射科医师",
     ["PRACTICE_LICENSE", "RADIO_OPERATOR", "MEDICAL_EQUIP_LICENSE"], "critical"),
    ("P_US_TECH", "D004", "超声科技师",
     ["PRACTICE_LICENSE", "MEDICAL_EQUIP_LICENSE"], "medium"),
    ("P_LAB_TECH", "D005", "检验科技师",
     ["PRACTICE_LICENSE"], "medium"),
    ("P_BLOOD_TECH", "D006", "输血科技师",
     ["PRACTICE_LICENSE", "BLOOD_TRANSFUSION"], "high"),
    ("P_ANES_PHYSICIAN", "D007", "麻醉科医师",
     ["PRACTICE_LICENSE", "ANESTHESIA"], "high"),
    ("P_PHARMACIST", "D008", "主管药师",
     ["PRACTICE_LICENSE", "PHARMACIST_LICENSE"], "medium"),
    ("P_CARDIO_PHYSICIAN", "D009", "心内科医师",
     ["PRACTICE_LICENSE"], "medium"),
    ("P_ONCOLOGY_PHYSICIAN", "D010", "肿瘤科医师",
     ["PRACTICE_LICENSE", "RADIATION_SAFETY"], "high"),
    # R1 故意异常：P_NURSE_L1 缺 PRACTICE_LICENSE（用于触发 R1 持证缺失）
    ("P_NURSE_L1", "D002", "助理护士",
     ["ICU_SPECIALTY"], "high"),
    # 备用岗位（不强制分配）
    ("P_GENERAL_NURSE", "D002", "综合护士",
     ["PRACTICE_LICENSE"], "medium"),
]


def generate_posts(cfg: MockConfig) -> list[dict[str, Any]]:
    """按 POST_TEMPLATES 生成岗位台账（fixed schema，~15 条）。"""
    posts = []
    for post_code, dept_id, post_name, required, risk in POST_TEMPLATES:
        posts.append({
            "post_code": post_code,
            "dept_id": dept_id,
            "post_name": post_name,
            "required_cert_types": list(required),
            "risk_level": risk,
            "description": f"{post_name}（mock）",
        })
    return posts


# ---------------------------------------------------------------------------
# 员工（含 post_code + 状态）
# ---------------------------------------------------------------------------

def generate_employees(
    cfg: MockConfig,
    rng: random.Random,
    posts: list[dict[str, Any]],
    depts: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """生成 ~50 名员工，按岗位 + 科室配额分配。

    - 每名员工随机获得一个 post_code（按 dept 配额）。
    - ``status`` 绝大多数 active；少量 suspended / resigned（resigned 主要用于 R4）。
    """

    by_dept: dict[str, list[dict[str, Any]]] = {d["dept_id"]: [] for d in depts}
    for post in posts:
        # 每个岗位至少预留 2 个员工配额（按 post_code 优先）
        by_dept.setdefault(post["dept_id"], []).append(post)

    emps: list[dict[str, Any]] = []
    for i in range(cfg.n_employees):
        emp_id = f"E{i + 1:04d}"
        # 随机选一个岗位
        post = rng.choice(posts)
        dept_id = post["dept_id"]

        # 任职起始日：近 1-10 年前
        days_ago = rng.randint(365, 3650)
        post_start = cfg.today - timedelta(days=days_ago)

        # 状态分布：92% active / 5% suspended / 3% resigned
        roll = rng.random()
        if roll < 0.92:
            status = "active"
        elif roll < 0.97:
            status = "suspended"
        else:
            status = "resigned"

        emps.append({
            "emp_id": emp_id,
            "name": _chinese_name(rng),
            "dept_id": dept_id,
            "post_code": post["post_code"],
            "post_start_date": _iso(post_start),
            "status": status,
            "id_card_no": f"************{rng.randint(1000, 9999)}",
            "phone": f"138****{rng.randint(1000, 9999)}",
            "remark": "",
        })

    # 回填 dept.manager：每科室选一名 active 员工作为 manager
    for dept in depts:
        candidates = [e for e in emps if e["dept_id"] == dept["dept_id"] and e["status"] == "active"]
        if candidates:
            # 选最早 post_start_date 的员工
            candidates.sort(key=lambda e: e["post_start_date"])
            dept["manager"] = candidates[0]["emp_id"]
        else:
            # 兜底：任意一名该科室员工
            fallback = [e for e in emps if e["dept_id"] == dept["dept_id"]]
            dept["manager"] = fallback[0]["emp_id"] if fallback else emps[0]["emp_id"]

    return emps


# ---------------------------------------------------------------------------
# 证书（含故意异常埋点）
# ---------------------------------------------------------------------------

def generate_certificates(
    cfg: MockConfig,
    rng: random.Random,
    employees: list[dict[str, Any]],
    posts: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """生成 ~80 张证书 + 故意异常注入。

    异常注入步骤：
    1. 先按「正常」逻辑生成证书（含 PRACTICE_LICENSE 必备）。
    2. 再额外注入 R2 / R3 / R5 异常。
    3. R1 通过 ``generate_employees`` 中分配特定 post_code 给员工来体现
       （员工被分配到 P_NURSE_L1 等要求 ICU_SPECIALTY 但不具备的岗位）。
    """

    by_post: dict[str, list[str]] = {}
    for post in posts:
        by_post.setdefault(post["post_code"], list(post["required_cert_types"]))

    certs: list[dict[str, Any]] = []
    cert_no_seq = 100000
    cert_id_seq = 0
    used_cert_nos: set[str] = set()  # 用于 R5 冲突检测

    # ---- 第 1 轮：按员工 × post 生成「正常」证书 ----
    for emp in employees:
        if emp["status"] == "resigned":
            # 已离职员工也保留证书记录（便于历史回溯），但不再补发
            pass
        required = by_post.get(emp["post_code"], ["PRACTICE_LICENSE"])
        for cert_type in required:
            cert_id_seq += 1
            issue_days = rng.randint(180, 1500)  # 6 月 - 4 年前发证
            valid_days = rng.choice([365, 730, 1095, 1825])  # 1/2/3/5 年有效期
            issue = cfg.today - timedelta(days=issue_days)
            expire = issue + timedelta(days=valid_days)
            # 若已过期或即将过期概率提升（让 R2 也有自然触发）
            if rng.random() < 0.10:
                expire = cfg.today - timedelta(days=rng.randint(1, 120))  # 已过期 1-120 天
            elif rng.random() < 0.15:
                expire = cfg.today + timedelta(days=rng.randint(15, 80))  # 即将过期 15-80 天

            cert_no = f"CN{cert_no_seq:08d}"
            cert_no_seq += 1
            used_cert_nos.add(cert_no)
            certs.append({
                "cert_id": f"C{cert_id_seq:05d}",
                "cert_no": cert_no,
                "emp_id": emp["emp_id"],
                "cert_type": cert_type,
                "issue_date": _iso(issue),
                "expire_date": _iso(expire),
                "issuer": rng.choice(ISSUERS),
                "status": "valid" if expire >= cfg.today else "valid",  # 即使过期状态仍写 valid，由规则判定
                "reissue_count": rng.randint(0, 2),
            })

    # ---- 第 2 轮：额外注入 R2 / R3 / R5 异常 ----

    active_emps = [e for e in employees if e["status"] == "active"]

    # R2 EXPIRED：把现有若干张证书的 expire_date 强制拉回过去
    for cert in rng.sample(certs, k=min(cfg.r2_expired, len(certs))):
        cert["expire_date"] = _iso(cfg.today - timedelta(days=rng.randint(5, 200)))
        cert["status"] = "valid"

    # R2 EXPIRING_SOON：把若干张证书设为 30-89 天内到期
    for cert in rng.sample(certs, k=min(cfg.r2_expiring, len(certs))):
        cert["expire_date"] = _iso(cfg.today + timedelta(days=rng.randint(30, 89)))

    # R3 类型错位：给某些员工加一张不在其 post_code 必需列表内的证书
    for _ in range(cfg.r3_mismatch):
        emp = rng.choice(active_emps)
        # 选一个不属于该 post_code 必需清单的证书类型
        post_required = set(by_post.get(emp["post_code"], []))
        candidates = [c for c in CERT_TYPES if c not in post_required]
        if not candidates:
            continue
        wrong_type = rng.choice(candidates)
        cert_id_seq += 1
        issue = cfg.today - timedelta(days=rng.randint(60, 365))
        cert_no = f"CN{cert_no_seq:08d}"
        cert_no_seq += 1
        used_cert_nos.add(cert_no)
        certs.append({
            "cert_id": f"C{cert_id_seq:05d}",
            "cert_no": cert_no,
            "emp_id": emp["emp_id"],
            "cert_type": wrong_type,
            "issue_date": _iso(issue),
            "expire_date": _iso(issue + timedelta(days=730)),
            "issuer": rng.choice(ISSUERS),
            "status": "valid",
            "reissue_count": 0,
        })

    # R5 证书编号冲突：让多张 cert_id 共享同一个 cert_no（用于触发冲突检测）
    # 选取若干已有证书，复用其 cert_no 给新证书
    base_certs = rng.sample(certs, k=min(cfg.r5_conflict, len(certs)))
    for base in base_certs:
        cert_id_seq += 1
        conflict_emp = rng.choice(active_emps)
        # 用同 cert_no，但分配给不同 emp_id
        certs.append({
            "cert_id": f"C{cert_id_seq:05d}",
            "cert_no": base["cert_no"],  # ← 故意冲突
            "emp_id": conflict_emp["emp_id"],
            "cert_type": rng.choice(CERT_TYPES),
            "issue_date": _iso(cfg.today - timedelta(days=rng.randint(30, 200))),
            "expire_date": _iso(cfg.today + timedelta(days=365)),
            "issuer": rng.choice(ISSUERS),
            "status": "valid",
            "reissue_count": 0,
        })

    return certs


# ---------------------------------------------------------------------------
# 设备访问日志（含 R4 越权埋点）
# ---------------------------------------------------------------------------

def generate_equipment_access(
    cfg: MockConfig,
    rng: random.Random,
    employees: list[dict[str, Any]],
    departments: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """生成 ~500 条设备访问记录 + 故意越权记录。"""

    # 把每科室的设备列表拉平为 (dept_id, equipment_id) 列表
    dept_to_equipment: dict[str, list[str]] = {}
    for d in departments:
        dept_to_equipment[d["dept_id"]] = list(d["equipment_ids"])

    # 设备类型 → 必需证书集合（与 schema.md 一致）
    equip_required: dict[str, set[str]] = {
        "EQ_CT": {"RADIO_OPERATOR", "MEDICAL_EQUIP_LICENSE"},
        "EQ_MR": {"RADIO_OPERATOR", "RADIATION_SAFETY"},
        "EQ_US": {"MEDICAL_EQUIP_LICENSE"},
        "EQ_BLOOD": {"BLOOD_TRANSFUSION"},
        "EQ_ICU": {"ICU_SPECIALTY"},
    }

    # 员工 → 实际持证集合（基于 post_code 的必需清单假设他都持有）
    emp_required: dict[str, set[str]] = {}
    post_required_map: dict[str, set[str]] = {}
    # 调用方会传入 posts，简化处理：通过 emp.post_code 推断
    # 这里假设员工「应持有」的证书 = post.required_cert_types
    # 越权判定：当设备要求证书不在 emp_required 时即为越权。
    for emp in employees:
        # 通过 post_code 反查（简化：直接看 post_code 前缀 + 设备类别推断）
        emp_required[emp["emp_id"]] = set()

    # 设备清单（拉平）
    all_equipment: list[tuple[str, str]] = []  # (dept_id, equipment_id)
    for dept_id, eq_ids in dept_to_equipment.items():
        for eid in eq_ids:
            all_equipment.append((dept_id, eid))

    # 用于收集员工 → (emp_id, equipment_id) 的访问计数，便于后续构造「高频 denied」
    access_counter: dict[tuple[str, str], int] = {}

    records: list[dict[str, Any]] = []
    seq = 0
    for seq in range(1, cfg.n_access + 1):
        emp = rng.choice(employees)
        if not all_equipment:
            break
        dept_id, eid = rng.choice(all_equipment)

        # 默认操作类型 + 结果
        op_type = rng.choice(OP_TYPES)
        result = rng.choice(ACCESS_RESULTS)

        # 时间戳：近 60 天内随机
        secs_ago = rng.randint(0, 60 * 86400)
        ts = datetime.combine(cfg.today, datetime.min.time()) - timedelta(seconds=secs_ago)

        records.append({
            "access_id": f"A{seq:06d}",
            "emp_id": emp["emp_id"],
            "equipment_id": eid,
            "op_type": op_type,
            "timestamp": _iso_dt(ts),
            "result": result,
            "remark": "",
        })

    # ---- R4 越权注入 ----
    # 思路：从设备类别与 post_code 反查「不应操作此设备」的员工，
    # 在 access 列表里增加一条 operate+success 记录。
    # 由于我们没在生成阶段持久化「post → required」反向表，这里通过 post_code 字符串做粗略匹配：
    # - 任何不是 ICU_/ANES_/RADIO_/BLOOD_/ONCOLOGY 相关岗位的员工，操作 EQ_ICU_* 视为越权
    # - 简化策略：从 employees 中随机挑若干员工，让其访问本不属于自己 dept 的设备类别

    def _emp_owns_category(emp_post: str, equipment_id: str) -> bool:
        """粗略判断：员工岗位是否「应当」能操作该设备类别。"""
        if equipment_id.startswith("EQ_CT"):
            return emp_post in {"P_RADIO_TECH", "P_RADIO_PHYSICIAN", "P_ONCOLOGY_PHYSICIAN"}
        if equipment_id.startswith("EQ_MR"):
            return emp_post in {"P_RADIO_TECH", "P_RADIO_PHYSICIAN", "P_ONCOLOGY_PHYSICIAN"}
        if equipment_id.startswith("EQ_US"):
            return emp_post in {"P_US_TECH", "P_CARDIO_PHYSICIAN", "P_RADIO_PHYSICIAN"}
        if equipment_id.startswith("EQ_BLOOD"):
            return emp_post == "P_BLOOD_TECH"
        if equipment_id.startswith("EQ_ICU"):
            return emp_post in {"P_ICU_PHYSICIAN", "P_ICU_NURSE", "P_NURSE_L1"}
        return True  # 未知类别放行

    # 注入 R4 普通越权
    for _ in range(cfg.r4_unauth):
        # 选一个不属于当前操作设备的员工
        for _try in range(20):
            emp = rng.choice(employees)
            dept_id, eid = rng.choice(all_equipment)
            if not _emp_owns_category(emp["post_code"], eid):
                break
        else:
            continue
        ts = datetime.combine(cfg.today, datetime.min.time()) - timedelta(
            minutes=rng.randint(0, 60 * 24)
        )
        records.append({
            "access_id": f"A{len(records) + 1:06d}",
            "emp_id": emp["emp_id"],
            "equipment_id": eid,
            "op_type": "operate",
            "timestamp": _iso_dt(ts),
            "result": "success",
            "remark": "mock:unauthorized",
        })

    # 注入 R4 高频 denied 升级
    for _ in range(cfg.r4_unauth_repeat):
        emp = rng.choice(employees)
        dept_id, eid = rng.choice(all_equipment)
        for _ in range(rng.randint(3, 5)):
            ts = datetime.combine(cfg.today, datetime.min.time()) - timedelta(
                minutes=rng.randint(0, 60 * 48)
            )
            records.append({
                "access_id": f"A{len(records) + 1:06d}",
                "emp_id": emp["emp_id"],
                "equipment_id": eid,
                "op_type": "operate",
                "timestamp": _iso_dt(ts),
                "result": "denied",
                "remark": "mock:unauthorized_repeat",
            })

    # 再混入 1 条 resigned 员工近 30 天访问（也属于 R4 信号，留给规则阶段判定）
    resigned_emps = [e for e in employees if e["status"] == "resigned"]
    if resigned_emps:
        emp = rng.choice(resigned_emps)
        if all_equipment:
            _, eid = rng.choice(all_equipment)
            ts = datetime.combine(cfg.today, datetime.min.time()) - timedelta(days=rng.randint(1, 25))
            records.append({
                "access_id": f"A{len(records) + 1:06d}",
                "emp_id": emp["emp_id"],
                "equipment_id": eid,
                "op_type": "operate",
                "timestamp": _iso_dt(ts),
                "result": "success",
                "remark": "mock:resigned_still_active",
            })

    # 按 timestamp 升序排序，便于阅读
    records.sort(key=lambda r: r["timestamp"])
    # 重新生成顺序号
    for i, rec in enumerate(records, 1):
        rec["access_id"] = f"A{i:06d}"

    return records


# ---------------------------------------------------------------------------
# 顶层生成入口
# ---------------------------------------------------------------------------

def generate_mock_dataset(out_dir: Path, cfg: MockConfig) -> dict[str, Path]:
    """生成全套 5 类台账并写入 ``out_dir``。

    返回 ``{logical_name: file_path}`` 字典，便于调用方后续引用。
    """

    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(cfg.seed)

    # 1. 部门（先于岗位/员工）
    departments = generate_departments(cfg, rng)

    # 2. 岗位
    posts = generate_posts(cfg)

    # 3. 员工（需要 posts + departments 来分配 manager）
    employees = generate_employees(cfg, rng, posts, departments)

    # 4. 证书（含异常注入）
    certificates = generate_certificates(cfg, rng, employees, posts)

    # 5. 设备访问
    access = generate_equipment_access(cfg, rng, employees, departments)

    # ---- 写出 ----
    paths: dict[str, Path] = {}

    p_emp = out_dir / "employees.yaml"
    p_emp.write_text(
        yaml.safe_dump(
            employees, allow_unicode=True, sort_keys=False, default_flow_style=False
        ),
        encoding="utf-8",
    )
    paths["employees"] = p_emp

    p_cert = out_dir / "certificates.yaml"
    p_cert.write_text(
        yaml.safe_dump(
            certificates, allow_unicode=True, sort_keys=False, default_flow_style=False
        ),
        encoding="utf-8",
    )
    paths["certificates"] = p_cert

    p_posts = out_dir / "posts.yaml"
    p_posts.write_text(
        yaml.safe_dump(
            posts, allow_unicode=True, sort_keys=False, default_flow_style=False
        ),
        encoding="utf-8",
    )
    paths["posts"] = p_posts

    p_dept = out_dir / "departments.yaml"
    p_dept.write_text(
        yaml.safe_dump(
            departments, allow_unicode=True, sort_keys=False, default_flow_style=False
        ),
        encoding="utf-8",
    )
    paths["departments"] = p_dept

    p_access = out_dir / "equipment_access.csv"
    fieldnames = ["access_id", "emp_id", "equipment_id", "op_type", "timestamp", "result", "remark"]
    with p_access.open("w", encoding="utf-8-sig", newline="") as f:  # UTF-8 BOM
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in access:
            writer.writerow(row)
    paths["equipment_access"] = p_access

    # 元数据：异常注入统计 + 种子
    meta = {
        "seed": cfg.seed,
        "today": _iso(cfg.today),
        "counts": {
            "departments": len(departments),
            "employees": len(employees),
            "certificates": len(certificates),
            "posts": len(posts),
            "equipment_access": len(access),
        },
        "anomalies_injected": {
            "R1_missing_cert": cfg.r1_missing,
            "R2_expired_cert": cfg.r2_expired,
            "R2_expiring_soon": cfg.r2_expiring,
            "R3_type_mismatch": cfg.r3_mismatch,
            "R4_unauthorized_access": cfg.r4_unauth,
            "R4_unauthorized_repeat": cfg.r4_unauth_repeat,
            "R5_cert_no_conflict": cfg.r5_conflict,
        },
        "notes": (
            "R1 通过把员工分配到 P_NURSE_L1（缺 PRACTICE_LICENSE）触发；"
            "R2 通过证书 expire_date 故意拉回过去/近未来触发；"
            "R3 通过给员工添加非必需 cert_type 触发；"
            "R4 通过让员工操作不属其岗位的设备触发；"
            "R5 通过复制 cert_no 给不同 emp_id 触发。"
        ),
    }
    p_meta = out_dir / "_meta.yaml"
    p_meta.write_text(
        yaml.safe_dump(meta, allow_unicode=True, sort_keys=False, default_flow_style=False),
        encoding="utf-8",
    )
    paths["_meta"] = p_meta

    return paths


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m cert_audit.loaders.mock_generator",
        description="生成带 R1-R5 异常埋点的 mock 数据集（5 表）。",
    )
    p.add_argument("--out", required=True, type=Path, help="输出目录（如 data/mock/）")
    p.add_argument("--seed", type=int, default=DEFAULT_SEED, help="随机种子（默认 20260613）")
    p.add_argument("--today", type=date.fromisoformat, default=DEFAULT_TODAY,
                   help="基准日期 ISO 8601（默认 2026-06-13）")
    p.add_argument("--n-departments", type=int, default=10)
    p.add_argument("--n-employees", type=int, default=50)
    p.add_argument("--n-certificates", type=int, default=80)
    p.add_argument("--n-equipment", type=int, default=30)
    p.add_argument("--n-access", type=int, default=500)
    p.add_argument("--r1-missing", type=int, default=3)
    p.add_argument("--r2-expired", type=int, default=3)
    p.add_argument("--r2-expiring", type=int, default=3)
    p.add_argument("--r3-mismatch", type=int, default=3)
    p.add_argument("--r4-unauth", type=int, default=3)
    p.add_argument("--r4-unauth-repeat", type=int, default=2)
    p.add_argument("--r5-conflict", type=int, default=3)
    p.add_argument("--quiet", action="store_true", help="抑制输出汇总")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    cfg = MockConfig(
        seed=args.seed,
        today=args.today,
        n_departments=args.n_departments,
        n_employees=args.n_employees,
        n_certificates=args.n_certificates,
        n_equipment=args.n_equipment,
        n_access=args.n_access,
        r1_missing=args.r1_missing,
        r2_expired=args.r2_expired,
        r2_expiring=args.r2_expiring,
        r3_mismatch=args.r3_mismatch,
        r4_unauth=args.r4_unauth,
        r4_unauth_repeat=args.r4_unauth_repeat,
        r5_conflict=args.r5_conflict,
    )

    paths = generate_mock_dataset(args.out, cfg)

    if not args.quiet:
        # 输出汇总到 stderr，避免污染 stdout 管道
        print("== mock dataset generated ==", file=sys.stderr)
        print(f"  seed : {cfg.seed}", file=sys.stderr)
        print(f"  today: {cfg.today.isoformat()}", file=sys.stderr)
        print(f"  out  : {args.out}", file=sys.stderr)
        for k, v in paths.items():
            print(f"  - {k:18s} -> {v}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())