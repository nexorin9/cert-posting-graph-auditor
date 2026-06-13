"""数据加载器：把 ``data/mock/`` 下的 5 表 YAML/CSV 解析为统一 ``Dataset`` 对象。

设计目标
--------

1. **容错**：缺字段、类型错、枚举不在白名单时，输出 ``LoadWarning`` + 跳过该行；
   仅当某表行数低于 ``MIN_TABLE_ROWS`` 时，才视为数据集整体无效并抛出
   :class:`DatasetTooSmallError`，避免规则引擎在空表上"零误报"。
2. **可追溯**：每条 warning 都附带源文件名 + 行号 + 字段名，便于快速定位问题
   记录，方便审计人员回到源台账核对。
3. **类型友好**：日期字段统一转为 ``pandas datetime64[ns]``；枚举字段转为
   ``pandas Categorical``（含合法值列表），便于规则层直接做向量化比较。
4. **list 列保留语义**：

   - ``posts.required_cert_types``（必需证书类型清单）
   - ``departments.equipment_ids``（科室下属设备编号清单）

   这两个字段以 ``object`` dtype 的 list cell 形式存储，使规则层既能用
   ``df.explode`` 展开，也能直接 ``cell.__contains__`` 做成员检查。

使用示例
--------

>>> from pathlib import Path
>>> from cert_audit.loaders.dataset import load_dataset
>>> ds = load_dataset(Path("data/mock/"))
>>> ds.summary()
{'employees': 50, 'certificates': 89, 'posts': 15, ...}
>>> ds.warnings  # 加载期 warning 列表（按出现顺序）
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any, Iterable

import pandas as pd
import yaml

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# 常量：枚举与正则（与 config/schema.md v1.0 严格对齐）
# ---------------------------------------------------------------------------

CERT_TYPES: frozenset[str] = frozenset(
    {
        "PRACTICE_LICENSE",
        "RADIO_OPERATOR",
        "BLOOD_TRANSFUSION",
        "ICU_SPECIALTY",
        "ANESTHESIA",
        "PHARMACIST_LICENSE",
        "MEDICAL_EQUIP_LICENSE",
        "RADIATION_SAFETY",
        "FIRST_AID_CERT",
    }
)
EMP_STATUS: frozenset[str] = frozenset({"active", "suspended", "resigned"})
CERT_STATUS: frozenset[str] = frozenset({"valid", "revoked", "lost"})
RISK_LEVEL: frozenset[str] = frozenset({"low", "medium", "high", "critical"})
OP_TYPES: frozenset[str] = frozenset({"login", "operate", "export", "maintain"})
ACCESS_RESULTS: frozenset[str] = frozenset({"success", "denied", "error"})

EMP_ID_RE = re.compile(r"^E\d{4}$")
CERT_ID_RE = re.compile(r"^C\d{5}$")
DEPT_ID_RE = re.compile(r"^D\d{3}$")
POST_CODE_RE = re.compile(r"^P_[A-Z0-9_]+$")
ACCESS_ID_RE = re.compile(r"^A\d{6}$")
EQUIPMENT_ID_RE = re.compile(r"^EQ_[A-Z]+_\d+$")

# 加载容忍度：某表行数低于此阈值视为整体无效
MIN_TABLE_ROWS = 10

# 标准文件名（与 mock_generator 输出一致）
FNAME_EMPLOYEES = "employees.yaml"
FNAME_CERTIFICATES = "certificates.yaml"
FNAME_POSTS = "posts.yaml"
FNAME_DEPARTMENTS = "departments.yaml"
FNAME_EQUIPMENT_ACCESS = "equipment_access.csv"
FNAME_META = "_meta.yaml"

# 表与文件名映射（供 load_dataset 使用）
TABLE_FILES: dict[str, str] = {
    "employees": FNAME_EMPLOYEES,
    "certificates": FNAME_CERTIFICATES,
    "posts": FNAME_POSTS,
    "equipment_access": FNAME_EQUIPMENT_ACCESS,
    "departments": FNAME_DEPARTMENTS,
}


# ---------------------------------------------------------------------------
# 异常 / 告警 / 数据集
# ---------------------------------------------------------------------------


class DatasetLoadError(Exception):
    """数据集整体加载失败（文件缺失、YAML 解析错误、行数过少等）。"""


class DatasetTooSmallError(DatasetLoadError):
    """某表行数过少，疑似数据集损坏或选择了错误的目录。"""


@dataclass(frozen=True)
class LoadWarning:
    """加载期单条 warning，用于审计追溯。"""

    file: str
    line: int | None
    field: str | None
    message: str

    def __str__(self) -> str:
        loc = [self.file]
        if self.line is not None:
            loc.append(f"line {self.line}")
        if self.field:
            loc.append(f"field={self.field}")
        return f"[{' | '.join(loc)}] {self.message}"


@dataclass
class Dataset:
    """统一数据集对象：5 张表的内存表示 + 加载期 warning 列表。

    字段说明
    --------
    - ``employees``：员工台账（每行 1 名员工，含岗位 / 状态 / 入岗日期）。
    - ``certificates``：证书台账（含发证 / 到期日 / 状态 / 类型）。
    - ``posts``：岗位定义（含 ``required_cert_types`` list 列）。
    - ``equipment_access``：设备访问日志（含操作类型 / 结果 / 时间戳）。
    - ``departments``：科室台账（含 ``equipment_ids`` list 列）。
    - ``warnings``：加载期产生的全部 warning（按出现顺序）。
    - ``source_dir``：原始数据目录，便于在报告中引用。
    """

    employees: pd.DataFrame
    certificates: pd.DataFrame
    posts: pd.DataFrame
    equipment_access: pd.DataFrame
    departments: pd.DataFrame
    warnings: list[LoadWarning] = field(default_factory=list)
    source_dir: Path | None = None

    def summary(self) -> dict[str, int]:
        """返回每张表的行数与 warning 数量，便于自检与 CLI 摘要输出。"""

        return {
            "employees": len(self.employees),
            "certificates": len(self.certificates),
            "posts": len(self.posts),
            "equipment_access": len(self.equipment_access),
            "departments": len(self.departments),
            "warnings": len(self.warnings),
        }


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------


def _load_yaml_list(path: Path) -> list[dict[str, Any]]:
    """读取顶层为 list 的 YAML 文件；非 list 或解析失败抛 :class:`DatasetLoadError`。"""

    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError as e:
        raise DatasetLoadError(f"YAML 文件不存在：{path}") from e
    except UnicodeDecodeError as e:
        raise DatasetLoadError(f"YAML 编码非 UTF-8：{path}（{e}）") from e
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise DatasetLoadError(f"YAML 解析失败：{path}（{e}）") from e
    if not isinstance(data, list):
        raise DatasetLoadError(
            f"YAML 顶层应为 list，实际为 {type(data).__name__}：{path}"
        )
    return data


def _coerce_date(value: Any, *, field_name: str) -> date | None:
    """把 ``YYYY-MM-DD`` 或 ``datetime`` 解析为 ``date``；失败返回 ``None``。"""

    if value is None or value == "":
        return None
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    if isinstance(value, datetime):
        return value.date()
    try:
        return pd.to_datetime(value).date()
    except (ValueError, TypeError):
        return None


def _coerce_dt(value: Any) -> datetime | None:
    """把时间戳字符串解析为 ``datetime``；失败返回 ``None``。"""

    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value
    try:
        return pd.to_datetime(value).to_pydatetime()
    except (ValueError, TypeError):
        return None


def _as_str_list(value: Any) -> list[str]:
    """把 ``list / tuple / None`` 规范为 ``list[str]``；非 list 视为 ``[]``。"""

    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v not in (None, "")]
    # YAML 单元素有时被解析为标量
    return [str(value)]


def _ensure_min_rows(
    df: pd.DataFrame, *, table_name: str, path: Path, warnings: list[LoadWarning]
) -> None:
    """行数 < ``MIN_TABLE_ROWS`` 时抛 :class:`DatasetTooSmallError`。"""

    if len(df) < MIN_TABLE_ROWS:
        raise DatasetTooSmallError(
            f"{table_name} 行数过少（{len(df)} < {MIN_TABLE_ROWS}）：{path}；"
            f"疑似选择了错误的目录或数据集未生成。"
        )


# ---------------------------------------------------------------------------
# 单表加载函数
# ---------------------------------------------------------------------------


def load_employees(
    path: Path, warnings: list[LoadWarning] | None = None
) -> pd.DataFrame:
    """加载员工台账（YAML → DataFrame）。

    字段
    ----
    emp_id (str, PK), name (str), dept_id (str, FK), post_code (str, FK),
    post_start_date (date), status (categorical: active/suspended/resigned),
    id_card_no (str, 可空), phone (str, 可空), remark (str, 可空)。

    校验
    ----
    - 必填字段缺失 / 格式不合规 / 枚举非法 / 日期不可解析 → 整行跳过 + warning。
    - 行数 < ``MIN_TABLE_ROWS`` → 抛 :class:`DatasetTooSmallError`。
    """

    warnings = warnings if warnings is not None else []
    rows = _load_yaml_list(path)
    cleaned: list[dict[str, Any]] = []

    for idx, row in enumerate(rows, start=2):  # YAML 中第一条数据通常在 line 2
        if not isinstance(row, dict):
            warnings.append(
                LoadWarning(path.name, idx, None, f"记录不是 dict，整行跳过：{row!r}")
            )
            continue

        miss = [
            c
            for c in ("emp_id", "name", "dept_id", "post_code", "post_start_date", "status")
            if not row.get(c)
        ]
        if miss:
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    ",".join(miss),
                    f"必填字段缺失 {miss}，整行跳过",
                )
            )
            continue

        emp_id = str(row["emp_id"])
        if not EMP_ID_RE.match(emp_id):
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    "emp_id",
                    f"格式不匹配 ^E\\d{{4}}$：{emp_id!r}，整行跳过",
                )
            )
            continue

        status = str(row["status"])
        if status not in EMP_STATUS:
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    "status",
                    f"枚举值非法 {status!r}（应为 {sorted(EMP_STATUS)}），整行跳过",
                )
            )
            continue

        start = _coerce_date(row["post_start_date"], field_name="post_start_date")
        if start is None:
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    "post_start_date",
                    f"日期解析失败：{row['post_start_date']!r}，整行跳过",
                )
            )
            continue

        cleaned.append(
            {
                "emp_id": emp_id,
                "name": str(row["name"])[:32],
                "dept_id": str(row["dept_id"]),
                "post_code": str(row["post_code"]),
                "post_start_date": start,
                "status": status,
                "id_card_no": str(row.get("id_card_no") or ""),
                "phone": str(row.get("phone") or ""),
                "remark": str(row.get("remark") or "")[:200],
            }
        )

    df = pd.DataFrame(
        cleaned,
        columns=[
            "emp_id",
            "name",
            "dept_id",
            "post_code",
            "post_start_date",
            "status",
            "id_card_no",
            "phone",
            "remark",
        ],
    )
    if not df.empty:
        df["post_start_date"] = pd.to_datetime(df["post_start_date"])
        df["status"] = pd.Categorical(df["status"], categories=sorted(EMP_STATUS))
    _ensure_min_rows(df, table_name="employees", path=path, warnings=warnings)
    return df


def load_certificates(
    path: Path, warnings: list[LoadWarning] | None = None
) -> pd.DataFrame:
    """加载证书台账（YAML → DataFrame）。

    字段
    ----
    cert_id (str, PK), cert_no (str, 允许 mock 制造冲突),
    emp_id (str, FK), cert_type (str, ∈ :data:`CERT_TYPES`),
    issue_date (date), expire_date (date, > issue_date),
    issuer (str), status (categorical: valid/revoked/lost),
    reissue_count (int, ≥ 0)。

    校验
    ----
    - 必填缺失 / 格式不匹配 / 枚举非法 / 日期不可解析 / expire < issue → 跳过。
    - 行数过少 → :class:`DatasetTooSmallError`。
    """

    warnings = warnings if warnings is not None else []
    rows = _load_yaml_list(path)
    cleaned: list[dict[str, Any]] = []

    for idx, row in enumerate(rows, start=2):
        if not isinstance(row, dict):
            warnings.append(
                LoadWarning(path.name, idx, None, f"记录不是 dict，整行跳过：{row!r}")
            )
            continue

        miss = [
            c
            for c in (
                "cert_id",
                "cert_no",
                "emp_id",
                "cert_type",
                "issue_date",
                "expire_date",
                "issuer",
                "status",
            )
            if row.get(c) in (None, "")
        ]
        if miss:
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    ",".join(miss),
                    f"必填字段缺失 {miss}，整行跳过",
                )
            )
            continue

        cert_id = str(row["cert_id"])
        if not CERT_ID_RE.match(cert_id):
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    "cert_id",
                    f"格式不匹配 ^C\\d{{5}}$：{cert_id!r}，整行跳过",
                )
            )
            continue

        cert_type = str(row["cert_type"])
        if cert_type not in CERT_TYPES:
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    "cert_type",
                    f"证书类型非法 {cert_type!r}（应为 {sorted(CERT_TYPES)}），整行跳过",
                )
            )
            continue

        status = str(row["status"])
        if status not in CERT_STATUS:
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    "status",
                    f"枚举值非法 {status!r}（应为 {sorted(CERT_STATUS)}），整行跳过",
                )
            )
            continue

        issue = _coerce_date(row["issue_date"], field_name="issue_date")
        expire = _coerce_date(row["expire_date"], field_name="expire_date")
        if issue is None or expire is None:
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    "issue_date/expire_date",
                    f"日期解析失败：issue={row['issue_date']!r} "
                    f"expire={row['expire_date']!r}，整行跳过",
                )
            )
            continue
        if expire <= issue:
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    "expire_date",
                    f"expire_date {expire} 不晚于 issue_date {issue}，整行跳过",
                )
            )
            continue

        try:
            reissue = int(row.get("reissue_count") or 0)
        except (TypeError, ValueError):
            reissue = 0
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    "reissue_count",
                    f"reissue_count 非整数，置为 0：{row.get('reissue_count')!r}",
                )
            )

        cleaned.append(
            {
                "cert_id": cert_id,
                "cert_no": str(row["cert_no"]),
                "emp_id": str(row["emp_id"]),
                "cert_type": cert_type,
                "issue_date": issue,
                "expire_date": expire,
                "issuer": str(row["issuer"])[:64],
                "status": status,
                "reissue_count": max(0, reissue),
            }
        )

    df = pd.DataFrame(
        cleaned,
        columns=[
            "cert_id",
            "cert_no",
            "emp_id",
            "cert_type",
            "issue_date",
            "expire_date",
            "issuer",
            "status",
            "reissue_count",
        ],
    )
    if not df.empty:
        df["issue_date"] = pd.to_datetime(df["issue_date"])
        df["expire_date"] = pd.to_datetime(df["expire_date"])
        df["status"] = pd.Categorical(df["status"], categories=sorted(CERT_STATUS))
    _ensure_min_rows(df, table_name="certificates", path=path, warnings=warnings)
    return df


def load_posts(
    path: Path, warnings: list[LoadWarning] | None = None
) -> pd.DataFrame:
    """加载岗位台账（YAML → DataFrame，list 列保留为 object cell）。

    字段
    ----
    post_code (str, PK), dept_id (str, FK), post_name (str),
    required_cert_types (list[str], ≥1 项且 ∈ :data:`CERT_TYPES`),
    risk_level (categorical: low/medium/high/critical),
    description (str, 可空)。
    """

    warnings = warnings if warnings is not None else []
    rows = _load_yaml_list(path)
    cleaned: list[dict[str, Any]] = []

    for idx, row in enumerate(rows, start=2):
        if not isinstance(row, dict):
            warnings.append(
                LoadWarning(path.name, idx, None, f"记录不是 dict，整行跳过：{row!r}")
            )
            continue

        miss = [
            c
            for c in (
                "post_code",
                "dept_id",
                "post_name",
                "required_cert_types",
                "risk_level",
            )
            if row.get(c) in (None, "", [], ())
        ]
        if miss:
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    ",".join(miss),
                    f"必填字段缺失 {miss}，整行跳过",
                )
            )
            continue

        post_code = str(row["post_code"])
        if not POST_CODE_RE.match(post_code):
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    "post_code",
                    f"格式不匹配 ^P_[A-Z_]+$：{post_code!r}，整行跳过",
                )
            )
            continue

        required = _as_str_list(row["required_cert_types"])
        if not required:
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    "required_cert_types",
                    "required_cert_types 不能为空，整行跳过",
                )
            )
            continue
        invalid = [c for c in required if c not in CERT_TYPES]
        if invalid:
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    "required_cert_types",
                    f"含未知证书类型 {invalid}（允许但保留），整行保留",
                )
            )

        risk = str(row["risk_level"])
        if risk not in RISK_LEVEL:
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    "risk_level",
                    f"枚举值非法 {risk!r}（应为 {sorted(RISK_LEVEL)}），整行跳过",
                )
            )
            continue

        cleaned.append(
            {
                "post_code": post_code,
                "dept_id": str(row["dept_id"]),
                "post_name": str(row["post_name"])[:32],
                "required_cert_types": required,
                "risk_level": risk,
                "description": str(row.get("description") or "")[:200],
            }
        )

    df = pd.DataFrame(
        cleaned,
        columns=[
            "post_code",
            "dept_id",
            "post_name",
            "required_cert_types",
            "risk_level",
            "description",
        ],
    )
    if not df.empty:
        df["risk_level"] = pd.Categorical(df["risk_level"], categories=sorted(RISK_LEVEL))
    _ensure_min_rows(df, table_name="posts", path=path, warnings=warnings)
    return df


def load_departments(
    path: Path, warnings: list[LoadWarning] | None = None
) -> pd.DataFrame:
    """加载科室台账（YAML → DataFrame，list 列保留为 object cell）。

    字段
    ----
    dept_id (str, PK), dept_name (str), manager (str, FK → employees.emp_id),
    risk_level (categorical: low/medium/high/critical),
    equipment_ids (list[str], ≥0 项), iso_required (bool)。
    """

    warnings = warnings if warnings is not None else []
    rows = _load_yaml_list(path)
    cleaned: list[dict[str, Any]] = []

    for idx, row in enumerate(rows, start=2):
        if not isinstance(row, dict):
            warnings.append(
                LoadWarning(path.name, idx, None, f"记录不是 dict，整行跳过：{row!r}")
            )
            continue

        miss = [
            c
            for c in ("dept_id", "dept_name", "manager", "risk_level", "equipment_ids", "iso_required")
            if c not in row or row.get(c) in (None, "")
        ]
        if miss:
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    ",".join(miss),
                    f"必填字段缺失 {miss}，整行跳过",
                )
            )
            continue

        dept_id = str(row["dept_id"])
        if not DEPT_ID_RE.match(dept_id):
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    "dept_id",
                    f"格式不匹配 ^D\\d{{3}}$：{dept_id!r}，整行跳过",
                )
            )
            continue

        risk = str(row["risk_level"])
        if risk not in RISK_LEVEL:
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    "risk_level",
                    f"枚举值非法 {risk!r}（应为 {sorted(RISK_LEVEL)}），整行跳过",
                )
            )
            continue

        equipment_ids = _as_str_list(row["equipment_ids"])
        bad_eq = [e for e in equipment_ids if not EQUIPMENT_ID_RE.match(e)]
        if bad_eq:
            warnings.append(
                LoadWarning(
                    path.name,
                    idx,
                    "equipment_ids",
                    f"设备编号命名不规范 {bad_eq}（保留并提示），整行保留",
                )
            )

        iso_raw = row["iso_required"]
        if isinstance(iso_raw, bool):
            iso_required = iso_raw
        elif isinstance(iso_raw, str):
            iso_required = iso_raw.strip().lower() in {"true", "1", "yes", "y"}
        else:
            iso_required = bool(iso_raw)

        cleaned.append(
            {
                "dept_id": dept_id,
                "dept_name": str(row["dept_name"])[:32],
                "manager": str(row["manager"]),
                "risk_level": risk,
                "equipment_ids": equipment_ids,
                "iso_required": iso_required,
            }
        )

    df = pd.DataFrame(
        cleaned,
        columns=["dept_id", "dept_name", "manager", "risk_level", "equipment_ids", "iso_required"],
    )
    if not df.empty:
        df["risk_level"] = pd.Categorical(df["risk_level"], categories=sorted(RISK_LEVEL))
    _ensure_min_rows(df, table_name="departments", path=path, warnings=warnings)
    return df


def load_equipment_access(
    path: Path, warnings: list[LoadWarning] | None = None
) -> pd.DataFrame:
    """加载设备访问日志（CSV → DataFrame）。

    字段
    ----
    access_id (str, PK), emp_id (str, FK), equipment_id (str, FK),
    op_type (categorical: login/operate/export/maintain),
    timestamp (datetime), result (categorical: success/denied/error),
    remark (str, 可空)。
    """

    warnings = warnings if warnings is not None else []
    if not path.exists():
        raise DatasetLoadError(f"CSV 文件不存在：{path}")
    try:
        df = pd.read_csv(path, encoding="utf-8-sig", dtype=str, keep_default_na=False)
    except Exception as e:
        raise DatasetLoadError(f"CSV 解析失败：{path}（{e}）") from e

    expected = ["access_id", "emp_id", "equipment_id", "op_type", "timestamp", "result", "remark"]
    missing_cols = [c for c in expected if c not in df.columns]
    if missing_cols:
        raise DatasetLoadError(
            f"CSV 缺少字段 {missing_cols}：{path}（实际列：{list(df.columns)}）"
        )

    cleaned_rows: list[dict[str, Any]] = []
    for line_no, row in enumerate(df.to_dict(orient="records"), start=2):  # header is line 1
        access_id = str(row.get("access_id") or "").strip()
        if not ACCESS_ID_RE.match(access_id):
            warnings.append(
                LoadWarning(
                    path.name,
                    line_no,
                    "access_id",
                    f"格式不匹配 ^A\\d{{6}}$：{access_id!r}，整行跳过",
                )
            )
            continue

        op_type = str(row.get("op_type") or "").strip()
        if op_type not in OP_TYPES:
            warnings.append(
                LoadWarning(
                    path.name,
                    line_no,
                    "op_type",
                    f"枚举值非法 {op_type!r}（应为 {sorted(OP_TYPES)}），整行跳过",
                )
            )
            continue

        result = str(row.get("result") or "").strip()
        if result not in ACCESS_RESULTS:
            warnings.append(
                LoadWarning(
                    path.name,
                    line_no,
                    "result",
                    f"枚举值非法 {result!r}（应为 {sorted(ACCESS_RESULTS)}），整行跳过",
                )
            )
            continue

        ts = _coerce_dt(row.get("timestamp"))
        if ts is None:
            warnings.append(
                LoadWarning(
                    path.name,
                    line_no,
                    "timestamp",
                    f"时间戳解析失败：{row.get('timestamp')!r}，整行跳过",
                )
            )
            continue

        emp_id = str(row.get("emp_id") or "").strip()
        equipment_id = str(row.get("equipment_id") or "").strip()
        if not emp_id or not equipment_id:
            warnings.append(
                LoadWarning(
                    path.name,
                    line_no,
                    "emp_id/equipment_id",
                    f"emp_id / equipment_id 不能为空，整行跳过",
                )
            )
            continue

        cleaned_rows.append(
            {
                "access_id": access_id,
                "emp_id": emp_id,
                "equipment_id": equipment_id,
                "op_type": op_type,
                "timestamp": ts,
                "result": result,
                "remark": str(row.get("remark") or "")[:100],
            }
        )

    out = pd.DataFrame(
        cleaned_rows,
        columns=["access_id", "emp_id", "equipment_id", "op_type", "timestamp", "result", "remark"],
    )
    if not out.empty:
        out["timestamp"] = pd.to_datetime(out["timestamp"])
        out["op_type"] = pd.Categorical(out["op_type"], categories=sorted(OP_TYPES))
        out["result"] = pd.Categorical(out["result"], categories=sorted(ACCESS_RESULTS))
    _ensure_min_rows(out, table_name="equipment_access", path=path, warnings=warnings)
    return out


# ---------------------------------------------------------------------------
# 统一入口
# ---------------------------------------------------------------------------


def load_dataset(data_dir: str | Path) -> Dataset:
    """加载 5 表并组装为 :class:`Dataset`。

    参数
    ----
    data_dir: 包含 ``employees.yaml`` / ``certificates.yaml`` /
        ``posts.yaml`` / ``departments.yaml`` / ``equipment_access.csv``
        的目录路径。

    返回
    ----
    :class:`Dataset` 实例，包含 5 个 DataFrame + 加载期 warning 列表。

    异常
    ----
    :class:`DatasetLoadError`：目录或必备文件缺失、文件无法解析。
    :class:`DatasetTooSmallError`：任一表行数低于 :data:`MIN_TABLE_ROWS`。
    """

    data_path = Path(data_dir)
    if not data_path.exists():
        raise DatasetLoadError(f"数据目录不存在：{data_path}")
    if not data_path.is_dir():
        raise DatasetLoadError(f"数据路径不是目录：{data_path}")

    warnings: list[LoadWarning] = []

    # 5 表分别加载；任一表抛 DatasetLoadError 会立即上抛（文件级硬错误）
    employees = load_employees(data_path / FNAME_EMPLOYEES, warnings)
    certificates = load_certificates(data_path / FNAME_CERTIFICATES, warnings)
    posts = load_posts(data_path / FNAME_POSTS, warnings)
    departments = load_departments(data_path / FNAME_DEPARTMENTS, warnings)
    access = load_equipment_access(data_path / FNAME_EQUIPMENT_ACCESS, warnings)

    ds = Dataset(
        employees=employees,
        certificates=certificates,
        posts=posts,
        equipment_access=access,
        departments=departments,
        warnings=warnings,
        source_dir=data_path,
    )

    if warnings:
        logger.warning(
            "dataset %s 加载完成，含 %d 条 warning", data_path, len(warnings)
        )
    return ds


__all__ = [
    "Dataset",
    "DatasetLoadError",
    "DatasetTooSmallError",
    "LoadWarning",
    "load_certificates",
    "load_dataset",
    "load_departments",
    "load_employees",
    "load_equipment_access",
    "load_posts",
    "CERT_TYPES",
    "EMP_STATUS",
    "CERT_STATUS",
    "RISK_LEVEL",
    "OP_TYPES",
    "ACCESS_RESULTS",
    "MIN_TABLE_ROWS",
]