# 数据 Schema 定义

> 版本：v1.0
> 用途：医务/人事/信息科开展证书-岗位-权限图谱合规体检的 5 类台账字段定义
> 加载器：`src/cert_audit/loaders/dataset.py::load_dataset(data_dir)`

---

## 1. 总体约定

- **编码**：全部 UTF-8；CSV 文件首行为字段名头，UTF-8 BOM 头（Excel 友好）。
- **日期格式**：ISO 8601 `YYYY-MM-DD`（如 `2026-06-13`）；时间戳 `YYYY-MM-DDTHH:MM:SS`（如 `2026-06-13T09:32:11`）。
- **空值约定**：缺字段或空字符串视为未提供；加载器报错时仅作"warning"，不阻塞整体加载。
- **ID 格式**：见各表 `PK` 行；下划线分隔；同一字段全局唯一。
- **外键关系**：见各表 `FK` 行；指向其它表的 PK；加载器进行弱校验（仅检查类型与存在性，不强制引用完整性）。

---

## 2. employees（员工台账）

**文件类型**：YAML（结构化便于表达嵌套字段）
**典型行数**：~50（三甲医院某科室切片）
**加载入口**：`loaders.dataset.load_employees() -> pandas.DataFrame`

| 字段 | 类型 | 必填 | 约束 | 说明 |
|------|------|------|------|------|
| `emp_id` | str | 是 | `^E\d{4}$`（PK） | 员工编号，如 `E0001` |
| `name` | str | 是 | 1–32 字符 | 姓名 |
| `dept_id` | str | 是 | FK → `departments.dept_id` | 所属科室 |
| `post_code` | str | 是 | FK → `posts.post_code` | 当前岗位编码 |
| `post_start_date` | date | 是 | ISO 8601 | 任职起始日 |
| `status` | enum | 是 | `active` / `suspended` / `resigned` | 在岗状态 |
| `id_card_no` | str | 否 | 18 位（仅末 4 位入库） | 身份证号（脱敏） |
| `phone` | str | 否 | 11 位 | 联系电话 |
| `remark` | str | 否 | ≤ 200 字符 | 备注 |

**示例**：

```yaml
- emp_id: E0001
  name: 张文涛
  dept_id: D001
  post_code: P_RADIO_TECH
  post_start_date: 2022-03-15
  status: active
  id_card_no: ************1234
  phone: "138****1234"
```

**异常埋点（mock 数据）**：

- `status=resigned` 但 `equipment_access` 仍有近 30 天记录 → R4 触发
- `post_start_date` 晚于当前日期 → 不允许（mock 偶尔出现）

---

## 3. certificates（证书台账）

**文件类型**：YAML
**典型行数**：~80（含 1 员工多证、跨科室共用证书编号冲突）
**加载入口**：`loaders.dataset.load_certificates() -> pandas.DataFrame`

| 字段 | 类型 | 必填 | 约束 | 说明 |
|------|------|------|------|------|
| `cert_id` | str | 是 | `^C\d{5}$`（PK） | 证书记录 ID，如 `C00001` |
| `cert_no` | str | 是 | 8–32 字符 | 证书编号（实际行业编号），全局唯一但允许 mock 制造冲突 |
| `emp_id` | str | 是 | FK → `employees.emp_id` | 持证人 |
| `cert_type` | str | 是 | 见下表 `CertType` | 证书类型 |
| `issue_date` | date | 是 | ISO 8601 | 发证日期 |
| `expire_date` | date | 是 | ISO 8601；> `issue_date` | 到期日期 |
| `issuer` | str | 是 | ≤ 64 字符 | 发证机构 |
| `status` | enum | 是 | `valid` / `revoked` / `lost` | 当前状态 |
| `reissue_count` | int | 否 | ≥ 0 | 补办次数 |

**证书类型枚举（CertType，常量在 `engine/cert_lifecycle.py`）**：

| 取值 | 含义 | 典型岗位 |
|------|------|----------|
| `PRACTICE_LICENSE` | 执业证（医师/护士通用大类） | 所有医/护/技岗 |
| `RADIO_OPERATOR` | 放射工作人员证 | 放射科技师 |
| `BLOOD_TRANSFUSION` | 输血岗位证 | 输血科 |
| `ICU_SPECIALTY` | 重症医学岗位证 | ICU |
| `ANESTHESIA` | 麻醉岗位证 | 麻醉科 |
| `PHARMACIST_LICENSE` | 执业药师证 | 药房 |
| `MEDICAL_EQUIP_LICENSE` | 大型设备上岗证 | 影像/检验 |
| `RADIATION_SAFETY` | 辐射安全与防护培训合格证 | 放疗、核医学 |
| `FIRST_AID_CERT` | 急救证 | 急诊 |

**异常埋点（mock 数据）**：

- `expire_date < today` → R2 EXPIRED 触发
- `expire_date - today < 90` 且 ≥ 0 → R2 EXPIRING_SOON 触发
- `cert_no` 在不同 `emp_id` 上重复 → R5 编号冲突触发
- `cert_type` 不在当前 `post_code` 必需列表内 → R3 类型错位触发

---

## 4. posts（岗位与必需证书）

**文件类型**：YAML
**典型行数**：~15（科室 × 岗位）
**加载入口**：`loaders.dataset.load_posts() -> pandas.DataFrame`（含 `required_cert_types: List[str]`）

| 字段 | 类型 | 必填 | 约束 | 说明 |
|------|------|------|------|------|
| `post_code` | str | 是 | `^P_[A-Z0-9_]+$`（PK） | 岗位编码，如 `P_RADIO_TECH`、`P_NURSE_L1` |
| `dept_id` | str | 是 | FK → `departments.dept_id` | 归属科室 |
| `post_name` | str | 是 | ≤ 32 字符 | 岗位中文名 |
| `required_cert_types` | list[str] | 是 | ≥ 1 项，元素属 `CertType` | 必需证书类型清单 |
| `risk_level` | enum | 是 | `low` / `medium` / `high` / `critical` | 岗位风险等级（决定权重） |
| `description` | str | 否 | ≤ 200 字符 | 岗位说明 |

**示例**：

```yaml
- post_code: P_RADIO_TECH
  dept_id: D003
  post_name: 放射科技师
  required_cert_types:
    - PRACTICE_LICENSE
    - RADIO_OPERATOR
    - RADIATION_SAFETY
  risk_level: high
  description: 操作 CT/MR/DSA 等设备
```

**异常埋点（mock 数据）**：

- 故意设置 `P_NURSE_L1` 缺少 `PRACTICE_LICENSE`（按制度不允许）→ R1 缺失触发
- 故意将 `P_RADIO_TECH` 设为 `critical`，以放大风险评分

---

## 5. equipment_access（设备访问日志）

**文件类型**：CSV（量大，便于 pandas 批量分析）
**典型行数**：~500
**加载入口**：`loaders.dataset.load_equipment_access() -> pandas.DataFrame`

| 字段 | 类型 | 必填 | 约束 | 说明 |
|------|------|------|------|------|
| `access_id` | str | 是 | `^A\d{6}$`（PK） | 访问记录 ID |
| `emp_id` | str | 是 | FK → `employees.emp_id` | 操作员工 |
| `equipment_id` | str | 是 | 见 `departments.equipment_ids` | 设备编号 |
| `op_type` | enum | 是 | `login` / `operate` / `export` / `maintain` | 操作类型 |
| `timestamp` | datetime | 是 | ISO 8601 | 时间戳 |
| `result` | enum | 是 | `success` / `denied` / `error` | 结果 |
| `remark` | str | 否 | ≤ 100 字符 | 备注 |

**设备编号命名**（约定便于 mock 与校验）：

- `EQ_CT_001` – `EQ_CT_010`：CT 类（需 `RADIO_OPERATOR` + `MEDICAL_EQUIP_LICENSE`）
- `EQ_MR_001` – `EQ_MR_005`：磁共振（需 `RADIO_OPERATOR` + `RADIATION_SAFETY`）
- `EQ_US_001` – `EQ_US_010`：超声（需 `MEDICAL_EQUIP_LICENSE`）
- `EQ_BLOOD_001` – `EQ_BLOOD_003`：血库设备（需 `BLOOD_TRANSFUSION`）
- `EQ_ICU_001` – `EQ_ICU_008`：ICU 监护仪（需 `ICU_SPECIALTY`）

**异常埋点（mock 数据）**：

- 护士在 `EQ_CT_001` 上有 `operate` 记录 → R4 越权触发
- `result=denied` 出现 ≥3 次同一员工/设备 → R4 频次升级为 high
- 已 `resigned` 员工的近 30 天访问 → R4（人员停用但设备账号未关）触发

---

## 6. departments（科室台账）

**文件类型**：YAML
**典型行数**：~10
**加载入口**：`loaders.dataset.load_departments() -> pandas.DataFrame`（含 `equipment_ids: List[str]`）

| 字段 | 类型 | 必填 | 约束 | 说明 |
|------|------|------|------|------|
| `dept_id` | str | 是 | `^D\d{3}$`（PK） | 科室编号 |
| `dept_name` | str | 是 | ≤ 32 字符 | 科室名 |
| `manager` | str | 是 | FK → `employees.emp_id` | 科主任 emp_id |
| `risk_level` | enum | 是 | `low` / `medium` / `high` / `critical` | 科室整体风险等级 |
| `equipment_ids` | list[str] | 是 | ≥ 0 项；元素属 `equipment_id` 命名约定 | 科室内设备列表 |
| `iso_required` | bool | 是 | – | 是否参与等级评审（影响报告优先级） |

**示例**：

```yaml
- dept_id: D003
  dept_name: 放射科
  manager: E0007
  risk_level: critical
  equipment_ids:
    - EQ_CT_001
    - EQ_CT_002
    - EQ_MR_001
  iso_required: true
```

---

## 7. 字段校验总览（加载器报错矩阵）

| 错误类别 | 触发条件 | 处理策略 |
|----------|----------|----------|
| `MissingFieldError` | 必填字段为空或缺失 | 整行跳过 + 警告日志 |
| `TypeError` | 字段类型不匹配（如日期格式错） | 整行跳过 + 警告日志 |
| `EnumViolation` | 枚举值不在白名单 | 整行跳过 |
| `ForeignKeyMissingError` | FK 在主表中不存在 | 警告但保留（允许用于规则检测） |
| `DuplicatePKError` | PK 重复 | 保留首条，后续跳过 + 警告 |

加载器行为：除非行数 < 10 视为数据集整体无效外，否则仅输出 warning 汇总。

---

## 8. 版本演进

- **v1.0**（当前）：基础 5 表，覆盖持证缺失 / 过期 / 类型错位 / 越权 / 冲突五大异常
- **v1.1（计划）**：增加 `contracts` 表（劳动合同/聘期），支撑续证到期与聘期联动
- **v1.2（计划）**：增加 `training_records`，让 R2/R3 同时支持培训学分维度