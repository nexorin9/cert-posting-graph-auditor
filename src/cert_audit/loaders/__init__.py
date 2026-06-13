"""数据加载子包：YAML / CSV 解析与 mock 数据生成。

子模块
------
- ``mock_generator``：根据 ``MockConfig`` 生成带 R1–R5 异常埋点的 5 表 mock 数据集；
  提供 CLI ``python -m cert_audit.loaders.mock_generator --out <dir>``。
- ``dataset``：把数据目录下的 5 表（employees / certificates / posts /
  equipment_access / departments）解析为统一 ``Dataset`` 对象；含字段校验、
  枚举白名单、日期解析、友好 warning。
"""

from .dataset import (
    ACCESS_RESULTS,
    CERT_STATUS,
    CERT_TYPES,
    Dataset,
    DatasetLoadError,
    DatasetTooSmallError,
    EMP_STATUS,
    LoadWarning,
    OP_TYPES,
    RISK_LEVEL,
    load_certificates,
    load_dataset,
    load_departments,
    load_employees,
    load_equipment_access,
    load_posts,
)
from .mock_generator import MockConfig, generate_mock_dataset, main as mock_main

__all__ = [
    # dataset
    "ACCESS_RESULTS",
    "CERT_STATUS",
    "CERT_TYPES",
    "Dataset",
    "DatasetLoadError",
    "DatasetTooSmallError",
    "EMP_STATUS",
    "LoadWarning",
    "OP_TYPES",
    "RISK_LEVEL",
    "load_certificates",
    "load_dataset",
    "load_departments",
    "load_employees",
    "load_equipment_access",
    "load_posts",
    # mock_generator
    "MockConfig",
    "generate_mock_dataset",
    "mock_main",
]