"""``python -m cert_audit ...`` 入口。

将 CLI 调用转发给 :func:`cert_audit.cli.main.main_cli`，便于医务科 / 信息科
无需额外脚本即可运行：

.. code-block:: bash

    python -m cert_audit --help
    python -m cert_audit audit --data data/mock/
    python -m cert_audit employee E0001
    python -m cert_audit expiring-soon --days 90
"""
from __future__ import annotations

from cert_audit.cli.main import main_cli

#: 供 ``python -m cert_audit`` 使用的 click 群组别名
main = main_cli

if __name__ == "__main__":
    main_cli()
