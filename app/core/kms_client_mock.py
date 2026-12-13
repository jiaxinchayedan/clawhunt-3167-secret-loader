"""假的凭据服务客户端：测试专用，不调用任何真实云服务。"""
from __future__ import annotations

import threading
from typing import Dict, List, Sequence


class MockKmsClientError(RuntimeError):
    """模拟凭据管家不可用。异常文本不含任何凭据值。"""


class MockKmsClient:
    def __init__(self, secrets: Dict[str, Sequence[str]] | None = None) -> None:
        self._secrets: Dict[str, List[str]] = {k: list(v) for k, v in (secrets or {}).items()}
        self._lock = threading.Lock()
        self.call_count = 0
        self.fail = False

    def set_secret(self, secret_name: str, versions: Sequence[str]) -> None:
        """模拟凭据管家里新增版本（轮换）：current 放 index 0。"""
        with self._lock:
            self._secrets[secret_name] = list(versions)

    def fetch_versions(self, secret_name: str) -> List[str]:
        with self._lock:
            self.call_count += 1
            fail = self.fail
        if fail:
            raise MockKmsClientError("mock 凭据管家不可用")
        try:
            return list(self._secrets[secret_name])
        except KeyError:
            raise MockKmsClientError(f"mock 凭据管家无此凭据名：{secret_name}") from None
