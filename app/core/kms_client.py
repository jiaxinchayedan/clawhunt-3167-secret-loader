"""凭据管家客户端封装（真实对接点，代码内不保存任何 AccessKey）。

真实联调不在本单范围内：endpoint、实例 RAM 角色名由客户提供后通过环境变量注入，
STS 临时凭证从实例元数据服务获取，进程内内存使用，不落盘、不写日志。
"""
from __future__ import annotations

import json
import logging
import os
import urllib.request
from typing import List, Optional

logger = logging.getLogger("app.core.kms_client")

DEFAULT_METADATA_URL = "http://100.100.100.200/latest/meta-data/ram/security-credentials/"


class KmsClientError(RuntimeError):
    """凭据管家调用失败。异常文本不得包含凭据值。"""


class StsCredentialProvider:
    """实例 RAM 角色的 STS 临时凭证：只从实例元数据读取，不接受也不保存 AccessKey。"""

    def __init__(self, role_name: Optional[str] = None, metadata_url: str = DEFAULT_METADATA_URL, timeout: float = 2.0):
        self._role_name = role_name or os.environ.get("KMS_INSTANCE_RAM_ROLE")
        self._metadata_url = metadata_url
        self._timeout = timeout

    def fetch(self) -> dict:
        if not self._role_name:
            raise KmsClientError("未配置实例 RAM 角色名（环境变量 KMS_INSTANCE_RAM_ROLE）")
        url = self._metadata_url + self._role_name
        try:
            with urllib.request.urlopen(url, timeout=self._timeout) as resp:  # noqa: S310 - 内网元数据地址
                return json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            raise KmsClientError(f"获取 STS 临时凭证失败：error_type={type(exc).__name__}") from None


class KmsCredentialClient:
    """凭据管家客户端封装：按凭据名取全部版本（index 0 为 current）。"""

    def __init__(
        self,
        endpoint: Optional[str] = None,
        role_name: Optional[str] = None,
        sts_provider: Optional[StsCredentialProvider] = None,
    ) -> None:
        self._endpoint = endpoint or os.environ.get("KMS_ENDPOINT")
        self._sts = sts_provider or StsCredentialProvider(role_name=role_name)

    def fetch_versions(self, secret_name: str) -> List[str]:
        if not self._endpoint:
            raise KmsClientError("未配置凭据管家 endpoint（环境变量 KMS_ENDPOINT）")
        creds = self._sts.fetch()
        try:
            from aliyunsdkcore.client import AcsClient  # 延迟导入：仅生产环境需要
        except ImportError:
            raise KmsClientError(
                "未安装凭据管家 SDK（对接点见 README），本单测试使用 kms_client_mock"
            ) from None
        client = AcsClient(
            creds.get("AccessKeyId"),
            creds.get("AccessKeySecret"),
            creds.get("RegionId", "cn-hangzhou"),
        )
        raise KmsClientError(
            f"凭据管家取版本接口待客户 endpoint 与 SDK 版本确认后接入：secret_name={secret_name}"
        )
