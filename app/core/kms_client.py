"""凭据管家客户端封装（真实对接点，代码内不保存任何 AccessKey）。

endpoint 与实例 RAM 角色名由客户提供后通过环境变量注入（KMS_ENDPOINT / KMS_INSTANCE_RAM_ROLE），
STS 临时凭证从实例元数据服务获取，进程内内存使用，不落盘、不写日志、不进异常文本。

SDK 对接点（均对照安装包源码实证，见 README「凭据管家 SDK 对接点」）：
  * `aliyunsdkcore.client.AcsClient.__init__` 没有 `security_token` 参数：SecurityToken 只能通过
    `credential=StsTokenCredential(ak, sk, token)` 传入，而且**不能同时传 ak/secret**
    （SignerFactory 在 ak/secret 非空时优先用 AccessKeySigner，会丢掉 SecurityToken）。
  * `AcsClient` 没有 `set_endpoint`：自定义 endpoint 只能设在请求对象上（`AcsRequest.set_endpoint`）。
  * `do_action_with_exception` 返回 JSON 字节串，凭据值在 `SecretData` 字段。

测试不调用真实云服务：`sdk` 参数可注入假的 SDK 命名空间（`AcsClient` / `StsTokenCredential` /
`GetSecretValueRequest`），由测试断言封装发出的请求参数。
"""
from __future__ import annotations

import json
import logging
import os
import types
import urllib.request
from typing import Any, List, Optional

logger = logging.getLogger("app.core.kms_client")

DEFAULT_METADATA_URL = "http://100.100.100.200/latest/meta-data/ram/security-credentials/"
DEFAULT_REGION_ID = "cn-hangzhou"

# 凭据管家的版本状态标记（GetSecretValue 的 VersionStage 取值）
VERSION_STAGE_CURRENT = "ACSCurrent"
VERSION_STAGE_PREVIOUS = "ACSPrevious"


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


def _load_sdk() -> Any:
    """延迟导入真实 SDK（仅生产环境需要），返回带三个入口的命名空间。

    注意 `aliyunsdkkms.request.v20160120` 的 `__init__.py` 是空的：`from ... v20160120 import
    GetSecretValueRequest` 拿到的是**模块**，必须从模块文件里取类。
    """
    try:
        from aliyunsdkcore.auth.credentials import StsTokenCredential
        from aliyunsdkcore.client import AcsClient
        from aliyunsdkkms.request.v20160120.GetSecretValueRequest import GetSecretValueRequest
    except ImportError as exc:
        raise KmsClientError(
            "未安装凭据管家 SDK（pip install aliyun-python-sdk-core aliyun-python-sdk-kms）："
            f"error_type={type(exc).__name__}"
        ) from None
    return types.SimpleNamespace(
        AcsClient=AcsClient,
        StsTokenCredential=StsTokenCredential,
        GetSecretValueRequest=GetSecretValueRequest,
    )


def _error_code(exc: BaseException) -> str:
    """只取错误码（如 Forbidden.ResourceNotFound），不取服务端返回的完整文本。"""
    code = getattr(exc, "error_code", None)
    return code if isinstance(code, str) and code else "unknown"


class KmsCredentialClient:
    """凭据管家客户端封装：按凭据名取全部版本（index 0 为 current）。

    取值顺序固定：先 GetSecretValue(VersionStage=ACSCurrent)，再 GetSecretValue(VersionStage=ACSPrevious)，
    返回 `[current, previous]`；previous 版本不存在时只返回 `[current]` 并写一条不含值的告警日志
    （与 `secrets.py` 消费 `fetch_versions` 返回值的方式一致，不改变 `get_secret_versions` 语义）。

    `sdk` 用于注入假 SDK（测试），默认延迟导入真实 SDK。
    """

    def __init__(
        self,
        endpoint: Optional[str] = None,
        role_name: Optional[str] = None,
        sts_provider: Optional[StsCredentialProvider] = None,
        sdk: Optional[Any] = None,
    ) -> None:
        self._endpoint = endpoint or os.environ.get("KMS_ENDPOINT")
        self._sts = sts_provider or StsCredentialProvider(role_name=role_name)
        self._sdk = sdk

    def fetch_versions(self, secret_name: str) -> List[str]:
        if not self._endpoint:
            raise KmsClientError("未配置凭据管家 endpoint（环境变量 KMS_ENDPOINT）")
        creds = self._sts.fetch()
        sdk = self._sdk if self._sdk is not None else _load_sdk()
        client = self._build_client(sdk, creds)
        current = self._fetch_stage(client, sdk, secret_name, VERSION_STAGE_CURRENT)
        try:
            previous = self._fetch_stage(client, sdk, secret_name, VERSION_STAGE_PREVIOUS)
        except KmsClientError as exc:
            logger.warning("凭据管家无 previous 版本，仅返回 current：secret_name=%s error=%s", secret_name, exc)
            return [current]
        return [current, previous]

    # ---- 内部实现 -------------------------------------------------------
    def _build_client(self, sdk: Any, creds: dict) -> Any:
        """用 STS 临时凭证构造客户端：SecurityToken 经 StsTokenCredential 传入。

        不向 AcsClient 传 ak/secret —— SignerFactory 只有在两者都为 None 时才选 StsTokenSigner
        （RPC 请求会带上 SecurityToken 查询参数）；同时传 ak/secret 会退回 AccessKeySigner。

        环境变量这一条与 SDK 源码逐字对齐：`auth/signers/signer_factory.py:23-24` 的判断是
        `ALIYUN_ACCESS_KEY_ID is not None and ALIYUN_ACCESS_KEY_SECRET is not None`，并且排在
        credential 分支（`:29`）之前——只有两个变量**都存在**时 SDK 才会退回 AccessKeySigner 并丢掉
        SecurityToken；只存在其中一个时 SDK 仍走 StsTokenSigner，封装不能在这里 fail-fast。
        """
        access_key_id = creds.get("AccessKeyId")
        access_key_secret = creds.get("AccessKeySecret")
        security_token = creds.get("SecurityToken")
        if not access_key_id or not access_key_secret or not security_token:
            raise KmsClientError("STS 临时凭证不完整（需要 AccessKeyId / AccessKeySecret / SecurityToken）")
        if (
            os.environ.get("ALIYUN_ACCESS_KEY_ID") is not None
            and os.environ.get("ALIYUN_ACCESS_KEY_SECRET") is not None
        ):
            raise KmsClientError(
                "检测到环境变量 ALIYUN_ACCESS_KEY_ID 与 ALIYUN_ACCESS_KEY_SECRET 同时存在：SDK 的 SignerFactory "
                "会退回 AccessKeySigner 并丢掉 STS SecurityToken，请从进程环境移除后重试"
            )
        credential = sdk.StsTokenCredential(access_key_id, access_key_secret, security_token)
        return sdk.AcsClient(credential=credential, region_id=creds.get("RegionId") or DEFAULT_REGION_ID)

    def _fetch_stage(self, client: Any, sdk: Any, secret_name: str, version_stage: str) -> str:
        request = sdk.GetSecretValueRequest()
        request.set_SecretName(secret_name)
        request.set_VersionStage(version_stage)
        request.set_endpoint(self._endpoint)  # AcsClient 没有 set_endpoint，endpoint 设在请求上
        try:
            body = client.do_action_with_exception(request)
        except Exception as exc:
            raise KmsClientError(
                f"凭据管家取版本失败：secret_name={secret_name} version_stage={version_stage} "
                f"error_type={type(exc).__name__} error_code={_error_code(exc)}"
            ) from None
        try:
            payload = json.loads(body)
        except (TypeError, ValueError):
            raise KmsClientError(
                f"凭据管家响应不是合法 JSON：secret_name={secret_name} version_stage={version_stage}"
            ) from None
        data = payload.get("SecretData") if isinstance(payload, dict) else None
        if not isinstance(data, str) or not data:
            raise KmsClientError(
                f"凭据管家响应缺少 SecretData：secret_name={secret_name} version_stage={version_stage}"
            )
        return data
