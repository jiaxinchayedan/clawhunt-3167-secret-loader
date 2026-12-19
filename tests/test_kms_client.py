"""凭据管家客户端封装的请求参数断言：注入假 SDK，不调用任何真实云服务。

断言对象是「封装真正发出的请求参数」：两次 GetSecretValue 的 SecretName / VersionStage、
客户端构造时带上的 STS SecurityToken、endpoint 的应用，以及各条失败路径。
假凭据值与假 STS 凭证全部登记在 conftest.TEST_CREDENTIAL_VALUES，泄漏扫描会确认它们
不出现在任何日志与异常文本里。
"""
from __future__ import annotations

import json
import logging
import sys
import types

import pytest
from conftest import CREDENTIAL_NAME, ENV_VAR, FakeClock

from app.core.kms_client import (
    VERSION_STAGE_CURRENT,
    VERSION_STAGE_PREVIOUS,
    KmsClientError,
    KmsCredentialClient,
)
from app.core.secrets import Counter, SecretProvider

ENDPOINT = "kms-vpc.cn-hangzhou.aliyuncs.com"

# 假 SDK 返回的凭据值与假 STS 凭证（全部为虚构值，已登记进泄漏扫描集合）
KMS_CURRENT_VALUE = "kms-current-value-3167"
KMS_PREVIOUS_VALUE = "kms-previous-value-3167"
FAKE_STS_AK = "sts-ak-3167-fake"
FAKE_STS_SK = "sts-sk-3167-fake"
FAKE_STS_TOKEN = "sts-security-token-3167-fake"

NOT_FOUND = "Forbidden.ResourceNotFound"


class FakeServerError(RuntimeError):
    """假的服务端异常：只带错误码，不带任何凭据值。"""

    def __init__(self, error_code: str) -> None:
        super().__init__(f"fake server error: {error_code}")
        self.error_code = error_code


class FakeRequest:
    """假的 GetSecretValueRequest：记录 set_SecretName / set_VersionStage / set_endpoint。"""

    def __init__(self) -> None:
        self.params: dict = {}
        self.endpoint: str | None = None

    def set_SecretName(self, value: str) -> None:
        self.params["SecretName"] = value

    def set_VersionStage(self, value: str) -> None:
        self.params["VersionStage"] = value

    def set_endpoint(self, value: str) -> None:
        self.endpoint = value


class _FakeAcsClient:
    def __init__(self, sdk: "FakeSdk") -> None:
        self._sdk = sdk

    def do_action_with_exception(self, request: FakeRequest) -> bytes:
        self._sdk.requests.append(request)
        stage = request.params.get("VersionStage")
        if stage in self._sdk.failing_stages:
            raise FakeServerError(NOT_FOUND)
        if stage in self._sdk.raw_bodies:
            return self._sdk.raw_bodies[stage]
        value = self._sdk.values.get(stage)
        if value is None:
            raise FakeServerError(NOT_FOUND)
        return json.dumps(
            {
                "SecretName": request.params.get("SecretName"),
                "SecretData": value,
                "VersionId": "v-fake",
                "VersionStages": {"VersionStage": [stage]},
                "RequestId": "req-fake",
            }
        ).encode("utf-8")


class FakeSdk:
    """假 SDK 命名空间：提供 AcsClient / StsTokenCredential / GetSecretValueRequest 三个入口。

    记录客户端构造参数（含是否误传 ak/secret）、STS 凭证与每个请求对象。
    """

    def __init__(self, values=None, failing_stages=(), raw_bodies=None) -> None:
        self.values = dict(values or {})
        self.failing_stages = set(failing_stages)
        self.raw_bodies = dict(raw_bodies or {})
        self.client_builds: list = []
        self.credentials: list = []
        self.requests: list = []

    def StsTokenCredential(self, sts_access_key_id, sts_access_key_secret, sts_token):
        credential = types.SimpleNamespace(
            sts_access_key_id=sts_access_key_id,
            sts_access_key_secret=sts_access_key_secret,
            sts_token=sts_token,
        )
        self.credentials.append(credential)
        return credential

    def AcsClient(self, *args, **kwargs):
        self.client_builds.append({"args": tuple(args), "kwargs": dict(kwargs)})
        return _FakeAcsClient(self)

    def GetSecretValueRequest(self) -> FakeRequest:
        return FakeRequest()


class FakeStsProvider:
    """假的 STS 凭证来源：不访问实例元数据服务。"""

    def __init__(self, creds=None) -> None:
        self.creds = (
            creds
            if creds is not None
            else {
                "AccessKeyId": FAKE_STS_AK,
                "AccessKeySecret": FAKE_STS_SK,
                "SecurityToken": FAKE_STS_TOKEN,
                "RegionId": "cn-hangzhou",
            }
        )
        self.calls = 0

    def fetch(self) -> dict:
        self.calls += 1
        return dict(self.creds)


def _sdk(**kwargs) -> FakeSdk:
    kwargs.setdefault("values", {VERSION_STAGE_CURRENT: KMS_CURRENT_VALUE, VERSION_STAGE_PREVIOUS: KMS_PREVIOUS_VALUE})
    return FakeSdk(**kwargs)


def _client(sdk: FakeSdk, sts=None, endpoint=ENDPOINT) -> KmsCredentialClient:
    return KmsCredentialClient(endpoint=endpoint, sts_provider=sts or FakeStsProvider(), sdk=sdk)


# ---- 请求参数 -----------------------------------------------------------


def test_fetch_versions_requests_current_then_previous():
    """两次 GetSecretValue：SecretName 正确，VersionStage 依次为 ACSCurrent 与 ACSPrevious。"""
    sdk = _sdk()
    client = _client(sdk)

    versions = client.fetch_versions(CREDENTIAL_NAME)

    assert VERSION_STAGE_CURRENT == "ACSCurrent"
    assert VERSION_STAGE_PREVIOUS == "ACSPrevious"
    assert versions == [KMS_CURRENT_VALUE, KMS_PREVIOUS_VALUE]  # index 0 为 current
    assert len(sdk.requests) == 2
    assert [r.params["SecretName"] for r in sdk.requests] == [CREDENTIAL_NAME, CREDENTIAL_NAME]
    assert [r.params["VersionStage"] for r in sdk.requests] == ["ACSCurrent", "ACSPrevious"]


def test_client_is_built_with_sts_security_token():
    """客户端用 STS 临时凭证构造：SecurityToken 经 StsTokenCredential 传入，且不传 ak/secret。"""
    sdk = _sdk()
    sts = FakeStsProvider()
    client = _client(sdk, sts=sts)

    client.fetch_versions(CREDENTIAL_NAME)

    assert sts.calls == 1
    assert len(sdk.credentials) == 1
    credential = sdk.credentials[0]
    assert credential.sts_access_key_id == FAKE_STS_AK
    assert credential.sts_access_key_secret == FAKE_STS_SK
    assert credential.sts_token == FAKE_STS_TOKEN

    assert len(sdk.client_builds) == 1
    built = sdk.client_builds[0]
    assert built["args"] == ()
    assert "ak" not in built["kwargs"] and "secret" not in built["kwargs"]
    assert built["kwargs"]["credential"] is credential
    assert built["kwargs"]["region_id"] == "cn-hangzhou"


def test_endpoint_is_applied_to_every_request():
    """endpoint 来自 KMS_ENDPOINT，并设在每一个请求对象上（AcsClient 没有 set_endpoint）。"""
    sdk = _sdk()
    client = _client(sdk)

    client.fetch_versions(CREDENTIAL_NAME)

    assert [r.endpoint for r in sdk.requests] == [ENDPOINT, ENDPOINT]


def test_endpoint_is_read_from_environment(monkeypatch):
    """不显式传 endpoint 时从环境变量 KMS_ENDPOINT 读取。"""
    monkeypatch.setenv("KMS_ENDPOINT", ENDPOINT)
    sdk = _sdk()
    client = KmsCredentialClient(sts_provider=FakeStsProvider(), sdk=sdk)

    client.fetch_versions(CREDENTIAL_NAME)

    assert [r.endpoint for r in sdk.requests] == [ENDPOINT, ENDPOINT]


# ---- 失败路径 -----------------------------------------------------------


def test_missing_endpoint_raises_without_any_call(monkeypatch):
    """endpoint 缺失：抛 KmsClientError，且一个请求都不发。"""
    monkeypatch.delenv("KMS_ENDPOINT", raising=False)
    sdk = _sdk()
    client = KmsCredentialClient(sts_provider=FakeStsProvider(), sdk=sdk)

    with pytest.raises(KmsClientError) as excinfo:
        client.fetch_versions(CREDENTIAL_NAME)

    assert "KMS_ENDPOINT" in str(excinfo.value)
    assert sdk.requests == []


def test_missing_sdk_raises(monkeypatch):
    """SDK 未安装：抛 KmsClientError，不发起任何网络调用。"""
    for name in (
        "aliyunsdkcore",
        "aliyunsdkcore.client",
        "aliyunsdkcore.auth.credentials",
        "aliyunsdkkms",
        "aliyunsdkkms.request.v20160120.GetSecretValueRequest",
    ):
        monkeypatch.setitem(sys.modules, name, None)
    client = KmsCredentialClient(endpoint=ENDPOINT, sts_provider=FakeStsProvider())

    with pytest.raises(KmsClientError) as excinfo:
        client.fetch_versions(CREDENTIAL_NAME)

    assert "SDK" in str(excinfo.value)
    assert CREDENTIAL_NAME not in str(excinfo.value)


def test_call_failure_raises_error_without_values():
    """调用抛错：只带凭据名、版本状态、异常类型与错误码，不含任何凭据值或 STS 凭证。"""
    sdk = _sdk(failing_stages={VERSION_STAGE_CURRENT})
    client = _client(sdk)

    with pytest.raises(KmsClientError) as excinfo:
        client.fetch_versions(CREDENTIAL_NAME)

    text = str(excinfo.value)
    assert CREDENTIAL_NAME in text
    assert "ACSCurrent" in text
    assert "FakeServerError" in text
    assert NOT_FOUND in text
    assert KMS_CURRENT_VALUE not in text
    assert FAKE_STS_TOKEN not in text and FAKE_STS_AK not in text and FAKE_STS_SK not in text
    assert [r.params["VersionStage"] for r in sdk.requests] == ["ACSCurrent"]  # current 失败后不再取 previous


def test_previous_missing_returns_current_only(caplog):
    """previous 版本不存在：只返回 current，并写一条不含值的告警日志。"""
    sdk = _sdk(failing_stages={VERSION_STAGE_PREVIOUS})
    client = _client(sdk)

    with caplog.at_level(logging.WARNING, logger="app.core.kms_client"):
        versions = client.fetch_versions(CREDENTIAL_NAME)

    assert versions == [KMS_CURRENT_VALUE]
    assert [r.params["VersionStage"] for r in sdk.requests] == ["ACSCurrent", "ACSPrevious"]
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert warnings, "previous 缺失时没有写告警日志"
    text = " ".join(r.getMessage() for r in warnings)
    assert CREDENTIAL_NAME in text
    assert KMS_CURRENT_VALUE not in text
    assert FAKE_STS_TOKEN not in text


def test_incomplete_sts_credentials_raise():
    """STS 凭证缺 SecurityToken：抛 KmsClientError，异常文本不含 AccessKey。"""
    sdk = _sdk()
    sts = FakeStsProvider({"AccessKeyId": FAKE_STS_AK, "AccessKeySecret": FAKE_STS_SK})
    client = _client(sdk, sts=sts)

    with pytest.raises(KmsClientError) as excinfo:
        client.fetch_versions(CREDENTIAL_NAME)

    text = str(excinfo.value)
    assert "SecurityToken" in text
    assert FAKE_STS_AK not in text and FAKE_STS_SK not in text
    assert sdk.requests == []
    assert sdk.client_builds == []


def test_env_access_key_is_rejected(monkeypatch):
    """两个环境变量都存在时拒绝：SDK 的 SignerFactory 会退回 AccessKeySigner 并丢掉 SecurityToken。"""
    for name in ("ALIYUN_ACCESS_KEY_ID", "ALIYUN_ACCESS_KEY_SECRET"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ALIYUN_ACCESS_KEY_ID", "env-ak-placeholder")
    monkeypatch.setenv("ALIYUN_ACCESS_KEY_SECRET", "env-sk-placeholder")
    sdk = _sdk()
    client = _client(sdk)

    with pytest.raises(KmsClientError) as excinfo:
        client.fetch_versions(CREDENTIAL_NAME)

    assert "ALIYUN_ACCESS_KEY_ID" in str(excinfo.value)
    assert sdk.client_builds == []
    assert sdk.requests == []


@pytest.mark.parametrize("only_var", ["ALIYUN_ACCESS_KEY_ID", "ALIYUN_ACCESS_KEY_SECRET"])
def test_single_env_access_key_still_uses_sts(monkeypatch, only_var):
    """只设其中一个环境变量：不报错，仍走 STS 路径（与 SDK 的 SignerFactory 行为对齐）。

    signer_factory.py:23-24 只在两个变量都非空时才退回 AccessKeySigner；只存在一个时 SDK 仍选
    StsTokenSigner、RPC 请求照常带 SecurityToken，所以封装不能在这里 fail-fast（否则会复现买家
    上一轮退回的「test/prod 下 get_secret 全部失败」）。
    """
    for name in ("ALIYUN_ACCESS_KEY_ID", "ALIYUN_ACCESS_KEY_SECRET"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(only_var, "env-ak-placeholder")
    sdk = _sdk()
    client = _client(sdk)

    versions = client.fetch_versions(CREDENTIAL_NAME)

    assert versions == [KMS_CURRENT_VALUE, KMS_PREVIOUS_VALUE]
    assert [r.params["VersionStage"] for r in sdk.requests] == ["ACSCurrent", "ACSPrevious"]
    assert len(sdk.credentials) == 1
    assert sdk.credentials[0].sts_token == FAKE_STS_TOKEN
    assert len(sdk.client_builds) == 1
    built = sdk.client_builds[0]
    assert built["args"] == ()
    assert "ak" not in built["kwargs"] and "secret" not in built["kwargs"]
    assert built["kwargs"]["credential"] is sdk.credentials[0]


def test_response_without_secret_data_raises():
    """响应缺 SecretData：抛 KmsClientError，不把响应体带进异常文本。"""
    body = json.dumps({"SecretName": CREDENTIAL_NAME, "RequestId": "req-fake"}).encode("utf-8")
    sdk = _sdk(raw_bodies={VERSION_STAGE_CURRENT: body})
    client = _client(sdk)

    with pytest.raises(KmsClientError) as excinfo:
        client.fetch_versions(CREDENTIAL_NAME)

    assert "SecretData" in str(excinfo.value)
    assert "req-fake" not in str(excinfo.value)


# ---- 与 SecretProvider 的对接（买家指出的回归：test/prod 下 get_secret 全部失败） ----


def _provider(kms, app_env="test") -> SecretProvider:
    env = {"APP_ENV": app_env, ENV_VAR: CREDENTIAL_NAME}
    if app_env == "prod":
        env["APP_REDIS_PASSWORD_SECRET"] = "msp/prod/redis-rw"
        env["APP_JWT_SECRET"] = "msp/prod/jwt-sign"
    return SecretProvider(
        env=env,
        kms_client=kms,
        clock=FakeClock(),
        metrics={"secrets_refresh_failures_total": Counter("secrets_refresh_failures_total")},
    )


def test_secret_provider_reads_versions_through_the_wrapper():
    """test 环境：get_secret / get_secret_versions 经真实封装取到 current 与 previous。"""
    sdk = _sdk()
    provider = _provider(_client(sdk))

    current = provider.get_secret(ENV_VAR)
    versions = provider.get_secret_versions(ENV_VAR)

    assert current.get_secret_value() == KMS_CURRENT_VALUE
    assert [v.get_secret_value() for v in versions] == [KMS_CURRENT_VALUE, KMS_PREVIOUS_VALUE]
    assert len(sdk.requests) == 2  # 一次 fetch_versions = current + previous，缓存命中不重复取
    assert [r.params["VersionStage"] for r in sdk.requests] == ["ACSCurrent", "ACSPrevious"]


def test_secret_provider_works_in_prod_env():
    """prod 环境：启动校验通过，get_secret 同样取到 current。"""
    sdk = _sdk()
    provider = _provider(_client(sdk), app_env="prod")

    provider.validate_startup()  # 不抛异常即通过
    assert provider.get_secret(ENV_VAR).get_secret_value() == KMS_CURRENT_VALUE
    assert [r.params["SecretName"] for r in sdk.requests] == [CREDENTIAL_NAME, CREDENTIAL_NAME]
