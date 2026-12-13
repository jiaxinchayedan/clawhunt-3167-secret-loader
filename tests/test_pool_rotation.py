"""连接池轮换：数据库 do_connect 与 Redis credential_provider 在下一次建连时使用新值。"""
from __future__ import annotations

import pytest
from conftest import CREDENTIAL_NAME, ENV_VAR, FakeClock

from app.core.kms_client_mock import MockKmsClient
from app.core.pool_credentials import (
    RedisPasswordCredentialProvider,
    attach_db_password_rotation,
    redis_credential_provider,
)
from app.core.secrets import Counter, SecretProvider

REDIS_ENV_VAR = "APP_REDIS_PASSWORD_SECRET"
REDIS_CREDENTIAL_NAME = "msp/prod/redis-rw"


def _provider(kms, clock, metrics):
    env = {"APP_ENV": "test", ENV_VAR: CREDENTIAL_NAME, REDIS_ENV_VAR: REDIS_CREDENTIAL_NAME}
    return SecretProvider(env=env, kms_client=kms, clock=clock, metrics=metrics)


def test_db_do_connect_uses_new_password_on_next_connect(fake_clock, metrics):
    """SQLAlchemy do_connect：下一次新建物理连接时用新密码；已建连接不受影响。"""
    from sqlalchemy import create_engine, event

    kms = MockKmsClient({CREDENTIAL_NAME: ["db-pw-v1"]})
    provider = _provider(kms, fake_clock, metrics)
    engine = create_engine("sqlite://")
    listener = attach_db_password_rotation(engine, provider, ENV_VAR)

    assert event.contains(engine, "do_connect", listener)

    # 第一次建连：用 v1
    first_params: dict = {}
    assert listener(engine.dialect, None, [], first_params) is None
    assert first_params["password"] == "db-pw-v1"
    calls_after_first = kms.call_count

    # 轮换（凭据管家新增版本），期间没有任何新建连接 -> 不产生新的取数
    kms.set_secret(CREDENTIAL_NAME, ["db-pw-v2"])
    assert kms.call_count == calls_after_first

    # 下一次建连：用 v2，且绕过 TTL 缓存
    second_params: dict = {}
    listener(engine.dialect, None, [], second_params)
    assert second_params["password"] == "db-pw-v2"
    assert kms.call_count == calls_after_first + 1

    # 即使 TTL 未过期也重取（建连路径不走缓存）
    third_params: dict = {}
    listener(engine.dialect, None, [], third_params)
    assert third_params["password"] == "db-pw-v2"
    assert kms.call_count == calls_after_first + 2


def test_db_do_connect_keeps_old_value_when_refresh_fails(fake_clock, metrics):
    """建连重取失败时沿用缓存旧值，不让建连失败。"""
    from sqlalchemy import create_engine

    kms = MockKmsClient({CREDENTIAL_NAME: ["db-pw-v1"]})
    provider = _provider(kms, fake_clock, metrics)
    engine = create_engine("sqlite://")
    listener = attach_db_password_rotation(engine, provider, ENV_VAR)

    params: dict = {}
    listener(engine.dialect, None, [], params)
    assert params["password"] == "db-pw-v1"

    kms.fail = True
    params2: dict = {}
    listener(engine.dialect, None, [], params2)
    assert params2["password"] == "db-pw-v1"


def test_redis_credential_provider_returns_current_password(fake_clock, metrics):
    """Redis credential_provider：get_credentials() 每次建连求值，返回当前密码。"""
    redis = pytest.importorskip("redis")
    from redis.credentials import CredentialProvider

    kms = MockKmsClient({REDIS_CREDENTIAL_NAME: ["redis-pw-v1"]})
    provider = _provider(kms, fake_clock, metrics)
    creds = redis_credential_provider(provider, REDIS_ENV_VAR)

    assert isinstance(creds, CredentialProvider)
    assert isinstance(creds, RedisPasswordCredentialProvider)
    assert creds.get_credentials() == ("redis-pw-v1",)

    kms.set_secret(REDIS_CREDENTIAL_NAME, ["redis-pw-v2"])
    assert creds.get_credentials() == ("redis-pw-v2",)


def test_redis_credential_provider_with_username(fake_clock, metrics):
    """带用户名时返回 (username, password)，交给 redis-py 的 AUTH。"""
    pytest.importorskip("redis")
    kms = MockKmsClient({REDIS_CREDENTIAL_NAME: ["redis-pw-v1"]})
    provider = _provider(kms, fake_clock, metrics)
    creds = redis_credential_provider(provider, REDIS_ENV_VAR, username="app-user")

    assert creds.get_credentials() == ("app-user", "redis-pw-v1")


def test_redis_password_is_not_a_callable(fake_clock, metrics):
    """回归：不再把可调用对象当 password 传给 redis-py（那样不会被求值）。"""
    pytest.importorskip("redis")
    kms = MockKmsClient({REDIS_CREDENTIAL_NAME: ["redis-pw-v1"]})
    provider = _provider(kms, fake_clock, metrics)
    creds = redis_credential_provider(provider, REDIS_ENV_VAR)

    password = creds.get_credentials()[0]
    assert isinstance(password, str)
    assert not callable(password)
