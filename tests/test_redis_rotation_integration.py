"""真实 Redis 轮换验证（需要可访问的 Redis 7.x，默认跳过）。

启用方式（环境变量）：
  CLAWHUNT_REDIS_TEST_HOST / CLAWHUNT_REDIS_TEST_PORT   必填，缺任一则跳过
  CLAWHUNT_REDIS_TEST_ADMIN_PASSWORD                    可选，Redis 设了 requirepass 时填
  CLAWHUNT_REDIS_TEST_USER                              可选，默认 clawhunt3167verify
  CLAWHUNT_REDIS_TEST_DB                                可选，默认 0（与其它用途隔离时指定库号）

用例会用一个临时 ACL 用户验证「轮换后新连接用新值、旧连接不受影响」，结束时删除该用户；
不修改 Redis 配置，不触碰默认用户。口令在进程内随机生成，不写日志、不落盘。
"""
from __future__ import annotations

import os
import secrets as _secrets

import pytest
from conftest import FakeClock, register_credential_value

from app.core.kms_client_mock import MockKmsClient
from app.core.pool_credentials import redis_credential_provider
from app.core.secrets import Counter, SecretProvider

HOST = os.environ.get("CLAWHUNT_REDIS_TEST_HOST")
PORT = int(os.environ.get("CLAWHUNT_REDIS_TEST_PORT") or 0)
ADMIN_PASSWORD = os.environ.get("CLAWHUNT_REDIS_TEST_ADMIN_PASSWORD") or None
USER = os.environ.get("CLAWHUNT_REDIS_TEST_USER") or "clawhunt3167verify"
DB = int(os.environ.get("CLAWHUNT_REDIS_TEST_DB") or 0)
REDIS_ENV_VAR = "APP_REDIS_PASSWORD_SECRET"
REDIS_CREDENTIAL_NAME = "msp/prod/redis-rw"

pytestmark = pytest.mark.skipif(
    not HOST or not PORT, reason="未设置 CLAWHUNT_REDIS_TEST_HOST/PORT，跳过真实 Redis 轮换验证"
)


def _acl_set_password(admin, user: str, password: str) -> None:
    admin.execute_command("ACL", "SETUSER", user, "reset", "on", f">{password}", "~*", "+@all")


def test_real_redis_rotation():
    redis = pytest.importorskip("redis")
    from redis.exceptions import AuthenticationError

    admin = redis.Redis(host=HOST, port=PORT, db=DB, password=ADMIN_PASSWORD, decode_responses=True)
    pw_v1 = "v1-" + _secrets.token_urlsafe(24)
    pw_v2 = "v2-" + _secrets.token_urlsafe(24)
    # 随机口令同样要进泄漏扫描集合（会话级扫描在全部用例之后执行）
    register_credential_value(pw_v1)
    register_credential_value(pw_v2)
    clock = FakeClock()
    metrics = {"secrets_refresh_failures_total": Counter("secrets_refresh_failures_total")}
    kms = MockKmsClient({REDIS_CREDENTIAL_NAME: [pw_v1]})
    provider = SecretProvider(
        env={"APP_ENV": "test", REDIS_ENV_VAR: REDIS_CREDENTIAL_NAME},
        kms_client=kms,
        clock=clock,
        metrics=metrics,
    )

    client_old = None
    try:
        admin.execute_command("PING")
        _acl_set_password(admin, USER, pw_v1)

        # 1. 轮换前：新连接用 v1 认证成功
        client_old = redis.Redis(
            host=HOST,
            port=PORT,
            db=DB,
            credential_provider=redis_credential_provider(provider, REDIS_ENV_VAR, username=USER),
            decode_responses=True,
        )
        assert client_old.ping() is True

        # 2. 轮换：凭据管家换版本 + Redis 侧换口令
        kms.set_secret(REDIS_CREDENTIAL_NAME, [pw_v2])
        _acl_set_password(admin, USER, pw_v2)

        # 3. 旧口令的新连接必须失败
        with pytest.raises(AuthenticationError):
            redis.Redis(host=HOST, port=PORT, db=DB, username=USER, password=pw_v1, decode_responses=True).ping()

        # 4. 通过 credential_provider 新建的连接用新值，认证成功
        client_new = redis.Redis(
            host=HOST,
            port=PORT,
            db=DB,
            credential_provider=redis_credential_provider(provider, REDIS_ENV_VAR, username=USER),
            decode_responses=True,
        )
        assert client_new.ping() is True
        client_new.close()

        # 5. 轮换前已建立的连接不受影响
        assert client_old.ping() is True
        print("redis rotation verified: new-connection=OK old-password=REJECTED existing-connection=OK")
    finally:
        try:
            admin.execute_command("ACL", "DELUSER", USER)
        finally:
            if client_old is not None:
                client_old.close()
            admin.close()
