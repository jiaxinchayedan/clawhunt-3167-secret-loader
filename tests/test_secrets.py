"""SecretProvider 场景：缓存命中、过期刷新、刷新失败沿用旧值、prod 拒绝明文，
以及凭据命名规则、连续失败指标、prod 全量明文扫描。"""
from __future__ import annotations

import logging

import pytest
from conftest import CREDENTIAL_NAME, ENV_VAR, SENTINEL

from app.core.kms_client_mock import MockKmsClient
from app.core.secrets import (
    CREDENTIAL_NAME_RE,
    SecretPlaintextError,
    SecretProvider,
    SecretStr,
    is_credential_name,
)
from app.core.startup import run_startup_check


def _provider(env, kms, clock, metrics):
    return SecretProvider(env=env, kms_client=kms, clock=clock, metrics=metrics)


# ---- 订单四场景 -----------------------------------------------------------


def test_cache_hit(kms_mock, fake_clock, metrics):
    """同一凭据名两次 get_secret，KMS mock 调用计数为 1。"""
    provider = _provider({"APP_ENV": "test", ENV_VAR: CREDENTIAL_NAME}, kms_mock, fake_clock, metrics)

    first = provider.get_secret(ENV_VAR)
    second = provider.get_secret(ENV_VAR)

    assert kms_mock.call_count == 1
    assert first == second
    assert isinstance(first, SecretStr)
    # 版本列表同样走缓存：current + previous，且不产生新的凭据管家调用
    versions = provider.get_secret_versions(ENV_VAR)
    assert len(versions) == 2
    assert kms_mock.call_count == 1
    # 脱敏：repr/str 不得暴露值
    assert SENTINEL not in repr(first)
    assert SENTINEL not in str(first)


def test_ttl_expired_refresh(kms_mock, fake_clock, metrics):
    """时钟越过 300 秒后触发后台刷新，计数变为 2。"""
    provider = _provider({"APP_ENV": "test", ENV_VAR: CREDENTIAL_NAME}, kms_mock, fake_clock, metrics)

    provider.get_secret(ENV_VAR)
    assert kms_mock.call_count == 1

    fake_clock.advance(299)
    provider.get_secret(ENV_VAR)
    assert kms_mock.call_count == 1

    fake_clock.advance(2)  # 累计 301 秒 > TTL 300
    provider.get_secret(ENV_VAR)
    provider.wait_for_refreshes()

    assert kms_mock.call_count == 2


def test_refresh_failure_keeps_old_value(kms_mock, fake_clock, metrics, caplog):
    """mock 抛错后返回值仍等于旧 SecretStr，并写一条不含值的告警日志。"""
    provider = _provider({"APP_ENV": "test", ENV_VAR: CREDENTIAL_NAME}, kms_mock, fake_clock, metrics)

    old = provider.get_secret(ENV_VAR)
    kms_mock.fail = True
    fake_clock.advance(301)

    with caplog.at_level(logging.WARNING, logger="app.core.secrets"):
        new = provider.get_secret(ENV_VAR)
        provider.wait_for_refreshes()

    assert new == old
    assert new.get_secret_value() == SENTINEL
    assert kms_mock.call_count == 2
    # 告警日志必须存在，且只含凭据名/异常类型/连续失败次数，不含值
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert warnings, "刷新失败时没有写告警日志"
    text = " ".join(r.getMessage() for r in warnings)
    assert ENV_VAR in text
    assert "MockKmsClientError" in text
    assert "consecutive_failures=1" in text
    assert SENTINEL not in text


def test_prod_rejects_plaintext(fake_clock, metrics):
    """APP_ENV=prod 且只给明文环境变量：抛 SecretPlaintextError，启动钩子 SystemExit。"""
    env = {"APP_ENV": "prod", "APP_DB_PASSWORD": SENTINEL}
    provider = _provider(env, MockKmsClient(), fake_clock, metrics)

    with pytest.raises(SecretPlaintextError) as excinfo:
        provider.get_secret("APP_DB_PASSWORD")
    assert "APP_DB_PASSWORD" in str(excinfo.value)
    assert SENTINEL not in str(excinfo.value)

    with pytest.raises(SystemExit) as sysexit:
        run_startup_check(provider)
    assert "APP_DB_PASSWORD" in str(sysexit.value)
    assert SENTINEL not in str(sysexit.value)


# ---- 凭据命名规则（与 README 一致） ---------------------------------------


@pytest.mark.parametrize(
    "name,expected",
    [
        ("msp/prod/db-app-rw", True),  # 规范示例
        ("msp/dev/redis-rw.main", True),  # 段内允许 _ 与 .
        ("MSP/PROD/DB-APP-RW", False),  # 必须全小写
        ("msp/production/db-app-rw", False),  # {env} 只能是 dev/ci/test/prod
        ("msp/staging/db-app-rw", False),
        ("msp/prod/dbapp", False),  # 第三段必须含 -
        ("msp/prod//db-app-rw", False),
        ("/prod/db-app-rw", False),
    ],
)
def test_credential_name_rules(name, expected):
    """命名规则与 README「凭据命名规则」逐条对齐。"""
    assert is_credential_name(name) is expected
    assert bool(CREDENTIAL_NAME_RE.match(name)) is expected


# ---- 连续失败 3 次递增指标 ------------------------------------------------


def test_refresh_failure_metric_increments_after_three_failures(kms_mock, fake_clock, metrics):
    """连续刷新失败：第 1、2 次不递增指标，第 3 次起每次递增。"""
    provider = _provider({"APP_ENV": "test", ENV_VAR: CREDENTIAL_NAME}, kms_mock, fake_clock, metrics)
    counter = metrics["secrets_refresh_failures_total"]

    provider.get_secret(ENV_VAR)
    assert counter.value == 0

    kms_mock.fail = True
    for expected_failures, expected_metric in ((1, 0), (2, 0), (3, 1), (4, 2)):
        fake_clock.advance(301)
        provider.get_secret(ENV_VAR)
        provider.wait_for_refreshes()
        assert provider._entries[ENV_VAR].consecutive_failures == expected_failures
        assert counter.value == expected_metric

    # 刷新成功后连续失败计数归零，指标不再递增
    kms_mock.fail = False
    fake_clock.advance(301)
    provider.get_secret(ENV_VAR)
    provider.wait_for_refreshes()
    assert provider._entries[ENV_VAR].consecutive_failures == 0
    assert counter.value == 2


# ---- prod 启动期明文检测覆盖非白名单变量 ----------------------------------


def _prod_env(**extra):
    env = {
        "APP_ENV": "prod",
        "APP_DB_PASSWORD_SECRET": CREDENTIAL_NAME,
        "APP_REDIS_PASSWORD_SECRET": "msp/prod/redis-rw",
        "APP_JWT_SECRET": "msp/prod/jwt-sign",
    }
    env.update(extra)
    return env


def test_prod_rejects_plaintext_in_unlisted_variable(fake_clock, metrics):
    """非白名单变量名里出现明文值，prod 启动同样失败。"""
    provider = _provider(_prod_env(APP_PARTNER_API_TOKEN=SENTINEL), MockKmsClient(), fake_clock, metrics)

    with pytest.raises(SystemExit) as sysexit:
        run_startup_check(provider)
    assert "APP_PARTNER_API_TOKEN" in str(sysexit.value)
    assert SENTINEL not in str(sysexit.value)


@pytest.mark.parametrize("var", ["APP_WEBHOOK_SECRET", "APP_SSO_TOKEN", "APP_SIGNING_KEY", "APP_DB_CREDENTIAL"])
def test_prod_scan_covers_credential_like_names(var, fake_clock, metrics):
    """变量名含 SECRET / TOKEN / KEY / CREDENTIAL 都会被扫描。"""
    provider = _provider(_prod_env(**{var: "plain-" + SENTINEL}), MockKmsClient(), fake_clock, metrics)

    with pytest.raises(SystemExit) as sysexit:
        run_startup_check(provider)
    assert var in str(sysexit.value)
    assert SENTINEL not in str(sysexit.value)


def test_prod_scan_accepts_credential_names_and_ignores_other_vars(fake_clock, metrics):
    """合法凭据名不报错；名字不含关键字的普通变量不参与扫描（避免误判）。"""
    env = _prod_env(
        APP_PARTNER_API_TOKEN="msp/prod/partner-api-rw",
        APP_LOG_LEVEL="debug",
        APP_SITE_NAME="demo-site",
        KMS_ENDPOINT="https://kms.example.internal",
    )
    provider = _provider(env, MockKmsClient(), fake_clock, metrics)

    run_startup_check(provider)  # 不抛异常即通过


def test_prod_scan_exclusion_list(fake_clock, metrics):
    """豁免名单里的变量不参与明文扫描（名字像凭据但实际是路径/开关）。"""
    env = _prod_env(
        APP_LEGACY_TOKEN_FILE="/etc/app/token",
        SECRETS_PLAINTEXT_SCAN_EXCLUDE="APP_LEGACY_TOKEN_FILE",
    )
    provider = _provider(env, MockKmsClient(), fake_clock, metrics)

    run_startup_check(provider)


# ---- 误判规避：名字含 KEY/TOKEN/CREDENTIAL 但值是配置，prod 不应启动失败 --------


@pytest.mark.parametrize(
    "var,value",
    [
        ("APP_CACHE_KEY_PREFIX", "app:"),
        ("APP_SORT_KEY_FIELD", "created_at"),
        ("APP_TOKEN_TTL_SECONDS", "3600"),
        ("APP_PRIMARY_KEY_NAME", "id"),
        ("APP_KEY_ROTATION_DAYS", "30"),
        ("APP_CREDENTIAL_PATH", "/etc/creds"),
    ],
)
def test_prod_scan_does_not_flag_config_variables(var, value, fake_clock, metrics):
    """变量名含关键字但描述的是配置属性（末段 _PREFIX/_FIELD/_TTL_SECONDS/_NAME/_DAYS/_PATH）
    或值是纯数字/文件路径，prod 启动不失败。"""
    provider = _provider(_prod_env(**{var: value}), MockKmsClient(), fake_clock, metrics)

    run_startup_check(provider)  # 不抛异常即通过


# ---- 漏报补齐：常见口令变量名与内联口令连接串，prod 必须启动失败 ---------------


@pytest.mark.parametrize(
    "var,value",
    [
        ("APP_DB_PWD", "hunter2"),
        ("APP_DB_PASS", "hunter2"),
        ("APP_DATABASE_URL", "postgresql://a:***@h/db"),
        ("APP_REDIS_AUTH", "pw"),
        ("APP_JWT_SIGN", "plainjwt"),
        ("APP_DSN", "redis://:pw@h:6379/0"),
    ],
)
def test_prod_scan_catches_plaintext_in_common_password_variables(var, value, fake_clock, metrics):
    """PWD / PASS / AUTH / SIGN / DSN 变量名，以及含内联口令的连接串（与变量名无关），
    prod 启动必须失败；异常文本只含变量名，不含值。"""
    provider = _provider(_prod_env(**{var: value}), MockKmsClient(), fake_clock, metrics)

    with pytest.raises(SystemExit) as sysexit:
        run_startup_check(provider)
    assert var in str(sysexit.value)
    assert value not in str(sysexit.value)


@pytest.mark.parametrize(
    "value",
    [
        "https://kms.example.internal",  # 无口令、无端口
        "https://kms.example.internal:8443/v1",  # 端口不是口令
        "https://user@kms.example.internal",  # 只有用户名
    ],
)
def test_prod_scan_accepts_urls_without_inline_password(value, fake_clock, metrics):
    """不含内联口令的 URL 不判为明文（内联口令检测的边界）。"""
    provider = _provider(_prod_env(APP_KMS_ENDPOINT=value), MockKmsClient(), fake_clock, metrics)

    run_startup_check(provider)
