"""测试夹具：假时钟、mock 凭据客户端、日志/异常文本聚合器（泄漏扫描用）。"""
from __future__ import annotations

import logging
import traceback

import pytest

from app.core.kms_client_mock import MockKmsClient
from app.core.secrets import Counter

# 固定哨兵值：泄漏扫描在全部日志与异常文本中搜索它，命中必须为 0
SENTINEL = "TEST_PW_SENTINEL"
CREDENTIAL_NAME = "msp/prod/db-app-rw"
ENV_VAR = "APP_DB_PASSWORD_SECRET"

# ---- 泄漏扫描的凭据值集合 -------------------------------------------------
# 验收 3 的字面要求是「全部测试的日志与异常文本中搜索不到测试凭据值」，因此这里
# 登记的是**测试实际用到的全部虚构凭据值**，而不只是 SENTINEL 一个哨兵。
# 新增虚构凭据值时必须同步登记到这里，否则 tests/test_no_leak.py 的覆盖面用例会失败。
# 运行时才知道的值（例如真实 Redis 轮换用例里随机生成的口令）用
# register_credential_value() 动态登记，count_leaks() 读的是同一份实时集合。
PREV_SENTINEL = "prev-" + SENTINEL          # conftest 的 kms_mock 版本列表
PLAIN_SENTINEL = "plain-" + SENTINEL        # test_secrets.py 的 prod 扫描用例
DB_PW_V1 = "db-pw-v1"                       # test_pool_rotation.py 数据库口令
DB_PW_V2 = "db-pw-v2"
REDIS_PW_V1 = "redis-pw-v1"                 # test_pool_rotation.py Redis 口令
REDIS_PW_V2 = "redis-pw-v2"
REDIS_USERNAME = "app-user"                 # test_pool_rotation.py 带用户名的 AUTH
# test_secrets.py::test_prod_scan_catches_plaintext_in_common_password_variables
PLAINTEXT_SAMPLES = (
    "hunter2",
    "postgresql://a:pw@h/db",
    "pw",
    "plainjwt",
    "redis://:pw@h:6379/0",
)
# test_kms_client.py 注入假 SDK 时用的假凭据值与假 STS 凭证（字面量与该模块保持一致，
# 便于覆盖面用例从源码静态提取后比对）
KMS_CURRENT_VALUE = "kms-current-value-3167"
KMS_PREVIOUS_VALUE = "kms-previous-value-3167"
FAKE_STS_AK = "sts-ak-3167-fake"
FAKE_STS_SK = "sts-sk-3167-fake"
FAKE_STS_TOKEN = "sts-security-token-3167-fake"

TEST_CREDENTIAL_VALUES: list[str] = [
    SENTINEL,
    PREV_SENTINEL,
    PLAIN_SENTINEL,
    DB_PW_V1,
    DB_PW_V2,
    REDIS_PW_V1,
    REDIS_PW_V2,
    REDIS_USERNAME,
    *PLAINTEXT_SAMPLES,
    KMS_CURRENT_VALUE,
    KMS_PREVIOUS_VALUE,
    FAKE_STS_AK,
    FAKE_STS_SK,
    FAKE_STS_TOKEN,
]

# 运行时动态登记的凭据值（真实 Redis 轮换用例的随机口令等）
_DYNAMIC_CREDENTIAL_VALUES: list[str] = []


def register_credential_value(value: str) -> None:
    """登记一个运行时才确定的虚构凭据值，使其进入泄漏扫描集合。"""
    if isinstance(value, str) and value and value not in _DYNAMIC_CREDENTIAL_VALUES:
        _DYNAMIC_CREDENTIAL_VALUES.append(value)


def credential_values() -> list[str]:
    """当前泄漏扫描要搜索的全部凭据值（静态集合 + 运行时登记），去重且保序。"""
    seen: set[str] = set()
    out: list[str] = []
    for value in TEST_CREDENTIAL_VALUES + _DYNAMIC_CREDENTIAL_VALUES:
        if value and value not in seen:
            seen.add(value)
            out.append(value)
    return out


# 全量运行期间聚合的全部日志文本与异常文本
CAPTURED: list[str] = []


def record_exception_text(exc: BaseException, tb=None) -> None:
    """把一个异常的类型与文本（含 __cause__/__context__ 链）并入聚合文本。

    只取异常本身的文本与 repr，不取回溯源码行：源码行里可能出现的是变量名而不是
    值，取进来只会制造误报。异常文本与 repr 是凭据值真正会泄漏出来的地方。
    """
    seen = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        try:
            CAPTURED.append("".join(traceback.format_exception_only(type(current), current)))
        except Exception:  # pragma: no cover
            CAPTURED.append(repr(current))
        CAPTURED.append(f"repr={current!r}")
        current = current.__cause__ or current.__context__


def count_leaks(corpus, needles=None) -> dict[str, int]:
    """泄漏扫描器：逐个凭据值统计它在语料中出现的次数（被 tests/test_no_leak.py 直接调用）。

    默认扫描 credential_values() 里的**每一个**凭据值（静态集合 + 运行时登记），
    返回 {凭据值: 命中次数}，命中数按值分别统计，便于失败信息指明是哪个值泄漏了几次。
    传入 needles 可只扫描指定的值（自检用）。
    """
    values = credential_values() if needles is None else list(needles)
    return {value: sum(text.count(value) for text in corpus) for value in values}


class _CollectingHandler(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        try:
            CAPTURED.append(self.format(record))
        except Exception:  # pragma: no cover
            CAPTURED.append(str(record.getMessage()))


@pytest.fixture(scope="session", autouse=True)
def capture_logs_and_exceptions():
    handler = _CollectingHandler(level=logging.DEBUG)
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
    root = logging.getLogger()
    previous_level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        yield CAPTURED
    finally:
        root.removeHandler(handler)
        root.setLevel(previous_level)


# ---- 记录「通过用例」中被 pytest.raises 捕获的异常文本 --------------------
# pytest.raises 捕获到的异常不会进入 pytest_exception_interact（用例通过时没有
# 失败报告），因此这里包装 pytest.raises，把被捕获的异常文本并入聚合文本。
_ORIGINAL_RAISES = pytest.raises


class _RecordingRaises:
    """包装 RaisesContext：退出上下文时把被捕获的异常文本并入聚合文本。"""

    def __init__(self, ctx) -> None:
        self._ctx = ctx

    def __enter__(self):
        # 返回内层 __enter__ 的结果（ExceptionInfo），保持 with ... as excinfo 的语义
        return self._ctx.__enter__()

    def __exit__(self, exc_type, exc_value, exc_tb):
        if exc_value is not None:
            record_exception_text(exc_value, exc_tb)
        return self._ctx.__exit__(exc_type, exc_value, exc_tb)

    def __getattr__(self, item):
        return getattr(self._ctx, item)


def _recording_raises(expected_exception, *args, **kwargs):
    ctx = _ORIGINAL_RAISES(expected_exception, *args, **kwargs)
    if hasattr(ctx, "__enter__"):
        return _RecordingRaises(ctx)
    # 函数式用法 pytest.raises(E, func, *args)：已执行并返回 ExceptionInfo
    if getattr(ctx, "value", None) is not None:
        record_exception_text(ctx.value, getattr(ctx, "tb", None))
    return ctx


pytest.raises = _recording_raises  # type: ignore[assignment]


def pytest_exception_interact(node, call, report):
    """把失败用例的异常类型与文本并入聚合文本（通过用例的异常由 _RecordingRaises 记录）。"""
    if call.excinfo is not None:
        try:
            CAPTURED.append("".join(traceback.format_exception_only(call.excinfo.type, call.excinfo.value)))
        except Exception:  # pragma: no cover
            CAPTURED.append(repr(call.excinfo.value))


def pytest_collection_modifyitems(items):
    """让泄漏扫描用例在同一次全量运行的最后执行，覆盖前面所有测试产生的文本。"""
    late = [i for i in items if i.path.name == 'test_no_leak.py']
    rest = [i for i in items if i.path.name != 'test_no_leak.py']
    items[:] = rest + late


class FakeClock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def fake_clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def kms_mock() -> MockKmsClient:
    return MockKmsClient({CREDENTIAL_NAME: [SENTINEL, 'prev-' + SENTINEL]})


@pytest.fixture
def metrics() -> dict:
    return {"secrets_refresh_failures_total": Counter("secrets_refresh_failures_total")}
