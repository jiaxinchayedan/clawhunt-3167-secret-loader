"""泄漏扫描：全部测试的日志与异常文本中搜不到测试用到的任何虚构凭据值。"""
from __future__ import annotations

import ast
import logging
import re
from pathlib import Path

import pytest
from conftest import (
    CREDENTIAL_NAME,
    ENV_VAR,
    PLAIN_SENTINEL,
    PREV_SENTINEL,
    SENTINEL,
    FakeClock,
    count_leaks,
    credential_values,
)

from app.core.kms_client_mock import MockKmsClient
from app.core.secrets import Counter, SecretPlaintextError, SecretProvider
from app.core.startup import run_startup_check


def test_no_credential_leak_in_logs_and_exceptions(capture_logs_and_exceptions, capsys):
    """同一次全量运行结束后扫描：测试用到的**每一个**虚构凭据值出现次数都必须为 0。

    语料包含：会话级日志 handler 聚合的全部日志、被 pytest.raises 捕获的异常文本
    （含通过用例）、失败用例的异常文本、本用例自行触发的路径与捕获到的标准输出。
    """
    # 本用例自身再触发一遍最容易泄漏的路径（刷新失败告警 + prod 明文异常）
    local = []
    handler = logging.Handler()
    handler.emit = lambda record: local.append(record.getMessage())
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        clock = FakeClock()
        metrics = {"secrets_refresh_failures_total": Counter("secrets_refresh_failures_total")}
        kms = MockKmsClient({CREDENTIAL_NAME: [SENTINEL]})
        provider = SecretProvider(
            env={"APP_ENV": "test", ENV_VAR: CREDENTIAL_NAME}, kms_client=kms, clock=clock, metrics=metrics
        )
        provider.get_secret(ENV_VAR)
        kms.fail = True
        clock.advance(301)
        provider.get_secret(ENV_VAR)
        provider.wait_for_refreshes()

        prod = SecretProvider(
            env={"APP_ENV": "prod", "APP_DB_PASSWORD": SENTINEL},
            kms_client=MockKmsClient(),
            clock=clock,
            metrics=metrics,
        )
        try:
            prod.get_secret("APP_DB_PASSWORD")
        except SecretPlaintextError as exc:
            local.append(str(exc))
        try:
            run_startup_check(prod)
        except SystemExit as exc:
            local.append(str(exc))
    finally:
        root.removeHandler(handler)

    captured = capsys.readouterr()
    corpus = list(capture_logs_and_exceptions) + local + [captured.out, captured.err]
    hits = count_leaks(corpus)

    leaked = {value: n for value, n in hits.items() if n}
    assert not leaked, "测试凭据值在日志/异常文本中出现：" + "；".join(
        f"{value!r} 命中 {n} 次" for value, n in sorted(leaked.items())
    )


def test_scanner_detects_sentinel_in_captured_exception_text():
    """扫描器自检：喂一段含哨兵值的异常文本，扫描必须命中。

    这段文本由 conftest.record_exception_text 的同一套逻辑生成，用来证明
    「通过用例里被 pytest.raises 捕获的异常文本」一旦带值就会让扫描失败。
    """
    import conftest

    original = conftest.CAPTURED
    conftest.CAPTURED = probe = []  # 临时换成本地语料，不污染会话级扫描语料
    try:
        with pytest.raises(RuntimeError):
            raise RuntimeError("凭据值泄漏：value=" + SENTINEL)
    finally:
        conftest.CAPTURED = original

    assert probe, "pytest.raises 捕获的异常文本没有进入扫描语料"
    hits = count_leaks(probe)
    assert hits[SENTINEL] > 0, "扫描器未能命中含哨兵值的异常文本"
    assert sum(hits.values()) > 0


# ---- 覆盖面：扫描集合必须覆盖测试里实际用到的全部虚构凭据值 ----------------

_CREDENTIAL_CONST_NAME_RE = re.compile(r"(^|_)(PASSWORD|PW|SENTINEL|TOKEN)$")
_PLAINTEXT_SAMPLE_TEST = "test_prod_scan_catches_plaintext_in_common_password_variables"


def _credential_values_used_in_tests() -> set[str]:
    """从 tests/ 下各测试模块源码里静态提取「实际被当作凭据值使用」的字符串字面量。

    提取规则（只取凭据值，不取凭据名、变量名与配置类取值）：
      R-A  传给 MockKmsClient(...) / .set_secret(...) 的字符串字面量（凭据管家里的值）；
      R-B  test_prod_scan_catches_plaintext_in_common_password_variables 参数化用例的 value 列；
      R-C  模块级常量名以 _PASSWORD / _PW / _SENTINEL / _TOKEN 结尾且值为字符串字面量。
    """
    used: set[str] = set()
    tests_dir = Path(__file__).resolve().parent
    for path in sorted(tests_dir.glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            # R-A
            if isinstance(node, ast.Call):
                func = node.func
                is_cred_call = (isinstance(func, ast.Name) and func.id == "MockKmsClient") or (
                    isinstance(func, ast.Attribute) and func.attr == "set_secret"
                )
                if is_cred_call:
                    for arg in list(node.args) + [kw.value for kw in node.keywords]:
                        for sub in ast.walk(arg):
                            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                                used.add(sub.value)
            # R-B
            if isinstance(node, ast.FunctionDef) and node.name == _PLAINTEXT_SAMPLE_TEST:
                for deco in node.decorator_list:
                    if not isinstance(deco, ast.Call):
                        continue
                    for arg in deco.args:
                        if not isinstance(arg, (ast.List, ast.Tuple)):
                            continue
                        for item in arg.elts:
                            if isinstance(item, ast.Tuple) and len(item.elts) >= 2:
                                value_node = item.elts[1]
                                if isinstance(value_node, ast.Constant) and isinstance(value_node.value, str):
                                    used.add(value_node.value)
            # R-C
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    name = target.id if isinstance(target, ast.Name) else None
                    if (
                        name
                        and _CREDENTIAL_CONST_NAME_RE.search(name)
                        and isinstance(node.value, ast.Constant)
                        and isinstance(node.value.value, str)
                    ):
                        used.add(node.value.value)
    return used


def test_scan_set_covers_all_credential_values_used_in_tests():
    """回归：泄漏扫描集合必须包含测试里实际用到的全部虚构凭据值，缺一个就失败。

    避免以后新增虚构凭据值（比如新的 db-pw-v3）却忘了登记进 conftest.TEST_CREDENTIAL_VALUES，
    导致验收 3「日志与异常文本中搜索不到测试凭据值」出现漏扫。
    """
    registered = set(credential_values())
    used = _credential_values_used_in_tests()

    assert used, "静态提取没有拿到任何凭据值，覆盖面用例自身失效"
    missing = sorted(used - registered)
    assert not missing, "以下测试用到的虚构凭据值没有登记进泄漏扫描集合：" + ", ".join(repr(v) for v in missing)

    # 派生值（源码里是表达式而非字面量，静态提取拿不到）必须同样在集合内
    for derived in (SENTINEL, PREV_SENTINEL, PLAIN_SENTINEL):
        assert derived in registered, f"派生凭据值 {derived!r} 不在泄漏扫描集合内"


def test_scanner_covers_dynamically_registered_values():
    """运行时登记的凭据值（真实 Redis 轮换用例的随机口令）同样必须被扫描。"""
    import conftest

    probe_value = "dynamic-probe-" + SENTINEL
    original = conftest._DYNAMIC_CREDENTIAL_VALUES
    conftest._DYNAMIC_CREDENTIAL_VALUES = [probe_value]
    try:
        assert probe_value in conftest.credential_values()
        hits = count_leaks(["rotated value=" + probe_value])
        assert hits[probe_value] == 1, "运行时登记的凭据值没有被扫描"
    finally:
        conftest._DYNAMIC_CREDENTIAL_VALUES = original
    assert probe_value not in credential_values(), "自检污染了会话级扫描集合"
