"""密钥加载器：环境变量与 KMS 凭据管家双来源 + 进程内缓存刷新。

读取规则（按 APP_ENV 分流）：
  dev / ci   环境变量可直接放明文假值；
  test / prod 环境变量只能放凭据名（{prefix}/{env}/{system}-{role}），值从 KMS 凭据管家读取；
              prod 下检测到明文值 -> 启动失败。

硬性约束：凭据值不写入文件、日志、异常信息或接口响应；任何位置不保存 AccessKey。
"""
from __future__ import annotations

import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Mapping, Optional

logger = logging.getLogger("app.core.secrets")

DEFAULT_TTL_SECONDS = 300
REFRESH_FAILURE_THRESHOLD = 3

PLAINTEXT_ENVS = frozenset({"dev", "ci"})
KMS_ENVS = frozenset({"test", "prod"})

# {prefix}/{env}/{system}-{role}，例：{prefix}/prod/db-app-rw
# 规则（与 README「凭据命名规则」完全一致）：
#   * 全部小写；
#   * 每一段都只允许小写字母、数字与 - _ . ，且必须以字母或数字开头；
#   * {env} 段只能是 dev / ci / test / prod；
#   * 第三段必须含至少一个 - （即 {system}-{role}）。
_SEGMENT = r"[a-z0-9][a-z0-9_.-]*"
CREDENTIAL_NAME_RE = re.compile(
    r"\A" + _SEGMENT + r"/(?:dev|ci|test|prod)/" + _SEGMENT + r"-" + _SEGMENT + r"\Z"
)

# prod 启动期明文检测的变量名关键字：变量名里含任意一个即视为「看起来是凭据」。
# 关键字集合在原有 7 个基础上补 PWD / PASS / AUTH / SIGN / DSN（常见口令与连接串变量名）。
CREDENTIAL_ENV_NAME_RE = re.compile(
    r"(PASSWORD|PASSWD|PASSPHRASE|SECRET|TOKEN|KEY|CREDENTIAL|PWD|PASS|AUTH|SIGN|DSN)"
)

# 变量名末段是「配置属性」而非凭据本身的，不参与明文扫描（误判规避，见 README）。
# 例：APP_CACHE_KEY_PREFIX、APP_SORT_KEY_FIELD、APP_TOKEN_TTL_SECONDS、
#     APP_PRIMARY_KEY_NAME、APP_KEY_ROTATION_DAYS、APP_CREDENTIAL_PATH。
CONFIG_ATTRIBUTE_SUFFIX_RE = re.compile(
    r"_(?:PREFIX|SUFFIX|FIELD|FIELDS|NAME|NAMES|PATH|PATHS|FILE|FILES|DIR|TTL|TTL_SECONDS"
    r"|SECONDS|MINUTES|HOURS|DAYS|MS|SIZE|COUNT|MAX|MIN|LIMIT|TIMEOUT|INTERVAL"
    r"|ENABLED|VERSION|ALGORITHM|HEADER|HEADERS|TYPE|FORMAT|LENGTH|EXPIRY)\Z"
)

# 含内联口令的连接串：scheme://[user]:password@host —— 与变量名无关，一律判为明文。
# 覆盖 DATABASE_URL / DSN 等所有命名；user 可为空（redis://:pw@host）。
# 不匹配无口令的 URL（https://host:8080/path、https://user@host）。
INLINE_PASSWORD_URL_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9+.\-]*://[^/:@]*:[^@/]+@")

# 值本身明显是配置而不是凭据：纯数字（TTL/天数/大小）与文件路径。
_PURE_NUMBER_RE = re.compile(r"\A[0-9]+\Z")
_PATH_VALUE_RE = re.compile(r"\A(?:/|\./|\.\./|~/|[A-Za-z]:[\\/])")

# 名字含关键字但本身不是凭据的变量（内置豁免），以及用户可配置的豁免变量
NON_CREDENTIAL_ENV_VARS = frozenset({"SECRETS_PLAINTEXT_SCAN_EXCLUDE"})
PLAINTEXT_SCAN_EXCLUDE_ENV = "SECRETS_PLAINTEXT_SCAN_EXCLUDE"


def is_credential_name(value: str) -> bool:
    """判断字符串是否是合法凭据名（{prefix}/{env}/{system}-{role}）。"""
    return bool(value) and CREDENTIAL_NAME_RE.match(value) is not None


def is_credential_like_env_name(var: str) -> bool:
    """变量名是否「看起来是凭据」：含关键字，且末段不是配置属性。

    末段是配置属性（_PREFIX / _FIELD / _NAME / _PATH / _TTL_SECONDS / _DAYS ...）
    的变量描述的是凭据的配置而不是凭据本身，不参与扫描。
    """
    if not CREDENTIAL_ENV_NAME_RE.search(var):
        return False
    return CONFIG_ATTRIBUTE_SUFFIX_RE.search(var) is None


def value_looks_like_config(value: str) -> bool:
    """值本身明显不是凭据：纯数字或文件路径。"""
    return bool(_PURE_NUMBER_RE.match(value)) or _PATH_VALUE_RE.match(value) is not None


def has_inline_password(value: str) -> bool:
    """值是否是含内联口令的连接串（scheme://[user]:password@host）。"""
    return INLINE_PASSWORD_URL_RE.search(value) is not None

# 必须以凭据名形式提供的环境变量
KNOWN_SECRET_ENV_VARS = (
    "APP_DB_PASSWORD_SECRET",
    "APP_REDIS_PASSWORD_SECRET",
    "APP_JWT_SECRET",
)

# 仍然以明文变量名存在的历史写法 -> 对应的凭据名变量
PLAINTEXT_ALIASES = {
    "APP_DB_PASSWORD": "APP_DB_PASSWORD_SECRET",
    "APP_REDIS_PASSWORD": "APP_REDIS_PASSWORD_SECRET",
    "APP_JWT_SIGNING_KEY": "APP_JWT_SECRET",
}


class SecretError(Exception):
    """密钥相关异常基类。异常文本只允许出现凭据名，不允许出现值。"""

    def __init__(self, name: str, reason: str) -> None:
        self.name = name
        self.reason = reason
        super().__init__(f"secret '{name}': {reason}")


class SecretNotFoundError(SecretError):
    def __init__(self, name: str) -> None:
        super().__init__(name, "未找到（环境变量缺失或凭据管家无此凭据名）")


class SecretPlaintextError(SecretError):
    def __init__(self, name: str) -> None:
        super().__init__(
            name,
            "检测到明文凭据值，该环境只允许凭据名 {prefix}/{env}/{system}-{role}",
        )


class Counter:
    """极简指标计数器（对接点见 README，可替换为 Prometheus 客户端）。"""

    def __init__(self, name: str) -> None:
        self.name = name
        self._value = 0
        self._lock = threading.Lock()

    def inc(self, amount: int = 1) -> None:
        with self._lock:
            self._value += amount

    @property
    def value(self) -> int:
        with self._lock:
            return self._value


METRICS: Dict[str, Counter] = {"secrets_refresh_failures_total": Counter("secrets_refresh_failures_total")}


class SecretStr:
    """凭据值包装：__repr__/__str__ 一律脱敏，避免值进入日志与异常文本。"""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def get_secret_value(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "SecretStr('**********')"

    def __str__(self) -> str:
        return "**********"

    def __eq__(self, other: object) -> bool:
        if isinstance(other, SecretStr):
            return self._value == other._value
        return NotImplemented

    def __hash__(self) -> int:
        return hash(self._value)

    def __bool__(self) -> bool:
        return bool(self._value)


@dataclass
class _Entry:
    current: SecretStr
    versions: List[SecretStr]
    fetched_at: float
    consecutive_failures: int = 0


class SecretProvider:
    """密钥提供者：环境变量 / KMS 凭据管家双来源 + TTL 缓存 + 后台刷新。"""

    def __init__(
        self,
        env: Optional[Mapping[str, str]] = None,
        kms_client=None,
        clock: Optional[Callable[[], float]] = None,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        metrics: Optional[Dict[str, Counter]] = None,
    ) -> None:
        self._env: Mapping[str, str] = os.environ if env is None else env
        self._kms = kms_client
        self._clock = clock or time.monotonic
        self._ttl = ttl_seconds
        self._metrics = METRICS if metrics is None else metrics
        self._entries: Dict[str, _Entry] = {}
        self._lock = threading.RLock()
        self._threads: List[threading.Thread] = []
        self._refreshing: set = set()

    # ---- 环境判定 -------------------------------------------------------
    @property
    def app_env(self) -> str:
        return (self._env.get("APP_ENV") or "dev").strip().lower()

    @property
    def uses_kms(self) -> bool:
        return self.app_env in KMS_ENVS

    # ---- 对外接口 -------------------------------------------------------
    def get_secret(self, name: str) -> SecretStr:
        """返回当前版本凭据值（SecretStr）。缓存过期时触发后台刷新并立即返回旧值。"""
        with self._lock:
            entry = self._entries.get(name)
            if entry is None:
                current, versions = self._fetch(name)
                entry = _Entry(current=current, versions=versions, fetched_at=self._clock())
                self._entries[name] = entry
                return entry.current
            expired = (self._clock() - entry.fetched_at) >= self._ttl
        if expired:
            self._start_background_refresh(name)
        with self._lock:
            return self._entries[name].current

    def get_secret_versions(self, name: str) -> List[SecretStr]:
        """返回全部版本，index 0 为 current，其后为 previous（供 JWT 验签过渡）。"""
        with self._lock:
            entry = self._entries.get(name)
            if entry is None:
                current, versions = self._fetch(name)
                entry = _Entry(current=current, versions=versions, fetched_at=self._clock())
                self._entries[name] = entry
                return list(entry.versions)
            expired = (self._clock() - entry.fetched_at) >= self._ttl
            versions = list(entry.versions)
        if expired:
            self._start_background_refresh(name)
        return versions

    def get_connect_secret(self, name: str) -> str:
        """连接池建连时调用：绕过 TTL 缓存重取最新值；失败则沿用缓存旧值并告警。"""
        try:
            current, versions = self._fetch(name)
        except Exception as exc:
            with self._lock:
                entry = self._entries.get(name)
                cached = entry.current if entry is not None else None
                if entry is not None:
                    entry.consecutive_failures += 1
                    failures = entry.consecutive_failures
                else:
                    failures = 0
            logger.warning(
                "建连时重取凭据失败，沿用缓存旧值：name=%s error_type=%s consecutive_failures=%d",
                name,
                type(exc).__name__,
                failures,
            )
            if failures >= REFRESH_FAILURE_THRESHOLD:
                self._metric().inc()
            if cached is None:
                raise
            return cached.get_secret_value()
        with self._lock:
            self._entries[name] = _Entry(current=current, versions=versions, fetched_at=self._clock())
        return current.get_secret_value()

    def validate_startup(self) -> None:
        """启动钩子：prod/test 下出现明文凭据值即抛 SecretPlaintextError。

        prod 额外做全量扫描（规则见 _scan_plaintext_credentials 与 README
        「prod 启动期明文检测范围」）：含内联口令的连接串、变量名像凭据且值不是
        凭据名的，一律判为明文并启动失败；豁免名单见 SECRETS_PLAINTEXT_SCAN_EXCLUDE
        （逗号分隔的变量名）。
        """
        if not self.uses_kms:
            return
        for alias in PLAINTEXT_ALIASES:
            if self._env.get(alias):
                raise SecretPlaintextError(alias)
        for var in KNOWN_SECRET_ENV_VARS:
            raw = self._env.get(var)
            if not raw:
                if self.app_env == "prod":
                    raise SecretNotFoundError(var)
                continue
            if not is_credential_name(raw):
                raise SecretPlaintextError(var)
        if self.app_env == "prod":
            self._scan_plaintext_credentials()

    def _scan_exclusions(self) -> frozenset:
        raw = self._env.get(PLAINTEXT_SCAN_EXCLUDE_ENV) or ""
        extra = {item.strip() for item in raw.split(",") if item.strip()}
        return frozenset(NON_CREDENTIAL_ENV_VARS | extra)

    def _scan_plaintext_credentials(self) -> None:
        """prod 全量明文扫描，命中任一条规则即启动失败。

        R1 内联口令连接串：值形如 scheme://[user]:password@host —— 与变量名无关。
        R2 变量名像凭据（is_credential_like_env_name）且值不是合法凭据名。

        不检出：空值、合法凭据名、值为纯数字或文件路径、变量名末段是配置属性、
        豁免名单（SECRETS_PLAINTEXT_SCAN_EXCLUDE）里的变量。
        """
        excluded = self._scan_exclusions()
        for var in sorted(self._env):
            if var in excluded or var in KNOWN_SECRET_ENV_VARS or var in PLAINTEXT_ALIASES:
                continue
            raw = self._env.get(var)
            if not raw:
                continue
            if has_inline_password(raw):
                raise SecretPlaintextError(var)
            if not is_credential_like_env_name(var):
                continue
            if is_credential_name(raw):
                continue
            if value_looks_like_config(raw):
                continue
            raise SecretPlaintextError(var)

    def wait_for_refreshes(self, timeout: float = 5.0) -> None:
        """等待后台刷新线程结束（测试与优雅停机使用）。"""
        with self._lock:
            threads = list(self._threads)
        for t in threads:
            t.join(timeout)

    # ---- 内部实现 -------------------------------------------------------
    def _metric(self) -> Counter:
        return self._metrics["secrets_refresh_failures_total"]

    def _fetch(self, name: str):
        raw = self._env.get(name)
        if raw is None or raw == "":
            raise SecretNotFoundError(name)
        if not self.uses_kms:
            current = SecretStr(raw)
            previous = self._env.get(name + "_PREVIOUS")
            versions = [current] + ([SecretStr(previous)] if previous else [])
            return current, versions
        if not is_credential_name(raw):
            raise SecretPlaintextError(name)
        if self._kms is None:
            raise SecretError(name, "未配置凭据管家客户端（对接点见 README）")
        versions = [SecretStr(v) for v in self._kms.fetch_versions(raw)]
        if not versions:
            raise SecretNotFoundError(name)
        return versions[0], versions

    def _start_background_refresh(self, name: str) -> None:
        with self._lock:
            if name in self._refreshing:
                return
            self._refreshing.add(name)
        thread = threading.Thread(
            target=self._refresh_in_background, args=(name,), name=f"secret-refresh-{name}", daemon=True
        )
        with self._lock:
            self._threads.append(thread)
        thread.start()

    def _refresh_in_background(self, name: str) -> None:
        try:
            current, versions = self._fetch(name)
        except Exception as exc:
            with self._lock:
                entry = self._entries.get(name)
                if entry is not None:
                    entry.consecutive_failures += 1
                    failures = entry.consecutive_failures
                else:
                    failures = 0
            logger.warning(
                "凭据后台刷新失败，沿用旧值：name=%s error_type=%s consecutive_failures=%d",
                name,
                type(exc).__name__,
                failures,
            )
            if failures >= REFRESH_FAILURE_THRESHOLD:
                self._metric().inc()
            return
        finally:
            with self._lock:
                self._refreshing.discard(name)
        with self._lock:
            entry = self._entries.get(name)
            if entry is not None:
                entry.current = current
                entry.versions = versions
                entry.fetched_at = self._clock()
                entry.consecutive_failures = 0
