"""连接池对接：数据库与 Redis 在「下一次建连时」重取凭据（轮换生效）。

Redis 侧必须走 redis-py 的 credential_provider 机制：redis-py 在每次建立
物理连接（on_connect）时调用 CredentialProvider.get_credentials()，并把返回值
当作 AUTH 参数。直接把可调用对象传给 password= 是无效的——redis-py 会把该
可调用对象原样当作密码发送，不会求值。
"""
from __future__ import annotations

from sqlalchemy import event

from app.core.secrets import SecretProvider

try:  # redis-py 是运行期依赖；未安装时仅在真正构造提供者时报错
    from redis.credentials import CredentialProvider
except ImportError:  # pragma: no cover - 仅在未安装 redis 时触发
    CredentialProvider = None  # type: ignore[assignment]


def attach_db_password_rotation(engine, provider: SecretProvider, env_var: str = "APP_DB_PASSWORD_SECRET"):
    """SQLAlchemy 引擎：每次新建物理连接前重取数据库密码。

    已建立的连接不受影响；只有下一次新建物理连接才会调用 get_connect_secret()。
    """

    @event.listens_for(engine, "do_connect")
    def _do_connect(dialect, conn_rec, cargs, cparams):  # noqa: ANN001
        cparams["password"] = provider.get_connect_secret(env_var)
        return None

    return _do_connect


class RedisPasswordCredentialProvider(CredentialProvider if CredentialProvider else object):
    """redis-py 凭据提供者：每次新建物理连接时向 SecretProvider 重取密码。"""

    def __init__(self, provider: SecretProvider, env_var: str = "APP_REDIS_PASSWORD_SECRET", username=None) -> None:
        if CredentialProvider is None:  # pragma: no cover
            raise RuntimeError("未安装 redis 客户端（requirements.txt 中的 redis>=5.0）")
        self._provider = provider
        self._env_var = env_var
        self._username = username or None

    def get_credentials(self):
        password = self._provider.get_connect_secret(self._env_var)
        if self._username:
            return (self._username, password)
        return (password,)

    async def get_credentials_async(self):
        return self.get_credentials()


def redis_credential_provider(
    provider: SecretProvider, env_var: str = "APP_REDIS_PASSWORD_SECRET", username=None
) -> "RedisPasswordCredentialProvider":
    """构造 Redis credential_provider，交给 redis.Redis(credential_provider=...) 使用。"""
    return RedisPasswordCredentialProvider(provider, env_var=env_var, username=username)
