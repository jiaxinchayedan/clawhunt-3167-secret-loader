"""启动钩子：prod 明文凭据 -> SystemExit（不依赖 FastAPI，便于单测）。"""
from __future__ import annotations

import logging

from app.core.secrets import SecretError, SecretProvider

logger = logging.getLogger("app.core.startup")


def run_startup_check(provider: SecretProvider) -> None:
    """校验启动期密钥配置；失败时抛 SystemExit，异常文本只含凭据名。"""
    try:
        provider.validate_startup()
    except SecretError as exc:
        logger.error("启动失败：%s", exc)
        raise SystemExit(f"启动失败：{exc}") from None
