"""FastAPI 应用入口（启动时校验密钥配置）。"""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.core.secrets import SecretProvider
from app.core.startup import run_startup_check


@asynccontextmanager
async def lifespan(app: FastAPI):
    run_startup_check(SecretProvider())
    yield


def create_app() -> FastAPI:
    return FastAPI(title="member-space-platform", lifespan=lifespan)


app = create_app()
