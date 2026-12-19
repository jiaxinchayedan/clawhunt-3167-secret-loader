# 凭据轮换生效说明

适用范围：数据库密码、Redis 密码、JWT 签名密钥。本单测试走 mock 凭据管家与注入的假 SDK（`tests/test_kms_client.py`），
未做真实 KMS/STS 联调：凭据管家客户端封装已实现并有请求参数断言，但没有调用过真实云端凭据管家。

## 生效时间

| 场景 | 生效时机 | 说明 |
| --- | --- | --- |
| 进程内缓存 | **缓存过期后的下一次 `get_secret()` / `get_secret_versions()` 调用**触发后台刷新 | 进程内没有定时刷新线程：TTL 300 秒到期后，要等下一次调用才启动后台刷新线程；刷新期间调用方立即拿到旧值，不阻塞。因此轮换到生效的最长等待 = TTL 300 秒 + 一次调用间隔 |
| 数据库连接池 | **下一次建连时** 使用新值 | `app/core/pool_credentials.py` 的 `attach_db_password_rotation` 挂在 SQLAlchemy `do_connect` 事件上，每次新建物理连接调用 `get_connect_secret()` 绕过 TTL 缓存重取；已建立的连接不受影响 |
| Redis 连接池 | **下一次建连时** 使用新值 | `redis_credential_provider()` 返回 redis-py 的 `CredentialProvider` 子类，redis-py 在每次建立物理连接（`on_connect`）时调用 `get_credentials()` 重取密码；已建立的连接不受影响 |
| JWT 签名密钥 | **由调用方决定** | 本单只提供 `get_secret_versions(name)`，返回 `[current, previous...]`（index 0 为 current）；签发与验签逻辑不在本单交付范围内，由调用方实现 |

## 刷新失败的行为

1. 后台刷新抛错时**继续使用旧值**，不中断业务。
2. 写一条不含值的告警日志（只有凭据名、异常类型、连续失败次数）。
3. 连续失败达到 3 次后递增指标 `secrets_refresh_failures_total`（此后每次连续失败都继续递增）。
4. 刷新成功后连续失败计数归零。

## 轮换操作建议

1. 在凭据管家中新增版本（current），保留 previous 一个版本。
2. 各进程在缓存 TTL 到期后的下一次 `get_secret()` 调用时后台刷新到新值；如需立即生效，滚动重启。
3. 观察 `secrets_refresh_failures_total` 是否为 0。
4. 数据库/Redis 密码轮换后，旧连接在其自然生命周期结束后被新连接替换；如需立即生效，重启进程或重建连接池。
5. JWT 轮换的 previous 窗口（= 已签发 token 的最长有效期）由调用方按自身签发/验签实现决定。

## 验证情况

- 缓存/刷新/失败沿用旧值/指标递增：`tests/test_secrets.py` 单测覆盖（mock 凭据管家 + 假时钟）。
- 数据库 `do_connect` 路径：`tests/test_pool_rotation.py` 单测覆盖（直接触发 `do_connect` 监听器），**未接真实数据库**（本单不持有数据库凭据）。
- Redis `credential_provider` 路径：`tests/test_pool_rotation.py` 单测 + `tests/test_redis_rotation_integration.py` 在真实 Redis 7.4.10 上的集成验证（需设置 `CLAWHUNT_REDIS_TEST_HOST/PORT`，否则该用例跳过；用临时 ACL 用户验证，结束后删除，不改 Redis 配置、不触碰默认用户）。远程实跑证据：`evidence-server/redis-rotation-remote.log`。

## 未覆盖 / 待确认

- 真实凭据管家的版本顺序与 previous 窗口策略需客户确认后对齐。封装按 `ACSCurrent` → `ACSPrevious` 两次 `GetSecretValue` 取值，
  previous 取不到时只返回 current；真实端点对「previous 版本不存在」返回的错误码未实测（封装对 previous 的任何失败都按「无 previous」处理并记一条不含值的告警）。
- 真实数据库上的 `do_connect` 轮换未验证（无数据库凭据，未触碰任何现有数据库容器）。
