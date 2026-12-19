# 密钥加载器（SecretProvider）

会员空间平台 · 密钥从环境变量与 KMS 凭据管家双来源加载，含进程内缓存与后台刷新。

## 目录

| 文件 | 说明 |
| --- | --- |
| `app/core/secrets.py` | `SecretProvider`、`SecretStr`、异常、指标、凭据名规则 |
| `app/core/kms_client.py` | 凭据管家客户端封装（`GetSecretValue` 取 current/previous 两个版本，STS 临时凭证签名，不保存 AccessKey） |
| `app/core/kms_client_mock.py` | 测试用假客户端，不调用任何真实云服务 |
| `app/core/startup.py` | 启动钩子：prod 明文 -> `SystemExit` |
| `app/core/pool_credentials.py` | 数据库 / Redis 连接池建连时重取凭据（Redis 走 `credential_provider`） |
| `app/main.py` | FastAPI 入口，lifespan 调用启动钩子 |
| `tests/` | pytest 用例与 conftest（见下方「测试用例与对应关系」） |
| `docs/rotation.md` | 轮换生效说明 |

## 运行与测试

```bash
pip install -r requirements.txt
pytest -q tests/
```

启动：`uvicorn app.main:app --host 127.0.0.1 --port 8000`

`requirements.txt` 已包含运行与测试所需的全部第三方依赖（fastapi、uvicorn、SQLAlchemy、redis、pytest，以及
test/prod 主路径要用的 `aliyun-python-sdk-core==2.16.1` / `aliyun-python-sdk-kms==2.16.5`）。`app/core/kms_client.py`
延迟导入 SDK：没装时 test/prod 的 `get_secret` 会抛 `KmsClientError`。测试用注入的假 SDK 与 `kms_client_mock`，
**不依赖也不安装该 SDK**，不调用任何真实云服务（对接点见下方「凭据管家 SDK 对接点」）。

可选的真实 Redis 轮换验证（默认跳过）：

```bash
CLAWHUNT_REDIS_TEST_HOST=127.0.0.1 CLAWHUNT_REDIS_TEST_PORT=56379 pytest -q tests/test_redis_rotation_integration.py
```

## 读取规则（按 APP_ENV 分流）

| APP_ENV | 环境变量内容 | 取值来源 |
| --- | --- | --- |
| `dev` / `ci` | 允许明文假值 | 直接读环境变量 |
| `test` / `prod` | 只能放凭据名 | 经 KMS 凭据管家读取 |

- `prod` 下检测到明文值 → 启动失败（`SecretPlaintextError` → `SystemExit`）。
- `prod` 下三个已知凭据名变量缺失同样启动失败。
- 凭据管家调用使用实例 RAM 角色的 STS 临时凭证；代码内任何位置都不保存 AccessKey。

### prod 启动期明文检测范围（与实现一致，**不是全覆盖**）

启动时（仅 `APP_ENV=prod`）命中下面任一条即 `SecretPlaintextError` → `SystemExit`。异常文本只含变量名，不含值。

**无条件校验（不受扫描规则影响，订单硬要求）**

- 3 个历史明文别名 `APP_DB_PASSWORD` / `APP_REDIS_PASSWORD` / `APP_JWT_SIGNING_KEY`：只要有值即失败。
- 3 个已知凭据名变量 `APP_DB_PASSWORD_SECRET` / `APP_REDIS_PASSWORD_SECRET` / `APP_JWT_SECRET`：
  值不是合法凭据名即判为明文；prod 下缺失也失败。

**全量扫描（其余所有环境变量）会检出**

| 规则 | 判定 | 例 |
| --- | --- | --- |
| R1 内联口令连接串 | 值形如 `scheme://[user]:password@host`（用户名可为空），**与变量名无关** | `APP_DATABASE_URL=postgresql://a:pw@h/db`、`APP_DSN=redis://:pw@h:6379/0` |
| R2 变量名像凭据 | 变量名含关键字 `PASSWORD / PASSWD / PASSPHRASE / SECRET / TOKEN / KEY / CREDENTIAL / PWD / PASS / AUTH / SIGN / DSN`，**且末段不是配置属性**，且值既不是合法凭据名、也不是纯数字或文件路径 | `APP_DB_PWD=hunter2`、`APP_DB_PASS=hunter2`、`APP_REDIS_AUTH=pw`、`APP_JWT_SIGN=plainjwt`、`APP_WEBHOOK_SECRET=...` |

**不会检出（明确边界）**

- 变量名不含上述关键字、且值不含内联口令的变量：`APP_LOG_LEVEL=debug`、`KMS_ENDPOINT=https://kms.example.internal`。
- 变量名末段是配置属性的变量：`APP_CACHE_KEY_PREFIX=app:`、`APP_SORT_KEY_FIELD=created_at`、
  `APP_TOKEN_TTL_SECONDS=3600`、`APP_PRIMARY_KEY_NAME=id`、`APP_KEY_ROTATION_DAYS=30`、`APP_CREDENTIAL_PATH=/etc/creds`。
- 值是纯数字（TTL、天数、大小）或文件路径的变量；空值；合法凭据名。
- 不含内联口令的 URL：`https://host`、`https://host:8443/v1`（端口不是口令）、`https://user@host`。
- 豁免名单里的变量。
- 已知漏报边界：变量名不含关键字、值也不是连接串的明文口令不会被检出（例 `APP_DB_CRED=plain`）——
  关键字集合是有限的，扩关键字会把配置变量重新拦成明文，所以这里选择「宁可漏、不可误拦 + 显式豁免名单」。
- 仅 prod 触发全量扫描；`test` 环境只做 3 个别名 + 3 个已知变量的校验。

### 误判规避规则

1. **配置属性后缀不扫**：变量名末段是 `_PREFIX` / `_SUFFIX` / `_FIELD` / `_FIELDS` / `_NAME` / `_NAMES` / `_PATH` / `_PATHS` /
   `_FILE` / `_FILES` / `_DIR` / `_TTL` / `_TTL_SECONDS` / `_SECONDS` / `_MINUTES` / `_HOURS` / `_DAYS` / `_MS` / `_SIZE` /
   `_COUNT` / `_MAX` / `_MIN` / `_LIMIT` / `_TIMEOUT` / `_INTERVAL` / `_ENABLED` / `_VERSION` / `_ALGORITHM` / `_HEADER` /
   `_HEADERS` / `_TYPE` / `_FORMAT` / `_LENGTH` / `_EXPIRY` 的变量，描述的是凭据的**配置**而不是凭据本身，不参与 R2。
2. **值形态不拦**：值是纯数字或文件路径（`/etc/creds`、`./x`、`C:\path`）的，不判为明文。
3. **豁免名单**：仍被误拦的变量用 `SECRETS_PLAINTEXT_SCAN_EXCLUDE`（逗号分隔的变量名）豁免，
   例 `SECRETS_PLAINTEXT_SCAN_EXCLUDE=APP_LEGACY_TOKEN_FILE`。该变量自身内置豁免。
4. **关键字是子串匹配**，可能误报（例 `APP_MONKEY_MODE`）；命中时用规则 1/2/3 或豁免名单处理，不要放宽 R1。

## 凭据命名规则

格式：`{prefix}/{env}/{system}-{role}`

- 全部**小写**（大写一律拒绝）；
- 每一段只能由小写字母、数字与 `-`、`_`、`.` 组成，且必须以字母或数字开头；
- `{env}` 段只能取 `dev` / `ci` / `test` / `prod`；
- 第三段必须包含至少一个 `-`（即 `{system}-{role}`）。

示例：`msp/prod/db-app-rw`、`msp/dev/redis-rw.main`

| 环境变量 | 凭据名示例 |
| --- | --- |
| `APP_DB_PASSWORD_SECRET` | `{prefix}/prod/db-app-rw` |
| `APP_REDIS_PASSWORD_SECRET` | `{prefix}/prod/redis-rw` |
| `APP_JWT_SECRET` | `{prefix}/prod/jwt-sign` |

判定由 `app/core/secrets.py` 的 `CREDENTIAL_NAME_RE` / `is_credential_name()` 实现，
`tests/test_secrets.py::test_credential_name_rules` 对上述每条规则都有通过/拒绝断言。

## 轮换生效时间

与 `docs/rotation.md` 一致：

- 进程内缓存 TTL **300 秒**。进程内没有定时刷新线程：TTL 到期后，**下一次 `get_secret()` / `get_secret_versions()` 调用**
  才触发后台刷新；刷新期间调用方立即拿到旧值。所以轮换到生效的最长等待 = TTL 300 秒 + 一次调用间隔。
  刷新失败沿用旧值并写不含值的告警日志，连续失败 3 次后递增 `secrets_refresh_failures_total`。
- 数据库与 Redis 连接池在**下一次建连时**使用新值（`get_connect_secret()` 绕过 TTL 缓存重取）；
  已建立的连接不受影响。Redis 走 redis-py 的 `credential_provider` 机制（`get_credentials()` 在每次建立物理连接时求值）。
- JWT 签名密钥：本单只提供 `get_secret_versions(name)` 返回 `[current, previous...]`；签发与验签由调用方实现。

## 测试用例与对应关系

`pytest -q tests/` 默认 **59 passed, 1 skipped**（跳过的是需要真实 Redis 的集成用例）。
设置 `CLAWHUNT_REDIS_TEST_HOST/PORT` 后为 **60 passed**。

| 用例 | 数量 | 对应要求 |
| --- | --- | --- |
| `test_secrets.py::test_cache_hit` | 1 | 验收 1：缓存命中 |
| `test_secrets.py::test_ttl_expired_refresh` | 1 | 验收 1：过期刷新 |
| `test_secrets.py::test_refresh_failure_keeps_old_value` | 1 | 验收 1：刷新失败沿用旧值（含告警日志断言） |
| `test_secrets.py::test_prod_rejects_plaintext` | 1 | 验收 1/2：prod 拒绝明文 + 启动 `SystemExit` |
| `test_secrets.py::test_credential_name_rules` | 8 | 命名规则与本 README 逐条对齐 |
| `test_secrets.py::test_refresh_failure_metric_increments_after_three_failures` | 1 | 连续失败 3 次递增指标（第 1、2 次不递增） |
| `test_secrets.py::test_prod_rejects_plaintext_in_unlisted_variable` | 1 | prod 非白名单变量名明文启动失败 |
| `test_secrets.py::test_prod_scan_covers_credential_like_names` | 4 | prod 扫描覆盖 SECRET/TOKEN/KEY/CREDENTIAL 变量名 |
| `test_secrets.py::test_prod_scan_accepts_credential_names_and_ignores_other_vars` | 1 | 合法凭据名与无关变量不误判 |
| `test_secrets.py::test_prod_scan_exclusion_list` | 1 | 豁免名单 |
| `test_secrets.py::test_prod_scan_does_not_flag_config_variables` | 6 | 误判规避：6 个配置类变量 prod 启动不失败 |
| `test_secrets.py::test_prod_scan_catches_plaintext_in_common_password_variables` | 6 | 漏报补齐：PWD/PASS/AUTH/SIGN/DSN 与内联口令连接串 prod 启动失败 |
| `test_secrets.py::test_prod_scan_accepts_urls_without_inline_password` | 3 | R1 边界：无内联口令的 URL 不判为明文 |
| `test_pool_rotation.py`（5 个） | 5 | 数据库 `do_connect` 与 Redis `credential_provider` 下一次建连用新值、旧连接不受影响、重取失败沿用旧值、回归（不再传可调用对象当密码） |
| `test_kms_client.py`（15 个） | 15 | 凭据管家客户端封装的请求参数断言（注入假 SDK）：两次 `GetSecretValue` 的 `SecretName` 与 `VersionStage`（`ACSCurrent` → `ACSPrevious`）、STS `SecurityToken` 与 endpoint 的应用、失败路径（无 endpoint / SDK 缺失 / 调用抛错 / previous 不存在 / STS 凭证不全 / 两个环境 AK 同时存在 / 响应缺 `SecretData`）、只设一个环境 AK 时仍走 STS 路径（2 个参数化用例）、test 与 prod 下 `SecretProvider` 经封装取到值 |
| `test_no_leak.py::test_no_credential_leak_in_logs_and_exceptions` | 1 | 验收 3：全部日志与异常文本（含通过用例被 `pytest.raises` 捕获的异常）搜不到**测试用到的全部虚构凭据值**（逐值统计，任一值命中即失败） |
| `test_no_leak.py::test_scanner_detects_sentinel_in_captured_exception_text` | 1 | 扫描器自检：喂含哨兵值的异常文本必须命中 |
| `test_no_leak.py::test_scan_set_covers_all_credential_values_used_in_tests` | 1 | 覆盖面：扫描集合必须包含测试源码里实际用到的全部虚构凭据值，缺一个即失败 |
| `test_no_leak.py::test_scanner_covers_dynamically_registered_values` | 1 | 运行时登记的凭据值（真实 Redis 轮换用例的随机口令）同样被扫描 |
| `test_redis_rotation_integration.py` | 1（默认跳过） | 真实 Redis 7.4.10 上的轮换验证 |

泄漏扫描的**搜索对象**是「测试用到的全部虚构凭据值」，而不只是单个哨兵值：`tests/conftest.py` 的
`TEST_CREDENTIAL_VALUES` 集中登记了哨兵值及其派生值、连接池轮换用的 `db-pw-v1/v2`、`redis-pw-v1/v2`、
Redis 用户名 `app-user`，以及 prod 明文扫描用例里的明文样本（`hunter2`、`pw`、`plainjwt`、
两条含内联口令的连接串）、以及 `test_kms_client.py` 注入假 SDK 用的假凭据值与假 STS 凭证（`kms-current-value-3167` 等 5 个）；运行时才知道的值（真实 Redis 轮换用例的随机口令）用
`register_credential_value()` 动态登记。`count_leaks()` 对集合里的**每一个**值分别统计命中次数，
失败信息写明是哪个值、命中几次。`tests/test_no_leak.py::test_scan_set_covers_all_credential_values_used_in_tests`
会从测试源码里静态提取实际用到的凭据值并与扫描集合比对，缺一个即失败，防止以后新增凭据值又漏扫。

泄漏扫描语料范围：会话级日志 handler 聚合的全部日志、通过用例里被 `pytest.raises` 捕获的异常文本、
失败用例的异常文本、标准输出/错误。**未被 `pytest.raises` 捕获的 `try/except` 异常不在语料内**。

## 对接点（待客户提供）

| 对接点 | 环境变量 | 状态 |
| --- | --- | --- |
| 凭据管家 endpoint | `KMS_ENDPOINT` | 待客户提供；封装已读取并设在每一个请求对象上 |
| 实例 RAM 角色名 | `KMS_INSTANCE_RAM_ROLE` | 待客户提供；`StsCredentialProvider` 用它从实例元数据取 STS 临时凭证 |
| 凭据管家 SDK | —— | 已按 `aliyun-python-sdk-core 2.16.1` + `aliyun-python-sdk-kms 2.16.5` 实证并实现（见下节），版本已 pin 进 `requirements.txt`；测试不依赖它（注入假 SDK） |
| 区域 | —— | 默认 `cn-hangzhou`（STS 凭证里带 `RegionId` 时以它为准），客户确认后调整 |
| 指标后端 | —— | 当前为进程内 `Counter`，可替换为 Prometheus 客户端 |

### 凭据管家 SDK 对接点（已对照安装包源码实证）

`KmsCredentialClient.fetch_versions(secret_name)` 发出两次 `GetSecretValue`：先 `VersionStage=ACSCurrent`、
再 `VersionStage=ACSPrevious`，返回 `[current, previous]`（index 0 为 current，与 `secrets.py` 的消费方式一致）。
previous 取不到时只返回 `[current]` 并写一条只含凭据名与错误码的告警日志（不改变 `get_secret_versions` 语义）。
凭据值只在内存里流转，不落盘、不写日志、不进异常文本；异常只带凭据名、版本状态、异常类型与错误码。

安装包源码位置（`pip install aliyun-python-sdk-core==2.16.1 aliyun-python-sdk-kms==2.16.5` 后逐条核对）：

| 事实 | 源码位置 | 说明 |
| --- | --- | --- |
| `AcsClient.__init__` **没有** `security_token` 参数 | `aliyunsdkcore/client.py:77`（签名：`ak, secret, region_id, auto_retry, max_retry_time, user_agent, port, connect_timeout, timeout, public_key_id, private_key, session_period, credential, debug, verify, pool_size, proxy`） | 传 `security_token=` 直接 `TypeError`（已实测） |
| STS 凭证类型 | `aliyunsdkcore/auth/credentials.py:7` `StsTokenCredential(sts_access_key_id, sts_access_key_secret, sts_token)` | 封装用它承载 STS 的 AK/SK 与 SecurityToken |
| 签名器选择 | `aliyunsdkcore/auth/signers/signer_factory.py:19-21`（ak/secret 非空 → `AccessKeySigner`）、`:23-28`（`ALIYUN_ACCESS_KEY_ID` 与 `ALIYUN_ACCESS_KEY_SECRET` **都**非 None → 用环境变量构造 `AccessKeySigner`，且该分支排在 credential 分支之前）与 `:33-34`（`StsTokenCredential` → `StsTokenSigner`） | **只有不传 ak/secret、且两个环境变量不同时存在**才会带 SecurityToken；实测同时传 ak/secret 时签名器退回 `AccessKeySigner`，SecurityToken 丢失（探针输出见 `evidence-server/sdk-signature-probe.log`） |
| SecurityToken 怎么带上 | `aliyunsdkcore/auth/signers/sts_token_signer.py:33-40`（第 36 行 `request.add_query_param("SecurityToken", sts_cred.sts_token)`） | RPC 请求加 `SecurityToken` 查询参数；实测签名 URL 同时含 `SecurityToken=…` 与 STS 的 `AccessKeyId` |
| 自定义 endpoint | `aliyunsdkcore/request.py:263` `AcsRequest.set_endpoint`；`aliyunsdkcore/client.py:321` 的 `_implementation_of_do_action` 在 `:330` 优先用 `request.endpoint` | `AcsClient` **没有** `set_endpoint`（只有 `add_endpoint`），所以 endpoint 设在每个请求对象上 |
| 调用入口 | `aliyunsdkcore/client.py:495` `do_action_with_exception` | 内部 `set_accept_format('JSON')`，返回**字节串**；凭据值在响应 JSON 的 `SecretData` 字段（[官方文档](https://help.aliyun.com/document_detail/447561.html)） |
| 请求类路径 | `aliyunsdkkms/request/v20160120/GetSecretValueRequest.py` | 包 `__init__.py` 为空：`from aliyunsdkkms.request.v20160120 import GetSecretValueRequest` 拿到的是**模块**，必须写 `from aliyunsdkkms.request.v20160120.GetSecretValueRequest import GetSecretValueRequest`；方法 `set_SecretName` / `set_VersionStage` / `set_VersionId` / `set_DryRun` / `set_FetchExtendedConfig`；RPC 风格、https、POST |

注入点：`KmsCredentialClient(endpoint=..., role_name=..., sts_provider=..., sdk=...)` 的 `sdk` 参数接受任何带
`AcsClient` / `StsTokenCredential` / `GetSecretValueRequest` 三个入口的对象（默认延迟导入真实 SDK）。
`tests/test_kms_client.py` 注入假 SDK，断言封装发出的请求参数与客户端构造参数，**不调用任何真实云服务**。

两个刻意的 fail-fast 行为：

- STS 凭证缺 `AccessKeyId` / `AccessKeySecret` / `SecurityToken` 任一项即抛 `KmsClientError`（不完整凭证签名必然被拒）。
- 进程环境里**同时**存在 `ALIYUN_ACCESS_KEY_ID` 与 `ALIYUN_ACCESS_KEY_SECRET` 时抛 `KmsClientError`：SDK 的 SignerFactory
  （`signer_factory.py:23-28`，排在 credential 分支之前）会用这两个环境变量构造 `AccessKeySigner` 并丢掉 STS 的 SecurityToken，
  悄悄变成长期 AccessKey 签名，与「只用实例 RAM 角色的 STS 临时凭证」冲突。**只设其中一个**时 SDK 仍走 `StsTokenSigner`
  （SecurityToken 照常带上），封装不报错——触发条件与 SDK 源码逐字对齐（两个变量都 `is not None`，空字符串也算存在）。

## 本地跑测缓存（不随交付）

交付目录里可能残留 `__pycache__/*.pyc` 与 `.pytest_cache/`：它们是本地 `pytest` 运行生成的字节码与用例缓存，
不是交付内容，已由 `.gitignore`（`__pycache__/`、`.pytest_cache/`、`*.pyc`）忽略，不会进入仓库。
本轮尝试物理删除时被本地安全策略拦截（禁止 CLI 永久删除），按要求未绕过，故在交付目录中保留并在此说明。

## 范围说明

不包含：真实 KMS/STS 联调、生产环境接入与部署、前端与小程序改造。本单无外部工单依赖，测试全部使用 mock 与虚构数据。
