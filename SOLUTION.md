# 密钥加载器：环境变量与 KMS 凭据管家双来源及缓存刷新（订单 3167）交付说明

## 做了什么

把「凭据名」与「凭据值」彻底分离：环境变量只存凭据名，值经实例 RAM 角色的 STS 临时凭证向 KMS 凭据管家读取，进程内缓存 300 秒、过期后后台刷新，轮换靠双版本过渡。

- `app/core/secrets.py`：`SecretProvider`（按 `APP_ENV` 分流，dev/ci 读明文假值，test/prod 把环境变量当凭据名走 KMS）、`SecretStr`（`__repr__`/`__str__` 脱敏）、只带凭据名的异常族、进程内 `Counter` 指标、凭据名正则与 prod 明文扫描。
- `app/core/kms_client.py`：凭据管家客户端封装（真实调用 `GetSecretValue` 取 `ACSCurrent` / `ACSPrevious` 两个版本，用含 `SecurityToken` 的 STS 临时凭证签名，endpoint 来自 `KMS_ENDPOINT`；`sdk` 参数可注入假 SDK 供测试断言请求参数）与 `StsCredentialProvider`（只从实例元数据取临时凭证，不保存 AccessKey）。
- `app/core/kms_client_mock.py`：测试用假客户端，不调用真实云服务。
- `app/core/pool_credentials.py`：数据库 `do_connect` 与 Redis `credential_provider` 下次建连时重取凭据。
- `app/core/startup.py` + `app/main.py`：启动钩子，prod 明文 → `SystemExit`。
- `tests/`、`test.log`、`docs/rotation.md`（轮换生效说明）、`README.md`（命名规则、检测范围、对接点）。

技术栈 Python 3.11+ / FastAPI / SQLAlchemy 2 / redis-py；密钥只从环境变量读取；测试数据全部虚构。代码以 GitHub 公开仓库交付，仓库地址：`https://github.com/jiaxinchayedan/clawhunt-3167-secret-loader`。仓库公开，便于验收；竞标文本中「需要私有仓库写入权限与审核账号名」的表述以本交付为准。

## 返工说明（rework 1/3：买家核对提交 4ac759d 后提出两条）

### ① [major] 凭据服务客户端封装是空壳

**问题**：`KmsCredentialClient.fetch_versions` 取到 STS 临时凭证、构造 `AcsClient` 之后无条件抛 `KmsClientError`，从不调用凭据管家；构造 `AcsClient` 时也没带 STS 的 `SecurityToken`，导致 test 与 prod 环境下 `get_secret` 全部失败。

**改动**（`repo/app/core/kms_client.py`）：

- `fetch_versions(secret_name)` 真正调用凭据管家 `GetSecretValue`：先 `VersionStage=ACSCurrent`，再 `VersionStage=ACSPrevious`，返回 `[current, previous]`（index 0 为 current，与 `secrets.py` 消费 `fetch_versions` 返回值的方式一致）。previous 取不到时只返回 `[current]` 并写一条只含凭据名与错误码的告警日志（不改变 `get_secret_versions` 语义）。
- **SecurityToken 怎么带**（已对照安装包源码实证，不是凭记忆写）：`aliyun-python-sdk-core 2.16.1` 的 `AcsClient.__init__` **没有** `security_token` 参数（`aliyunsdkcore/client.py:77`，传该参数直接 `TypeError`），因此改为 `AcsClient(credential=StsTokenCredential(ak, sk, token), region_id=...)` 且**不传 ak/secret**——`SignerFactory`（`auth/signers/signer_factory.py:19-21` 与 `:33-34`）只有在 ak/secret 为空时才选 `StsTokenSigner`，由它给 RPC 请求加 `SecurityToken` 查询参数（`auth/signers/sts_token_signer.py:33-40`）。本地探针实测（原始输出见 `evidence-server/sdk-signature-probe.log`）：签名 URL 同时含 `SecurityToken=…` 与 STS 的 `AccessKeyId`；同时传 ak/secret 时签名器会退回 `AccessKeySigner`（SecurityToken 丢失）。
- **endpoint**：`AcsClient` 没有 `set_endpoint`（只有 `add_endpoint`），改为 `request.set_endpoint(KMS_ENDPOINT)`（`aliyunsdkcore/request.py:263`；`client.py:321` 的 `_implementation_of_do_action` 在 `:330` 优先用 `request.endpoint`）。
- **注入点**：`KmsCredentialClient(endpoint=..., role_name=..., sts_provider=..., sdk=...)` 的 `sdk` 参数接受任何带 `AcsClient` / `StsTokenCredential` / `GetSecretValueRequest` 三个入口的对象；默认延迟导入真实 SDK（未安装抛 `KmsClientError`）。测试因此可以注入假 SDK 并断言封装发出的请求参数。
- **异常**：只带凭据名、版本状态、异常类型与错误码，不含凭据值与 STS 凭证；endpoint 缺失、SDK 未安装、调用失败、STS 凭证不全、响应缺 `SecretData` 都抛 `KmsClientError`。
- **一条刻意的 fail-fast**：进程环境里**同时**存在 `ALIYUN_ACCESS_KEY_ID` 与 `ALIYUN_ACCESS_KEY_SECRET` 时抛 `KmsClientError`——SDK 的 `SignerFactory`（`auth/signers/signer_factory.py:23-28`，排在 credential 分支之前）会退回 `AccessKeySigner` 并丢掉 STS 的 SecurityToken；只存在其中一个时 SDK 仍走 `StsTokenSigner`，封装不报错（条件与 SDK 源码逐字对齐，见下文「提交前审查修正」）。
- 响应解析：`do_action_with_exception`（`client.py:495`）返回 JSON 字节串，凭据值取 `SecretData` 字段。

**新增测试** `repo/tests/test_kms_client.py`（15 个，全部注入假 SDK，不调用真实云服务）：

| 用例 | 断言内容 |
| --- | --- |
| `test_fetch_versions_requests_current_then_previous` | 两次调用的 `SecretName` 正确，`VersionStage` 依次为 `ACSCurrent` / `ACSPrevious`，返回 `[current, previous]`（index 0 为 current） |
| `test_client_is_built_with_sts_security_token` | 客户端用 STS 凭证构造：`StsTokenCredential` 收到 STS 的 AK/SK 与 `SecurityToken`；`AcsClient` **没有**收到 ak/secret；region 正确 |
| `test_endpoint_is_applied_to_every_request` / `test_endpoint_is_read_from_environment` | endpoint 设在每一个请求对象上，且不显式传参时从 `KMS_ENDPOINT` 读取 |
| `test_missing_endpoint_raises_without_any_call` | endpoint 缺失抛 `KmsClientError`，且一个请求都不发 |
| `test_missing_sdk_raises` | SDK 缺失抛 `KmsClientError`（不发起网络调用） |
| `test_call_failure_raises_error_without_values` | 调用抛错时只带凭据名/版本状态/异常类型/错误码，不含凭据值与 STS 凭证；current 失败后不再取 previous |
| `test_previous_missing_returns_current_only` | previous 不存在：只返回 current，并写一条不含值的告警日志 |
| `test_incomplete_sts_credentials_raise` / `test_env_access_key_is_rejected` / `test_response_without_secret_data_raises` | STS 凭证不全、两个环境 AK 同时存在、响应缺 `SecretData` 均 fail-fast |
| `test_single_env_access_key_still_uses_sts`（2 个参数化用例） | 只设 `ALIYUN_ACCESS_KEY_ID` 或只设 `ALIYUN_ACCESS_KEY_SECRET` 时不报错，仍走 STS 路径（`StsTokenCredential` 带 `SecurityToken`、`AcsClient` 不收 ak/secret、两次请求照常发出） |
| `test_secret_provider_reads_versions_through_the_wrapper` / `test_secret_provider_works_in_prod_env` | 买家指出的回归：test 与 prod 环境下 `SecretProvider` 经真实封装取到 current / previous |

新增的 5 个虚构值（`kms-current-value-3167`、`kms-previous-value-3167`、`sts-ak-3167-fake`、`sts-sk-3167-fake`、`sts-security-token-3167-fake`）已登记进 `repo/tests/conftest.py` 的 `TEST_CREDENTIAL_VALUES`，泄漏扫描覆盖面用例仍然通过。

### ② [minor] 提交的文件与验证过的版本不一致

**问题**：推送版 `README.md`、`app/core/secrets.py`、`tests/conftest.py`、`tests/test_secrets.py` 带 UTF-8 BOM，且去 BOM 后 md5 仍与 `evidence-server/md5-parity.txt` 登记的不同；按仓库原样跑 pytest 时 `tests/test_no_leak.py::test_scan_set_covers_all_credential_values_used_in_tests` 用 `encoding="utf-8"` 读 `test_secrets.py` 后 `ast.parse` 报 SyntaxError（U+FEFF），1 个用例失败。

**改动**：本次交付的是「实际验证过的版本」本身——待发布目录 `tmp/publish-rev/clawhunt-3167-secret-loader/`（`repo/` 全部 20 个文件 + `evidence-server/` 全部 9 个文件）逐文件统一 UTF-8 无 BOM、LF 换行，并附从这份内容重跑的 pytest 原始输出；`evidence-server/md5-parity-rework.txt` 登记本次提交每个文件的 md5，以及「本地待发布内容」与「远程实跑所用代码」逐文件一致（20 / 20）。

**本次新增/更新的证据文件**：

| 文件 | 内容 |
| --- | --- |
| `evidence-server/pytest-rework-local.log` | 本地两个干净 venv（Python 3.14.3：不装 SDK / 按 `requirements.txt` 装全量含 SDK）重跑的原始输出 |
| `evidence-server/pytest-rework-remote.log` | 远程干净 venv（Python 3.12.3）默认运行、带真实 Redis 的全量运行、Redis 轮换单跑、不装 SDK 的运行的原始输出与收尾核对 |
| `evidence-server/md5-parity-rework.txt` | 本次提交每个文件的 md5 + 本地待发布内容与远程实跑代码逐文件比对结果 |
| `repo/test.log` | 本次本地实跑的原始输出（随代码一起提交） |
| `evidence-server/sdk-signature-probe.log` | 本地签名探针的原始输出：真实 SDK（2.16.1 / 2.16.5）拦截 HTTP 层后生成的签名 URL，含带 `SecurityToken` 与退回 `AccessKeySigner` 的对照 |

**随代码一起改动的文件**：`app/core/kms_client.py`（实现）、`tests/test_kms_client.py`（新增）、`tests/conftest.py`（登记新虚构值）、`tests/test_redis_rotation_integration.py`（可选 `CLAWHUNT_REDIS_TEST_DB`，默认 0，便于与其它用途隔离库号）、`README.md`（对接点一节补 SDK 源码位置与注入点说明、测试计数）、`requirements.txt`（本次返工起把 `aliyun-python-sdk-core==2.16.1` 与 `aliyun-python-sdk-kms==2.16.5` 列入依赖）、`docs/rotation.md`（如实表述）。

### 提交前审查修正（本次返工提交前自查发现，两处均已修并重跑全部验证）

提交前对照阿里云 SDK 安装包源码逐条复核时发现两处与事实不符，均已修正：

1. **fail-fast 触发条件比它声称的风险更宽**（`repo/app/core/kms_client.py` 的 `_build_client`）
   - 问题：原条件是「`ALIYUN_ACCESS_KEY_ID` **或** `ALIYUN_ACCESS_KEY_SECRET` 任一存在就抛 `KmsClientError`」，而 SDK 的 `SignerFactory`（`auth/signers/signer_factory.py:23-24`）只在**两个都存在**（`is not None`）时才退回 `AccessKeySigner`。客户环境若只设了其中一个（给其它组件用），SDK 本来仍走 `StsTokenSigner`、正常带 `SecurityToken`，原封装却会让 test/prod 的 `get_secret` 全部失败——恰好复现买家上一轮退回的症状。
   - 改动：条件改为「两个都存在才报错」（`os.environ.get(...) is not None and os.environ.get(...) is not None`，与 SDK 逐字对齐，空字符串也算存在），fail-fast 本身保留。
   - 测试：`tests/test_kms_client.py::test_env_access_key_is_rejected` 改为两个变量都设才报错；新增 `test_single_env_access_key_still_uses_sts`（2 个参数化用例）断言只设一个时不报错且仍走 STS 路径（`StsTokenCredential` 带 `SecurityToken`、`AcsClient` 不收 ak/secret、两次请求照常发出）。
   - 证据：本地与远程实跑（见下文「运行与验证」）、探针 `evidence-server/sdk-signature-probe.log`（用例 2/3 只设一个变量时 URL 仍含 `SecurityToken`；用例 4 两个都在时封装 fail-fast 且未发请求；用例 5 裸 SDK 在两个变量都在时退回 `AccessKeySigner`、URL 无 `SecurityToken`）。

2. **`requirements.txt` 没有列阿里云 SDK，README 的说法不成立**
   - 问题：`requirements.txt` 只列 fastapi / uvicorn / SQLAlchemy / redis / pytest，而 `kms_client._load_sdk()` 在未安装时抛 `KmsClientError`，按 README 装完依赖后 test/prod 主路径跑不起来；README 却写「`requirements.txt` 已包含运行与测试所需的全部第三方依赖」。
   - 改动：加入 `aliyun-python-sdk-core==2.16.1` 与 `aliyun-python-sdk-kms==2.16.5`（上一轮实证过的版本），README 同步改成与事实一致的表述。
   - 测试仍**不依赖**真实 SDK（注入假 SDK），所以没装 SDK 的干净环境里 `pytest` 也全绿：本地与远程各实跑一次（`evidence-server/pytest-rework-local.log` 第 1 段、`evidence-server/pytest-rework-remote.log` 第 4 段）。

## 逐条验收对照

1) **pytest 覆盖缓存命中、过期刷新、刷新失败沿用旧值、prod 拒绝明文四种场景且全部通过**
   怎么满足：四个场景各有一个独立用例，全部通过。
   证据：`repo/tests/test_secrets.py:28` `test_cache_hit`（同一凭据名两次 `get_secret`，mock 调用计数仍为 1）；`:47` `test_ttl_expired_refresh`（假时钟推进 299 秒计数不变、累计 301 秒后计数变 2）；`:65` `test_refresh_failure_keeps_old_value`（mock 置为失败后返回值仍等于旧 `SecretStr`，告警日志只含凭据名、异常类型与连续失败次数）；`:90` `test_prod_rejects_plaintext`（prod 下明文抛 `SecretPlaintextError`）。实现侧：`repo/app/core/secrets.py:219`（`get_secret`）、`:361`（后台刷新线程）、`:373`（刷新失败沿用旧值并告警）、`:22`（TTL 300 秒）、`:23`（连续失败阈值 3）。全量结果见 `repo/test.log`（返工后：59 passed, 1 skipped）。

2) **APP_ENV=prod 且只提供明文密码环境变量时应用启动失败（测试断言）**
   怎么满足：`validate_startup()` 先校验 3 个历史明文别名（有值即 `SecretPlaintextError`），再校验 3 个已知凭据名变量（值不是合法凭据名即判为明文，prod 下缺失也失败），prod 额外做全量扫描；启动钩子把 `SecretError` 转成 `SystemExit`，文本只含变量名。
   证据：`repo/app/core/secrets.py:277`（`validate_startup`）、`:306`（`_scan_plaintext_credentials`）、`repo/app/core/startup.py:11`（`run_startup_check`）、`repo/app/main.py:14`（lifespan 调用）；`repo/tests/test_secrets.py:90` 断言 `pytest.raises(SystemExit)` 且异常文本含变量名、不含值；`:170`、`:181`、`:251` 覆盖非白名单变量名与内联口令连接串同样启动失败。

3) **全部测试的日志与异常文本中搜索不到测试凭据值**
   怎么满足：`conftest.py` 挂会话级日志 Handler 聚合全部日志，包装 `pytest.raises` 把**通过用例**里被捕获的异常文本并入语料，`pytest_exception_interact` 收集失败用例的异常文本。扫描对象是**测试用到的全部虚构凭据值**，不只是单个哨兵值：`repo/tests/conftest.py:39` 的 `TEST_CREDENTIAL_VALUES` 集中登记哨兵值及其派生值、连接池轮换用的数据库与 Redis 口令、Redis 用户名，以及 prod 明文扫描用例里的虚构口令样本；运行时才确定的值（真实 Redis 轮换用例里随机生成的口令）经 `register_credential_value()`（`:55`）动态登记，`credential_values()`（`:61`）返回静态集合与动态登记的并集。`count_leaks()`（`:94`）对集合里的**每一个**值分别统计命中次数，任一值命中即失败，失败信息写明是哪个值命中几次。`test_no_leak.py` 经 `pytest_collection_modifyitems` 排到全量运行最后执行。`SecretStr` 覆写 `__repr__`/`__str__`，异常只带凭据名。
   证据：`repo/tests/test_no_leak.py:26` `test_no_credential_leak_in_logs_and_exceptions`（全部凭据值命中次数均为 0）、`:78` `test_scanner_detects_sentinel_in_captured_exception_text`（扫描器自检，喂含哨兵值的异常文本必须命中）、`:157` `test_scan_set_covers_all_credential_values_used_in_tests`（覆盖面：从测试源码静态提取实际用到的凭据值与扫描集合比对，缺一个即失败）、`:175` `test_scanner_covers_dynamically_registered_values`（运行时登记的值同样被扫描）；`repo/app/core/secrets.py:151`（`SecretStr`）、`:162`/`:165`（脱敏）、`:108`（异常基类只带 name 与 reason）。

4) **README 给出凭据命名规则与轮换后多久生效的说明**
   怎么满足：README「凭据命名规则」给出 `{prefix}/{env}/{system}-{role}` 格式与四条约束（全小写、段内字符集与首字符、`{env}` 取值、第三段含 `-`），与 `CREDENTIAL_NAME_RE` 及 `test_credential_name_rules` 逐条对齐；「轮换生效时间」与 `docs/rotation.md` 一致：缓存 TTL 300 秒、到期后由下一次调用触发后台刷新（最长等待 = 300 秒 + 一次调用间隔），数据库与 Redis 连接池下次建连时用新值，JWT 由调用方在 previous 窗口内双版本验签。
   证据：`repo/README.md`（「凭据命名规则」「轮换生效时间」两节）、`repo/docs/rotation.md`（生效时间表）、`repo/app/core/secrets.py:35`（`CREDENTIAL_NAME_RE`）、`repo/tests/test_secrets.py:122`（命名规则 8 组通过/拒绝断言）。

## 运行与验证

复现前提：先 `pip install -r requirements.txt`（fastapi / uvicorn / SQLAlchemy / redis / pytest，以及 test/prod 主路径要用的 `aliyun-python-sdk-core==2.16.1` / `aliyun-python-sdk-kms==2.16.5`），不装依赖任何命令都不会跑通；测试本身不依赖 SDK（注入假 SDK），没装 SDK 时 `pytest` 同样全绿。不接真实 Redis 时，`tests/test_redis_rotation_integration.py` 会被**跳过**（skip，不是通过），其余用例只依赖 mock、不需要网络。

```bash
pip install -r requirements.txt
pytest -q tests/
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

已实际执行并留有输出（本次返工重跑，2026-12-19）：

- 本地干净 venv（Python 3.14.3 / pytest 9.2.0，**不装 SDK**：依赖为 `repo/requirements.txt` 去掉两行阿里云 SDK 后的其余依赖，代码为交付 `repo/` 的逐字节副本）：`python -m pytest -q --color=no tests/` → **59 passed, 1 skipped in 0.74s**，原始输出见 `repo/test.log` 与 `evidence-server/pytest-rework-local.log` 第 1 段；被跳过的是需要真实 Redis 的集成用例 `tests/test_redis_rotation_integration.py`（需要 `CLAWHUNT_REDIS_TEST_HOST` 与 `CLAWHUNT_REDIS_TEST_PORT` 才会运行）。
- 本地另一个干净 venv（同一命令，**按 README 装全量依赖含 SDK**）：**59 passed, 1 skipped in 0.77s**（同上日志第 2 段）。
- 远程干净 venv（`/root/clawhunt-3167-rev2/venv`，Python 3.12.3 / pytest 9.2.0，依赖全部来自 `repo/requirements.txt` 含 SDK，代码 `/root/clawhunt-3167-rev2/repo`）同一命令：**59 passed, 1 skipped in 0.26s**；另用**不装 SDK** 的干净 venv（`/root/clawhunt-3167-rev1/venv`）跑同一份代码：**59 passed, 1 skipped in 0.22s**；原始输出见 `evidence-server/pytest-rework-remote.log`（第 1、4 段）。
- 远程带真实 Redis 7.4.10（容器 `clawhunt-redis`，宿主机 56379，db 4，临时 ACL 用户 `ch3167-verify`）的全量运行：**60 passed in 4.62s**（同上日志第 2 段）；该运行里随机生成的轮换口令经 `register_credential_value()` 动态登记后同样被扫描，命中 0 次。
- 真实 Redis 轮换单跑（`tests/test_redis_rotation_integration.py`，`-s` 显示用例自打印的结论，临时 ACL 用户结束后已删除）：**1 passed in 4.48s**，输出 `redis rotation verified: new-connection=OK old-password=REJECTED existing-connection=OK`——新连接用新值认证成功、旧口令的新连接被拒、已有连接不受影响；结束后 `ACL LIST` 中 `ch3167` 前缀用户残留计数为 0，未修改 Redis 配置、未改动其它容器（同上日志第 3 段与收尾核对）。
- 本地签名探针（真实 SDK 2.16.1 / 2.16.5，替换 `HttpResponse` 拦截 HTTP 层，不发真实网络请求）：原始输出见 `evidence-server/sdk-signature-probe.log`。
- 上一轮留存的启动命令验证（本次未重跑）：8016 端口 `Application startup complete.`，`GET /` 返回 404，进程正常停止；真实输出见 `evidence-server/uvicorn-startup-8016.log`。
- md5 一致性：本地待发布内容与远程实跑所用代码 **20 / 20 个文件 md5 完全一致**，且全部 UTF-8 无 BOM、LF；见 `evidence-server/md5-parity-rework.txt`（`evidence-server/md5-parity.txt` 是上一轮的对照表，本次以返工版为准）。

## 已知限制

- 凭据管家客户端封装已实现并有请求参数断言（`tests/test_kms_client.py`），但**没有调用过真实云端凭据管家**：测试注入的是假 SDK（`sdk=` 参数）与 `kms_client_mock`，不发起任何真实云请求；真实 endpoint（`KMS_ENDPOINT`）、实例 RAM 角色名（`KMS_INSTANCE_RAM_ROLE`）与真实凭据由客户环境提供。SDK 行为按 `aliyun-python-sdk-core 2.16.1` / `aliyun-python-sdk-kms 2.16.5` 的安装包源码与本地探针（拦截 HTTP 层，原始输出见 `evidence-server/sdk-signature-probe.log`）核对，未在真实 KMS 端点上联调；「previous 版本不存在」在真实端点返回的错误码未实测（封装对 previous 的任何失败都按「无 previous」处理并记一条不含值的告警）。SDK 版本已列入 `requirements.txt`（`aliyun-python-sdk-core==2.16.1` / `aliyun-python-sdk-kms==2.16.5`），测试不依赖它（注入假 SDK）。
- JWT 签发与验签由调用方实现，本单只提供 `get_secret_versions(name)` 返回 current 与 previous（index 0 为 current）；previous 窗口由调用方按已签发 token 的最长有效期决定。
- 泄漏扫描语料覆盖会话级日志、通过用例里被 `pytest.raises` 捕获的异常文本、失败用例的异常文本与标准输出/错误；未被 `pytest.raises` 捕获的裸 `try/except` 异常文本不在语料内。覆盖面用例的静态提取是规则式的（凭据管家调用实参、prod 明文样本用例的参数、模块级常量名后缀），新增凭据值若不属于这几类形态，需要人工登记进 `TEST_CREDENTIAL_VALUES` 才会进入扫描集合。
- prod 明文检测不是全覆盖：变量名不含关键字、且值不是内联口令连接串的明文口令不会被检出。README 列有「会检出 / 不会检出」清单与豁免名单 `SECRETS_PLAINTEXT_SCAN_EXCLUDE`；关键字集合有限，扩关键字会把配置变量拦成明文，故取「宁可漏、不可误拦 + 显式豁免」。
- 离线复现的边界：默认模式不需要网络与真实 Redis，但必须先安装 `requirements.txt`；真实 Redis 轮换验证需要可用的 Redis 实例与上面两个环境变量，没有实例时该用例保持 skip。
- 数据库连接池的 `do_connect` 轮换路径只有单测覆盖（`tests/test_pool_rotation.py` 直接触发监听器），未接真实数据库；Redis 路径有真实 Redis 7.4.10 的集成验证。
- 封装对进程环境里**同时存在**的 `ALIYUN_ACCESS_KEY_ID` 与 `ALIYUN_ACCESS_KEY_SECRET` 采取 fail-fast（抛 `KmsClientError`）：SDK 的 SignerFactory 会用它们签名并丢掉 STS 的 SecurityToken，悄悄变成长期 AccessKey 签名；只设其中一个时不报错（与 SDK 行为一致）。若客户环境里这两个变量是给其它组件准备的，需要确认保留 fail-fast 还是改成告警。

## 回滚方式

- 本单为独立新增模块，不涉及数据库迁移，也不修改任何既有业务表。
- 应用：删掉 `app/main.py:14` 的 `run_startup_check(SecretProvider())` 即可摘掉启动钩子；连接池侧不再调用 `attach_db_password_rotation()` 与 `redis_credential_provider()`，把 `password=` 改回静态值即可。
- 代码：`app/core/` 下本单新增的 5 个模块与 `tests/` 可整体移除，不影响其他工单。
