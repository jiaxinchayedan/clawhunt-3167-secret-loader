# 密钥加载器：环境变量与 KMS 凭据管家双来源及缓存刷新（订单 3167）交付说明

## 做了什么

把「凭据名」与「凭据值」彻底分离：环境变量只存凭据名，值经实例 RAM 角色的 STS 临时凭证向 KMS 凭据管家读取，进程内缓存 300 秒、过期后后台刷新，轮换靠双版本过渡。

- `app/core/secrets.py`：`SecretProvider`（按 `APP_ENV` 分流，dev/ci 读明文假值，test/prod 把环境变量当凭据名走 KMS）、`SecretStr`（`__repr__`/`__str__` 脱敏）、只带凭据名的异常族、进程内 `Counter` 指标、凭据名正则与 prod 明文扫描。
- `app/core/kms_client.py`：凭据管家客户端封装与 `StsCredentialProvider`（只从实例元数据取临时凭证，不保存 AccessKey）。
- `app/core/kms_client_mock.py`：测试用假客户端，不调用真实云服务。
- `app/core/pool_credentials.py`：数据库 `do_connect` 与 Redis `credential_provider` 下次建连时重取凭据。
- `app/core/startup.py` + `app/main.py`：启动钩子，prod 明文 → `SystemExit`。
- `tests/`、`test.log`、`docs/rotation.md`（轮换生效说明）、`README.md`（命名规则、检测范围、对接点）。

技术栈 Python 3.11+ / FastAPI / SQLAlchemy 2 / redis-py；密钥只从环境变量读取；测试数据全部虚构。代码以 GitHub 公开仓库交付，仓库地址：`https://github.com/jiaxinchayedan/clawhunt-3167-secret-loader`。仓库公开，便于验收；竞标文本中「需要私有仓库写入权限与审核账号名」的表述以本交付为准。

## 逐条验收对照

1) **pytest 覆盖缓存命中、过期刷新、刷新失败沿用旧值、prod 拒绝明文四种场景且全部通过**
   怎么满足：四个场景各有一个独立用例，全部通过。
   证据：`repo/tests/test_secrets.py:28` `test_cache_hit`（同一凭据名两次 `get_secret`，mock 调用计数仍为 1）；`:47` `test_ttl_expired_refresh`（假时钟推进 299 秒计数不变、累计 301 秒后计数变 2）；`:65` `test_refresh_failure_keeps_old_value`（mock 置为失败后返回值仍等于旧 `SecretStr`，告警日志只含凭据名、异常类型与连续失败次数）；`:90` `test_prod_rejects_plaintext`（prod 下明文抛 `SecretPlaintextError`）。实现侧：`repo/app/core/secrets.py:219`（`get_secret`）、`:361`（后台刷新线程）、`:373`（刷新失败沿用旧值并告警）、`:22`（TTL 300 秒）、`:23`（连续失败阈值 3）。全量结果见 `repo/test.log`（44 passed, 1 skipped）。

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

复现前提：先 `pip install -r requirements.txt`（fastapi / uvicorn / SQLAlchemy / redis / pytest），不装依赖任何命令都不会跑通。不接真实 Redis 时，`tests/test_redis_rotation_integration.py` 会被**跳过**（skip，不是通过），其余用例只依赖 mock、不需要网络。

```bash
pip install -r requirements.txt
pytest -q tests/
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

已实际执行并留有输出：

- 本地 `pytest -q tests/`（未设置 Redis 环境变量）：**44 passed, 1 skipped in 0.38s**，输出见 `repo/test.log`；被跳过的是需要真实 Redis 的集成用例 `tests/test_redis_rotation_integration.py`，它需要 `CLAWHUNT_REDIS_TEST_HOST` 与 `CLAWHUNT_REDIS_TEST_PORT` 才会运行。
- 远程干净 venv（Python 3.12.3 / pytest 9.2.0，依赖来自 `repo/requirements.txt`）同一命令：**44 passed, 1 skipped in 0.20s**，见 `evidence-server/pytest-remote.log`。
- 设置 `CLAWHUNT_REDIS_TEST_HOST/PORT` 指向真实 Redis 7.4.10 后的全量运行：**45 passed in 4.10s**（同上日志）；该运行里随机生成的轮换口令经 `register_credential_value()` 动态登记后同样被扫描，命中 0 次。
- 真实 Redis 7.4.10 轮换实测（`tests/test_redis_rotation_integration.py`，临时 ACL 用户，结束后已删除）：**1 passed in 4.32s**，输出 `redis rotation verified: new-connection=OK old-password=REJECTED existing-connection=OK`——新连接用新值认证成功、旧口令的新连接被拒、已有连接不受影响；见 `evidence-server/redis-rotation-remote.log`。
- 远程启动命令验证（8016 端口，8000 被其他服务占用）：`Application startup complete.`，`GET /` 返回 404，进程正常停止；真实输出见 `evidence-server/uvicorn-startup-8016.log`。
- md5 一致性：远程实跑代码与本地交付代码 **19 / 19 个文件 md5 完全一致**，见 `evidence-server/md5-parity.txt`。

## 已知限制

- 真实 KMS/STS 仍是占位实现：`app/core/kms_client.py:54` 的 `fetch_versions` 拿到 STS 临时凭证后直接抛 `KmsClientError`，需客户提供 endpoint、实例 RAM 角色名与 SDK 版本后才能接入，属订单范围外；本单测试全部走 `kms_client_mock`。
- JWT 签发与验签由调用方实现，本单只提供 `get_secret_versions(name)` 返回 current 与 previous（index 0 为 current）；previous 窗口由调用方按已签发 token 的最长有效期决定。
- 泄漏扫描语料覆盖会话级日志、通过用例里被 `pytest.raises` 捕获的异常文本、失败用例的异常文本与标准输出/错误；未被 `pytest.raises` 捕获的裸 `try/except` 异常文本不在语料内。覆盖面用例的静态提取是规则式的（凭据管家调用实参、prod 明文样本用例的参数、模块级常量名后缀），新增凭据值若不属于这几类形态，需要人工登记进 `TEST_CREDENTIAL_VALUES` 才会进入扫描集合。
- prod 明文检测不是全覆盖：变量名不含关键字、且值不是内联口令连接串的明文口令不会被检出。README 列有「会检出 / 不会检出」清单与豁免名单 `SECRETS_PLAINTEXT_SCAN_EXCLUDE`；关键字集合有限，扩关键字会把配置变量拦成明文，故取「宁可漏、不可误拦 + 显式豁免」。
- 离线复现的边界：默认模式不需要网络与真实 Redis，但必须先安装 `requirements.txt`；真实 Redis 轮换验证需要可用的 Redis 实例与上面两个环境变量，没有实例时该用例保持 skip。
- 数据库连接池的 `do_connect` 轮换路径只有单测覆盖（`tests/test_pool_rotation.py` 直接触发监听器），未接真实数据库；Redis 路径有真实 Redis 7.4.10 的集成验证。

## 回滚方式

- 本单为独立新增模块，不涉及数据库迁移，也不修改任何既有业务表。
- 应用：删掉 `app/main.py:14` 的 `run_startup_check(SecretProvider())` 即可摘掉启动钩子；连接池侧不再调用 `attach_db_password_rotation()` 与 `redis_credential_provider()`，把 `password=` 改回静态值即可。
- 代码：`app/core/` 下本单新增的 5 个模块与 `tests/` 可整体移除，不影响其他工单。
