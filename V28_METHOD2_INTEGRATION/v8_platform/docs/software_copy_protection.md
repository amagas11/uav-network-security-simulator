# 软件防复制功能运行与接入说明

日期：2026年11月24日。适用目录：`V28_METHOD2_INTEGRATION/v8_platform`。

## 1. 本次实现了什么

新增一套**可以实际运行的后端授权实验**。合法设备通过许可证、设备签名和接收端 RFF 核验后，可以提交任务；另一设备即使复制程序、许可证或会话结果，也不能直接使用同一授权。

保护的是“无人机节点使用受保护任务软件的权限”，不是不让团队复制本平台源代码。平台不会因为某个节点缺少许可而退出。

本次采用独立入口 `LicensedWaypointRuntime`，不全局替换原 `TerminalAuthorizer`，不默认改变原方法一、方法二或 `PlatformRuntime`。原前端仍播放原静态数据，**暂时不会自动显示新增防复制实验**。这些限制是为了不影响原有演示和其他同学负责的加解密工作。

## 2. 怎么运行

从克隆后的仓库根目录开始，在 PowerShell 中进入本版本目录：

```powershell
Set-Location 'V28_METHOD2_INTEGRATION\v8_platform'
.\.venv\Scripts\python.exe tools/run_software_copy_demo.py
```

不需要启动前后端服务。默认生成 `runtime_datasets/software-copy-v1/summary.json` 和 13 个场景文件，文件名为场景英文名的小写。该运行目录被 Git 忽略，不会覆盖原演示数据。

另存一次运行结果：

```powershell
.\.venv\Scripts\python.exe tools/run_software_copy_demo.py --output runtime_datasets/software-copy-second-run
```

新电脑使用 Python 3.10 或以上版本，在上述 `v8_platform` 目录中先创建环境并安装项目现有依赖：

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

然后运行前述实验命令。已有可用环境的同学不需要重复创建。新增模块只使用现有 `cryptography` 和 Python 标准库，没有添加密码算法依赖；本地 `.venv` 不随代码上传。

## 3. 谁参与，怎么通信

- 授权中心：实验初始化时受控登记公钥、签发许可，维护撤销记录。不是运行中的申请者自己登记自己。
- UAV-1：正常申请设备；默认拥有任务软件许可和自己的设备私钥。
- UAV-2：复制实验设备；有自己的设备密钥和已登记的 RFF 模板，但默认没有任务软件许可。
- UAV-3：直接接收节点；核验 UAV-1 的授权并执行通过检查的航点任务。其任务软件也必须有执行许可。
- 其余原有无人机编号保留，不把原无人机强行改成授权中心。该实验工厂默认只为 1、2、3 提供软件身份对象。

授权管理是**自定义的仿真消息**，不是厂家协议，也不是 MAVLink、真实 TCP 或 UDP。管理消息经过仿真时间推进，记录发送和到达事件。默认单程延迟沿用原链路的 0.02 秒；`loss_attempts` 可模拟前 0 至 3 次申请消息丢失，最多发送 3 次申请。这不是完整波形、无线竞争或所有握手消息都可丢失的模型。

正常顺序如下：

1. `startup(1)` 检查签发方签名、软件版本、有效期、许可权限和设备密钥绑定，实际执行本设备签名及验签；通过仅表示 `LOCAL_READY`，尚未获准正式业务。
2. `LICENSE_PRESENT`：设备向 UAV-3 出示许可证和声明身份。许可证本来就允许公开、复制。
3. `AUTH_CHALLENGE`：UAV-3 生成新随机挑战，绑定实验、许可、设备、公钥、软件、双方身份和截止时间，并签名发回。
4. `AUTH_PROOF`：申请设备只能使用自己的设备密钥签名。UAV-3 使用**预先登记的公钥**验签，而不是信任申请者提交的新公钥。
5. UAV-3 对本次响应接收事件使用现有 `RffService` 生成和匹配接收端观测。无噪声指纹和真实发送者只用于仿真器生成观测，不作为在线授权的“复制者标签”。
6. `AUTH_RESULT`：签名、许可及所要求的 RFF 均通过后，建立有限期会话并返回验证节点签名的结果。RFF 低质量时有界重试，不直接认定为复制，也不当作通过。
7. `AUTH_USE`：每次敏感任务附带新的设备签名，绑定授权会话、设备、实验、软件、验证节点、目标、操作编号、完整原帧的 SHA-256 摘要及递增计数。只知道会话编号不够。
8. 到达任务入口时重新检查接收端执行许可、发送者会话和本次操作证明；通过后继续执行原报文安全检查及原航点处理。

`AUTH_USE` 保存在按 `emission_id`（发送事件编号）绑定的独立授权记录中，并随该次仿真到达一同检查，**没有塞进原业务帧或修改旧报文序列化**。当前未建模这部分附加消息的字节数、带宽和计算时延。

验证节点将授权结果及任务最终接受/拒绝结果签成 `AUTH_REPORT`。中心验签后保存到导出的 `center_reports`；使用零延迟可信仿真报告总线，不假装已经实现真实无线报告链路。本地启动即失败、尚未发起网络请求时，只有本地启动事件；若仍向接收端发送任务，其拒绝会被汇总。

## 4. 与原加解密是什么关系

授权签名采用现有密码库的 Ed25519。许可证签发密钥、设备身份密钥与 Person-A 的通信会话密钥各有用途，**不混用、不修改 SKG 或原 HMAC/AES-GCM 算法**。

新增实验默认开启原接收器的 `protected` 检查：软件授权通过后，仍须通过原 HMAC、时效、指令权限及载荷检查；加密帧仍由原 AES-GCM 处理。没有用“软件许可有效”替代报文本身的可信性。

原方法二检测策略没有被重写。本次复用的是 RFF 特征观测和模板识别组件，作为软件入网授权的辅助证据；只有直接观察原设备的接收端参与，不支持将多跳中继的指纹当作原发送方指纹。

## 5. 输入与输出字段

所有签名对象采用 `{kind, body, signature}` 三部分。`kind` 为用途，`body` 为正文，`signature` 为 Base64 编码的签名；对严格 JSON 正文进行确定性编码并区分签名用途。

| 对象或字段 | 中文含义与作用 |
| --- | --- |
| `experiment_id` | 实验范围。不同实验不能直接套用旧许可和旧响应。 |
| `device_id`、`device_key_id` | 许可设备编号、公钥摘要；仅改编号不能取得对应私钥。 |
| `radio_profile_id` | 管理方绑定的射频档案标识，不是保密密码，也不是原始指纹向量。 |
| `software_id`、`software_version` | 软件和精确版本范围。当前版本为 `uav-mission-service` / `1.0`。 |
| `permissions` | 功能权限。`NETWORK_JOIN` 为入网，`MISSION_EXECUTE` 为任务执行。 |
| `valid_from_s`、`valid_until_s` | 当前仿真时间轴上的许可起止时间，截止时刻不再有效。 |
| `request_id`、`challenge_id`、`nonce` | 本次申请、挑战及随机数，阻止旧响应重新取得授权。 |
| `verifier_id` | 实际验证节点编号，不能向另一节点借用同一会话。 |
| `authorization_session_id` | 有期限、有设备和验证节点范围的授权会话编号，不是持有即放行的口令。 |
| `operation_id`、`operation_digest` | 任务操作编号、原帧字节摘要，防止证明被换到另一操作或另一内容上。 |
| `counter` | 会话内严格递增的操作计数；重复或倒退即拒绝。当前不使用乱序滑动窗口。 |
| `license_result`、`key_proof_result`、`rff_identity_result` | 许可检查、设备签名检查、RFF 识别的分项结果，未执行不记为通过。 |
| `authorization_state` | 本地就绪、等待、通过或拒绝的状态。 |
| `reason_code`、`reason_zh` | 机器统计原因及对应中文解释。会话过期、许可过期、撤销、权限不足分别有原因。 |
| `expires_at_s` | 会话截止时间。原始授权结果是历史记录，执行新任务时必须重新检查，不能只看旧的 `AUTHORIZED`。 |
| `source_event_ids` | 关联的请求、接收、核验或报告事件。 |

默认挑战 5 秒、会话 60 秒、许可 300 秒，都是实验参数；使用仿真时间，前端播放倍速不改变它们。成功重新认证会替换同设备在该接收端的旧会话；失败重认证不撤销尚在有效期的旧会话。没有后台自动续期，调用者须重新发起 `authenticate`。

## 6. 导出结果怎么看

`summary.json` 的 `checks_passed` 表示本批场景的**预期任务放行/拒绝和实际状态变更是否一致**，不是现实环境中的检测率或安全保证。

| 场景 | 预期 |
| --- | --- |
| `VALID` | 正常授权并执行任务。 |
| `COPY_PROGRAM` | 没有许可，不能启用受保护业务。 |
| `COPY_LICENSE` | 复制原设备许可，本地密钥绑定失败。 |
| `FORGED_ID` | 跳过攻击者本地检查并声称原 ID，接收端设备验签失败。 |
| `MODIFIED_LICENSE` | 改动权限后原签名失效。 |
| `OLD_RESPONSE` | 已消费挑战的旧证明不能重新取得授权。 |
| `COPIED_SESSION` | 复制成功会话，用复制设备私钥签任务仍失败。 |
| `KNOWN_RF_NO_LICENSE` | 已有 RFF 模板不等于具有软件许可。 |
| `LOSS_RETRY` | 正常申请首条消息丢失后，有限重试成功。 |
| `LOW_QUALITY` | 合成观测可靠度不足，重试耗尽仍不放行，不直接标成复制。 |
| `SESSION_EXPIRED` | 到期后的新任务拒绝。 |
| `REVOKED` | 管理方已撤销许可，旧会话不能继续提交新任务。 |
| `WRONG_VERSION` | 软件版本不在许可范围，拒绝。 |

场景文件保留 `events`（事件）、`frames`（原帧）、`emissions`（发送及接收结果）、`final_state`（最终任务状态），并新增 `software_authorization`（公开授权信息、中心报告）和 `evaluation`（离线场景验收结果）。攻击场景名称只供组织和评估，不作为在线授权的输入。

重点查看 `task_accepted`（任务是否被接受）、`task_changed`（是否切换到指定任务）和 `task_verdict`（任务入口最终判定）。会话曾经成功，不代表后续到期或被撤销的任务仍可执行。

## 7. 代码接口与最小调用

```python
from swarm_sim.software_copy_demo import build_copy_runtime

runtime = build_copy_runtime()
result = runtime.authenticate(1)
assert result["authorization_state"] == "AUTHORIZED"
frame_id = runtime.create("B", encrypted=True)
emission_id = runtime.send_authorized(frame_id, actual_sender=1)
runtime.advance(0.1)
assert runtime.emissions[emission_id]["receive_status"] == "ACCEPTED"
data = runtime.export()
```

| 文件 | 职责 |
| --- | --- |
| `swarm_sim/software_license.py` | 设备密钥对象、受控登记、签发和撤销许可、严格 JSON 签名与验签。 |
| `swarm_sim/software_authorization.py` | 本地检查、挑战应答、RFF 结果核验、会话生命周期、逐操作证明。 |
| `swarm_sim/software_copy_demo.py` | 在原航点运行器外增加授权检查和中心报告，组织复制场景。 |
| `tools/run_software_copy_demo.py` | 独立后端实验命令入口。 |
| `tests/test_software_*.py` | 许可、会话和真实任务准入的自动化测试。 |

`build_copy_runtime` 属于可信实验配置入口。实际发送设备由实验调度上下文确定，客户端不能通过一个可修改的报文字段选择使用别人的私钥。底层 `SoftwareAuthorizer.authorize_operation` 要求调用方传入从实际业务帧取得的源、目标、操作号和摘要。

## 8. 验证与边界

新功能测试命令：

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_software_license.py tests/test_software_authorization.py tests/test_software_copy_demo.py tests/test_software_copy_packaging.py
```

最终 V28 完整回归 **893 项通过**，其中包含新增功能及打包兼容性测试 **128 项**；Person-A 上游独立测试 **37 项通过**。13 个防复制实验均符合预期，原方法一 100 条、方法二 80 条和重放字节一致性检查全部通过。仅有一条 Starlette/httpx 依赖弃用提示，不影响测试结果；没有跳过测试或放宽原测试阈值。完整命令与验证记录见 `superpowers/plans/2026-11-24-software-copy-protection.md`。

打包工具仅补充两条交付规则：排除本地 `.venv`，并将本设计文档在压缩包中的文件名映射为 `software_copy_protection_design.md`。没有改变密码学实现或原报文处理。

必须向汇报对象说明：

- 设备私钥和签发私钥只存在于模拟可信对象中，不写入结果文件；Python 对象不是 TPM 或真实硬件隔离。
- 这不是源码保密、整机克隆防护、算法加密执行或商业许可证系统。宿主机管理员可以改代码，无法据此声称真实不可绕过。
- 不覆盖设备私钥失窃、整个仿真进程被控制、合法设备实时代理签名、波形级 RFF 仿冒或任意多跳身份认证。
- 许可、撤销和会话是本次进程内状态；每次重建实验重新生成随机密钥与许可，判定可重复，但凭据和结果文件不保证逐字节相同。
- 中心与验证端当前共享可信许可策略，撤销立即可见；没有模拟撤销策略分发时延或分区。已有任务不会因会话到期被强制终止，只阻止新受保护操作。
- 原 `WaypointRuntime`、旧 `PlatformRuntime`、既有演示数据不会因为新增文件自动开启本功能。后续接入其他运行入口时，须显式调用许可服务并在真正任务入口执行检查。
