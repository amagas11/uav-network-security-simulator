# V22 WAYPOINT_DEMO 实现与边界

以本次附件V21_FINAL为基线。原ZIP SHA-256：`46927a95a786b0c1f77f06d4ad837e113f0bf4672c0a892ac19f3b1937b8e871`。原文件清单见 `verification/baseline-files.json`，Git原状态见 `verification/git-status-before.txt`。旧PlatformRuntime和Person-A逻辑保留；新路径位于 `swarm_sim/waypoint_demo.py`，由独立 `/api/waypoint` 接口与离线生成器共同调用。

## 源码审计与调用链定位

| 业务环节 | V21历史路径（保留） | V22航点路径 |
|---|---|---|
| 报文产生 | runtime.queue_message、_inject_derived_spoofing、_inject_derived_fdi、_inject_flooding、_inject_replay | create、mutate_fdi、flood_window、attack |
| 链路 | _transmit_intent、_perform_air_transmission、FormationTopology/PHY | send → 按到达时间与稳定序号排序的直接链路队列 |
| 接收 | _service_rx | receive |
| 安全 | _inspect_received_security、ApplicationHmacService、DeterministicRuleEngine | CRC解析 → AES-GCM（若加密）→ ApplicationHmacService.verify → ReplayWindow及授权域检查 |
| 放行/拒绝 | _service_rx中的authenticated/blocked门控 | reject或PACKET_ACCEPTED；先安全后任务仲裁 |
| 业务目标更新 | _apply_business_payload中的FLY_TO分支 | activate，同一接收端唯一current_waypoint/current_task_id |
| 执行证据 | BusinessApplyResult/packet_accounting | TASK_SUPERSEDED/SUPPRESSED/ACTIVATED/EXECUTING/COMPLETED与轨迹采样 |
| 前端 | simulation Store、在线Runtime/统计 | offlinePlayback读取封存文件；WaypointOnline请求独立航点API |

审计覆盖用户列出的domain/runtime/attacks/network/scenario/application_auth/security/packets/packet_accounting/mission/traffic、Person-A bridge/leakage、app.py及前端路由、五攻击View、Overview、拓扑、RunControls、TopBar、Sidebar、AppShell、simulation和场景配置。旧业务强制认证与角色路由不满足新模式的无防护及UAV直连语义，因此选择独立应用配置，不静默改变历史调用者。旧统计不混入新数据；新计数由同一事件处理路径产生。

## 场景、时序与任务

默认15架UAV01–UAV15，发送1、攻击2、接收3；角色可配置且不得相同。授权映射为接收端→允许更新它的源节点，默认仅1→3。有效HMAC不等于获得更新所有节点的授权。源/目标/会话绑定同时写入经过认证的载荷。

默认A=(-230,-140,60)、B=(240,150,60)、X=(-230,170,60)、C=(210,-150,60)，单位米；速度14m/s，链路延迟0.02s，采样间隔最大0.25s。配置验证拒绝越界坐标、非有限值和非法角色。直接链路采用确定性可控延迟；丢失可在测试发送时显式注入。此模式不声称模拟真实无线多径或实测物理丢包。

四阶段固定4/6/6/4条主记录：NORMAL、ATTACK、PROTECTED、RECOVERY。阶段变更真实更新attack_active/protected，开启防护或停止攻击清除接管。所有到达按 `(arrival_time, stable_emission_ordinal)` 处理，仲裁依据保存到emission和LINK_ARRIVED事件。

每个UAV维护唯一目标、任务ID、来源、状态、可信目标/任务、接管标志/ID/起始时间、完整任务历史、位置、方向、开始/结束时间。新任务先使旧执行任务SUPERSEDED，再激活唯一任务。仅真实接受才能调用activate。重复航点也有独立报文与任务实例。位置积分不跳跃，记录实际转向和完成事件。

普通未防护遵循后到覆盖。显式开启接管演示时，Spoofing/FDI/Replay成功后，合法任务被 `LEGITIMATE_SUPPRESSED_BY_ACTIVE_TAKEOVER` 抑制；没有“接受即执行”的混计。这是用户要求的业务仲裁抽象，**不代表厂家证实的无线截断能力**。保护开启后先撤销接管，随后真正收到新合法B才恢复；被拒绝攻击不会调用activate。先前恶意任务在实际恢复B到达前仍可保持，界面按证据显示该过渡。

## 五类攻击

| 类型 | 未防护 | 持续攻击且开启防护 | 恢复 |
|---|---|---|---|
| Spoofing | 2自行创建X，声称1，只能产生未信任猜测标签；接受后X接管 | HMAC FAIL，拒绝X；1新发B恢复 | 停止攻击，B真实飞行完成 |
| FDI | 捕获1发出的真实B，复制后修改waypoint_id与XYZ为X，原HMAC/时间戳/序号/会话保留，重算普通CRC | CRC PASS、HMAC FAIL；合法B重新接受 | 停止篡改，完成B |
| DoS | 先A；实际到达洪泛速率≥阈值时，B在业务入口前全部阻断，保持A | 原始到达观测保留，前置过滤异常FLOOD流；真实B交付并执行 | 洪泛停止，清理窗口，完成B |
| Eaves | 监听完整明文B，用捕获事件启动2自己的本地跟随任务；不注入 | 预置共享仿真密钥AES-GCM保护C；3解密C，2仅捕获密文且仍只知B | 停止2跟随，3完成C |
| Replay | A先发送、捕获、接受，B后接受；原始A wire_b64不变地重发，仅新增外部emission身份 | HMAC PASS、DUPLICATE/STALE，拒绝A；新合法B实际恢复 | 停止重放，完成B |

## 安全与DoS口径

未防护仍执行格式/CRC解析并计算安全证据，但关闭HMAC、重放与DoS业务拦截。合法源始终签名，故历史A具备可验证HMAC。加密只在Eaves保护阶段开启。重放窗口在未防护的可信接收时也记录已观察序号。

开启保护时超时或异常默认拒绝。模拟超时默认0.1s，可配置；它不是厂家实测毫秒数。没有异步检测竞态，延时超过预算直接fail closed。

DoS阈值默认8pps，默认洪泛12pps。实际速率=`(now-window, now]`内原始到达FLOOD帧数/window，窗口1s；同一窗口内确定性突发，非连续随机丢包模型。配置pps、发送数、链路到达数和过滤后业务数分别保留。R_a低于阈值没有额外业务损失，等于或高于阈值无防护B业务接收/接受/执行增量全部为0；有防护只在新合法B真正接受后统计恢复。

复用V21的模拟HMAC服务及ReplayWindow状态结构，AES-GCM使用cryptography。所有密钥是**可复现仿真测试材料**，不用于实际设备；攻击路径无合法密钥句柄。public文件不含密钥字节，复现校验扫描密钥的hex/base64及禁用字段。公开种子和开源代码不是生产秘密保护机制，不能拿此测试密钥模型部署真实系统。

帧采用规范化JSON + CRC-16-ARC仿真封装，不是厂家HEAD/LENGTH/MSG_ID/ROBOT_ID二进制兼容实现；未接DLL、SDK、RTK或机载程序。无新模型训练。

## 前端与兼容

首页使用独立offlinePlayback Store，仅GET静态JSON。AppShell默认不bootstrap旧simulation；TopBar/Sidebar明确区分离线、航点在线和历史在线模式。切页销毁定时器。五个View默认渲染共享WaypointOnline；加 `?mode=legacy` 可运行原界面，旧内容明确标示历史模式。

轨迹按保存的仿真时间在相邻采样间插值。每条从该主报文发送后、实际目标判定已发生的首个采样开始动画，避免出现“报文已接受而地图仍唯一指向旧目标”的画面。地图目标和方向取当前采样，详情展示完整处理结果；动画位置可能尚未到记录末位置。单步前后定位记录末状态。每一条动画完成后地图位置和after快照严格相同。播放速度只改变墙钟呈现，不计算新的阈值、认证或攻击结果。
