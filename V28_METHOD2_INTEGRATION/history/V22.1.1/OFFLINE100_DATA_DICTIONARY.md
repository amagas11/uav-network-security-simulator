# 离线100条数据字典

路径：`v8_platform/UAV-project/UAV-project/public/waypoint-offline/v1/`。

`records.json`为恰好100条主展示记录：001–020 Spoofing，021–040 FDI，041–060 DoS，061–080 Eavesdropping，081–100 Replay。每类20条、四阶段4/6/6/4；来源为五个独立Run，绝不解释为同一次连续网络运行。

`spoofing/fdi/dos/eavesdropping/replay.json`保存完整源Run，包括所有辅助传输、事件、帧、捕获、任务与轨迹。`manifest.json`保存数据集版本、生成时间、各类数量、种子、Run映射、文件SHA-256、生成代码及复用核心文件SHA-256。

| 字段 | 语义 |
|---|---|
| demo_record_id / global_index / family_index | 唯一展示ID / 001–100顺序 / 类内1–20 |
| family / phase / source_run_id / sim_time | 类型 / 实际后端阶段 / 独立源Run / 主发送仿真时间 |
| event_ids / evidence_refs | 此闭环所有事件ID / 主emission与frame引用 |
| message_id / emission_id / frame_id | 报文身份 / 本次实际发送身份 / 保存的原始字节封装身份；重放复用原帧但新增emission |
| actual_sender_id / claimed_sender_id / receiver_id | 实际发送节点 / 报文声明身份 / 接收端，伪装场景前两者不同 |
| packet_type / waypoint_id / payload_snapshot | 主业务类型 / 目标航点 / 接收端解密或明文载荷；不是攻击者的知识 |
| original_packet_ref / capture_ref / modified_fields | 来源原帧 / 实际捕获 / 字段前后差异；不适用为空值或空对象 |
| sequence_no / timestamp / session_id | 原始安全序号 / 原始产生时间 / 会话 |
| hmac_status / freshness_status / crc_status / encryption_status | 实际算法结果；未到相应处理路径为NOT_CHECKED，不能解释为PASS |
| receive_status | ACCEPTED、REJECTED、SUPPRESSED、BUSINESS_BLOCKED等，不混同链路到达 |
| security_verdict / business_action | 拦截或旁路判定 / 实际任务动作；BYPASSED表示防护未执行 |
| previous_active_waypoint / new_active_waypoint / task_status | 该主闭环前后真实接收端目标与末状态 |
| before / after | 完整开始/结束快照，含15节点、任务历史、计数、攻击者知识 |
| trajectory_ref | 源Run的trajectory键，包含按仿真时间采样的位置、目标、状态、方向 |
| dos_observation | 配置速率、实际到达速率、阈值、窗口及原始到达emission集合 |
| wire_sha256 | 规范化原始封装字节的SHA-256 |

源Run的frames中，wire_b64是完整仿真JSON封装+CRC。Replay原样复用，不因外部发送事件改变认证字节。FDI新增帧，保留原标签并保存前后载荷差异。captures含来源emission、observer_id、时间、帧哈希、readable和observed_payload；Eaves密文捕获不含解密C。公开观察者数据可展示C，但攻击者知识只允许由明文捕获更新。

事件顺序包括：PACKET_GENERATED → PACKET_SENT → LINK_ARRIVED → BUSINESS_RECEIVED → SECURITY_CHECKED → PACKET_ACCEPTED/PACKET_REJECTED → TASK_*。DoS阻断停在业务入口前；接管抑制是独立TASK_SUPPRESSED，不伪称执行。完成时间可能晚于主报文发送时间。

计数全部按源Run累计：

- legitimate/malicious_generated：新帧产生事件；原样Replay没有新原始帧，因此不增加generated，但增加sent。
- *_sent / *_arrived：实际发送emission / 链路成功到达，不是message唯一数。
- *_business_received：通过DoS业务入口后进入应用处理；后续可能被安全拒绝。
- *_accepted：安全和仲裁都放行；*_executed：真实调用任务执行处理并记录TASK_EXECUTING。
- *_rejected：PACKET_REJECTED；不包含接管抑制，后者独立统计。
- dos_business_blocked：未防护阈值触发时合法业务入口阻断。
- takeover_suppressed：合法报文被持续接管仲裁抑制。
- recovered_legitimate_accepted：保护/恢复阶段实际接受的合法航点，不能由恶意包DROP增加。

窃听者跟随是本地任务，无网络注入，因此不记为malicious_sent或malicious_executed网络命令；通过带capture_id的本地TASK_ACTIVATED/EXECUTING证明。

验证器检查哈希、来源代码、100条数量与分类、唯一编号、引用、事件顺序、CRC、FDI原标签、原样Replay、安全与授权计算、DoS边界、独占目标、轨迹、任务完成、密钥泄露扫描；并从配置重新执行全部五Run逐字段比对，无法用改JSON结果冒充真实运行。

## V22.1新增字段及事件（仅061–080）

| 名称 | 含义 |
|---|---|
| operator_stop_event_id | 指向独立操作人员停止事件；停前为空，停后各记录可追溯 |
| OPERATOR_STOP_FOLLOW | operator_id、target_uav_id、previous_task_id、previous_waypoint、position_at_stop、sim_time、stop_reason、result；不是AES模块命令 |
| ATTACKER_ENTER_HOLDING | 关联operator_event_id、实际node_id、停止位置、空运动目标；节点ID可配置 |
| HOLDING | 无活动运动目标，在停止时位置保持；不是瞬移到初始坐标 |
| CANCELLED_BY_OPERATOR | 已取消的原B跟随任务历史状态，不等于网络包REJECTED |
| motion_state=FOLLOWING | 正在执行从明文捕获中产生的本地跟随任务 |
| capture_status=CIPHERTEXT_CAPTURED | 监听者获取了完整密文帧，仅公开元数据及密文可读 |
| plaintext_status=UNAVAILABLE | 语义为PLAINTEXT_UNAVAILABLE，监听者无法获得C明文 |
| decrypt_status=NOT_ATTEMPTED_NO_KEY | 无合法密钥，未尝试合法解密，不记为AES-GCM_AUTH_FAIL |
| previous_position/current_position/current_waypoint | 本条前后监听者实际位置和运动目标；接收者状态仍取before/after.nodes[receiver] |
| ENCRYPTION_ENABLED | 合法通信加密开启，不含停止动作 |
| ENCRYPTED_C_SENT/RECEIVER_DECRYPT_C/RECEIVER_EXECUTE_C | 实际发送、解密成功、执行C事件，均引用真实emission |

061–064被动监听并解析B；065–070本地跟随B；071含加密开启、操作人员停止、HOLD及第一次加密C完整因果链；072–076持续监听密文但不动；077–080停止监听，保持HOLD，03完成C。100条仍是100次主发送，操作人员事件不是伪装的网络攻击包。

manifest.partial_update保存本次替换范围和其他80条规范化字节摘要；四个非Eaves源Run文件和80条原记录序列化字节均与history/V22一致。主验证器仅在内存重算全部Run，不重写其他80条；更新脚本只写eavesdropping.json、records.json和manifest.json。

V22.1安全详情以security_verdict为主要判定，freshness_status只为辅助观察（Replay的主要判定仍是REPLAY_FAIL）。CRC PASS不表示HMAC PASS。Replay的link_sender_id/route是原始封装历史字段，actual_sender_id是本次emission的真实发起者。

## V22.1.1动态事件与图标增量

本版以正式V22.1为基线，历史原文/数据/源码见history/V22.1，历史验证目录verification_v22_1保持原样。
ATTACKER_ENTER_HOLDING同时保存node_id和target_uav_id=config.attacker；RECEIVER_DECRYPT_C及RECEIVER_EXECUTE_C保存node_id=config.receiver、waypoint_id=C。OPERATOR_STOP_FOLLOW字段和实际动作、事件先后顺序不变。前端根据真实字段生成中文说明，例如UAV07进入悬停、UAV15成功解密/开始执行C，不直接显示硬编码节点事件名。

DroneGlyph为原生SVG四旋翼组件，支持sender/attacker/listener/receiver/neutral。全局Eaves角色文字为监听，接收端为接收执行；B名称为合法航点，ACTIVE逻辑不变。图标机头默认沿局部+X，屏幕Y反向，因此东0°、北-90°、西±180°、南90°。零向量时只从当前时刻及之前的真实轨迹寻找最近有效方向，HOLD保持该方向；无运动历史节点采用仅显示用途的初始东向。没有新增后端航向或改变积分算法。

局部图标外接框约44px（含描边约45.9px），朝向适配只缩放图形外接框；全局图标14px。近距离图标采用SVG显示避让并用细灰线连接真实位置点；data-position、轨迹、目标、motion_state、任务状态和所有后端样本不变。位置锚点而非避让图标中心对应真实坐标。

只重新运行并替换061–080；其余80条序列化字节和四个Run文件与V22.1逐字节一致。另以归档V22.1运行时验证三组角色的每个位置、方向、任务状态样本完全相同。
