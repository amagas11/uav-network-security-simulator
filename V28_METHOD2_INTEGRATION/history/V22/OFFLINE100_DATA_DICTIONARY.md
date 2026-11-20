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
