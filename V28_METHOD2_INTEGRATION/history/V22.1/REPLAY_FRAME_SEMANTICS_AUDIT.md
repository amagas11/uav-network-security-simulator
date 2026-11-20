# V22.1 Replay专项语义核查

结论：V22 WAYPOINT_DEMO采用**完整仿真Frame原样重放，实际发送事件独立记录**。本次没有修改Replay后端、Frame定义或081–100数据。

核查入口：`swarm_sim/domain.py:Frame`、`swarm_sim/waypoint_demo.py`的register/decode/capture/attack/send/receive、`application_auth.py:canonical_mac_data`及封存`replay.json`。可复算报告：`verification_v22_1/replay-audit.json`；命令：在v8_platform执行`python tools/audit_replay_semantics.py`。

| 对象 | 本场景真实语义 |
|---|---|
| 原始Message | 源节点构造的应用任务；签名后生成Frame。没有独立导出的应用报文wire编码层 |
| Frame.link_sender_id / link_id / route | 原始生成封装中的发送节点/链路/路由描述；原A为1、link-1-3、[1,3]。在原样重放时保留历史字段 |
| frames[frame_id].wire_b64 | 完整canonical JSON Frame + CRC-16-ARC封装。重放引用同一frame_id，字节完全相同 |
| emission_id | 每次发送的新身份；未写回原始Frame，也不改变认证输入 |
| emissions.actual_sender_id / receiver_id | 本次仿真发送者2、接收者3；send将此事件放入实际到达队列 |
| LINK_ARRIVED.actual_sender_id | 接收处理观察到的本次发起节点2，与emission一致；不是通过原始声明身份推断 |
| claimed_src_id | 原应用声明1，供HMAC身份校验；HMAC PASS后仍因历史序号重复拒绝 |

逐条报告列出六次重放的原/重放wire SHA-256、应用字段投影SHA-256、实际MAC输入SHA-256、emission和接收event引用。三组哈希分别相等。

“应用字段投影哈希”是对保存的完整应用字段进行规范化序列化后的审计摘要；“MAC输入哈希”使用现有canonical_mac_data。二者不能冒充厂家应用协议的独立wire哈希。完整Frame原字节哈希才是本模型直接保存的传输封装证据。

当前模型没有真实二层重新封装、射频发射或厂家二进制报文适配。独立emission是仿真事件元数据，不是另一个已实现的二层wire包。界面因此并列显示“本次发送节点”和“原始Frame字段”，不将历史Frame.link_sender_id误当成本次发射者。无法据此声称真实无线硬件协议完全建模。
