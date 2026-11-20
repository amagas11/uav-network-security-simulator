# V28实际移植与共享执行映射

| 文件 | 作用 |
|---|---|
| swarm_sim/rff.py | 固定commit原字节的RffService、8维观测、接收端模板/距离识别 |
| swarm_sim/rff_policy.py | 固定commit原字节的NORMAL/STRICT准入规则 |
| swarm_sim/waypoint_rff_execution.py | V27接收流程的独立扩展适配类；默认钩子与V27完整Run逐字节一致 |
| swarm_sim/waypoint_rff.py | RFF观测、判决、负载证据及共享执行调用 |
| tools/build_method2.py / verify_method2.py | 四组真实运行、80条采样、完整复算与逐观测独立复算 |
| utils/method2Integrity.ts | 独立80条加载器、原字节SHA和证据关联检查 |
| components/WaypointReplay.vue | 四个页面方法切换；KeepAlive保存独立时钟，窃听无第二按钮 |
| views/WaypointOverview.vue | 兼容数据源参数，失活暂停；总览默认方法一不变 |
| components/common/RffEvidence.vue | 当前仿真时刻RFF与共享动作证据 |

真实共享入口全部继承原WaypointRuntime：reject()确定拒绝事件和计数；enter_dos_hold()在真实到达时冻结位置；activate()独占任务仲裁、可信B解除HOLD；advance()实际积分；create/mutate_fdi/attack/send/step_demo沿用原攻击流程。原waypoint_demo.py最终与V27原字节完全相同，原eaves_operator_hold.py与Person-A算法也不变。

接收适配只替换准入和检测策略。不复制方法一判决作为方法二答案。HMAC/新鲜度仍计算作诊断，但SECURITY_CHECKED.enforced=false；基础格式、CRC、载荷格式、授权目的地及作用域独立保留。SHARED_PROTOCOL_CHECKED不能计作RFF检测。

来源实际classify参数名claimed_link_sender_id在适配中承载DIRECT_UAV业务源断言：V27 Frame.link_sender_id是模拟封装记录，不是可用的空中身份断言。额外保留claimed_application_sender与original_frame_link_sender，绝不改wire或假设二层重封装。此映射是假设的直接业务源射频一致性检查，不是证明所有多跳通信可沿用。
