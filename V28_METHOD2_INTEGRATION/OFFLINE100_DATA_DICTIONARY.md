# V24 离线100条数据增量字典

原字段完整说明见history/V23/OFFLINE100_DATA_DICTIONARY.md。records.json仍为001–100，每类20，分别关联五个独立Run的真实Frame、emission、事件、轨迹与状态。浏览器按manifest验证六文件SHA-256及所有关联，失败禁止播放。

新增配置：initial_positions（sender/attacker/receiver的真实XYZ米）；dos_hold_enabled（模拟失联安全悬停开关）。

新增任务状态DOS_HOLDING；旧任务历史PAUSED_BY_DOS；snapshot.nodes[*].dos_hold保存进入事件、进入时刻、旧任务和真实停止位置。sample.nodes[*].motion_state明确运动状态。

DOS_THRESHOLD_REACHED、DOS_HOLD_ENTERED字段：event_id、sim_time、receiver_id/node_id、observed_pps、threshold_pps、previous_task_id、previous_waypoint、previous_task_status、position_at_hold、hold_reason、protection_enabled、emission_id。

DOS_HOLD_RELEASED字段：event_id、sim_time、receiver_id/node_id、hold_event_id、emission_id、position、waypoint_id。必须关联已接受的可信新B，不由防护开关直接触发。

M只由position_at_hold映射为显示标记，不加入waypoints，不产生独立任务。HOLD期间current_waypoint仍保留暂停的A用于历史，current_task_status明确DOS_HOLDING，前端不得标A为正在执行。

Eaves通用事件ATTACKER_ENTER_HOLDING、RECEIVER_DECRYPT_C、RECEIVER_EXECUTE_C及OPERATOR_STOP_FOLLOW均保留；监听者无密钥显示CIPHERTEXT_CAPTURED / UNAVAILABLE / NOT_ATTEMPTED_NO_KEY。

本次五个真实初始布局均变化，因此五Run、100记录及manifest全部由生成脚本重建。原V23数据逐字节保存在history/V23/v8_platform/UAV-project/UAV-project/public/waypoint-offline/v1/，不覆盖历史。
