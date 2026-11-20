# V26 逐文件修改说明

|运行源码|修改及原因|
|---|---|
|src/utils/waypointPresentationLayout.ts（新增）|稳定角色/航点锚点；Run级缓存；任务段连续映射、历史轨迹、M及转折点；示意切线航向。|
|src/components/topology/WaypointMap.vue|统一使用示意映射绘制机体、连线、轨迹、航点和标签；明确攻防示意；原XYZ与显示XY分离。|
|src/components/topology/DroneGlyph.vue|删除随角度变化的fit；固定74×74安全包络；仅旋转。|
|src/utils/waypointScene.ts|新增仅显示用事件对齐采样，修复已证实的Eaves本地激活到下一采样间20ms运动跳变；0%仍返回before。|
|src/components/common/WaypointOutcome.vue|将当前Run传入采样，保持摘要与地图的事件边界一致。|
|src/components/common/WaypointDetails.vue|同上，且技术证据明确当前原始XYZ与非等距布局边界，原始Run不改。|

waypointPlayback、Overview、Replay、offlinePlayback、ClusterCanvas、五个攻击View未修改。后端、数据、主题、航点名称与图形保持。旧真实XYZ投影函数和原66项专项全部保留。

新增test-v26-layout.mjs：48项布局/运动/图标测试；run-presentation-tests.mjs仅增加编译模块和测试入口。verify-v26-browser.mjs保留V25.1全部浏览器流程并加入示意坐标、随机访问、六页一致性和8方向旋翼测试。旧脚本保留；V26测试改为检查固定SVG视口尺寸及单位旋转矩阵，不再要求旋转后的墨迹外接矩形永远相同。

新增verification_v26中的保护、验证、打包辅助工具、日志及截图。README、START、FINAL更新为本版；原入口文件逐字节保存在history/V25.1。文件总数及各摘要见最终差异清单。

首轮缺陷与复测：映射最初遗漏没有即时采样的Eaves首段0.28米，已由真实TASK_EXECUTING边界修复；新增微秒连续性断言由任意距离上限改为真实14m/s与目标距离推导的精确期望；旧浏览器对墨迹外接框的固定宽度断言改为视口与单位缩放分别验证。全部失败日志保留，不删除原真实性断言。
