# V25 逐文件修改记录

后端核心、原有测试断言、依赖定义及100条数据均不改。原文件删除0。

|修改文件|原因|
|---|---|
|`FINAL_DELIVERY_SUMMARY.md`|V25交付入口，原V24文档归档|
|`README.md`|当前版本入口与统一数据说明|
|`START_WAYPOINT_OFFLINE100.md`|六页面只启动前端的实际命令及复验命令|
|`v8_platform/UAV-project/UAV-project/scripts/run-presentation-tests.mjs`|编译共享回放工具并纳入17项新增测试|
|`v8_platform/UAV-project/UAV-project/src/components/common/Sidebar.vue`|正式侧栏移除模式状态，历史模式保留|
|`v8_platform/UAV-project/UAV-project/src/components/common/TopBar.vue`|正式顶部不显示模式标签|
|`v8_platform/UAV-project/UAV-project/src/components/topology/WaypointMap.vue`|统一航点名称/圆形标记、真实集群画布、稳定高度及隐藏尺寸保护|
|`v8_platform/UAV-project/UAV-project/src/stores/offlinePlayback.ts`|复用统一数据加载与独立回放状态|
|`v8_platform/UAV-project/UAV-project/src/utils/waypointScene.ts`|M名称统一为中途悬停位置，业务术语保持航点|
|`v8_platform/UAV-project/UAV-project/src/views/attacks/DosView.vue`|五攻击View默认挂载WaypointReplay，legacy保持原分支|
|`v8_platform/UAV-project/UAV-project/src/views/attacks/EavesdroppingView.vue`|五攻击View默认挂载WaypointReplay，legacy保持原分支|
|`v8_platform/UAV-project/UAV-project/src/views/attacks/FdiView.vue`|五攻击View默认挂载WaypointReplay，legacy保持原分支|
|`v8_platform/UAV-project/UAV-project/src/views/attacks/ReplayView.vue`|五攻击View默认挂载WaypointReplay，legacy保持原分支|
|`v8_platform/UAV-project/UAV-project/src/views/attacks/SpoofingView.vue`|五攻击View默认挂载WaypointReplay，legacy保持原分支|
|`v8_platform/UAV-project/UAV-project/src/views/WaypointOverview.vue`|共享100/20条页面、独立速度/进度、阶段和队列统一|

新增运行源码：WaypointReplay.vue（family共享入口）、ClusterCanvas.vue（15机SVG示意）、waypointPlayback.ts（唯一验证数据源、独立时钟）。新增test-v25-replay.mjs（17测试）、verify-v25-browser.mjs（六模式真实浏览器验收）和package_waypoint_v25.py（独立封包）。verification_v25保存审计工具、日志、失败记录、截图和保护结果；history/V24保存旧入口文档。新增四份V25规格/验收/数据/修改说明。

全部新增/修改/删除路径及SHA-256由verification_v25/file-diff.json提供；其中大量新增是两轮截图，不能把截图数量当作源码修改数量。SHA256_FILES.json为封包时更新的清单。所有代码变化按前端46测试、11闭环、类型/构建和真实浏览器复验；后端以614+独立37测试及离线/Replay验证确认不受影响。
