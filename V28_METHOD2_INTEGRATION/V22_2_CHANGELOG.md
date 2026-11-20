# V22.2 逐文件修改

相对正式960成员基线：修改14，新增620，删除0。新增包括历史归档、测试日志和截图；不将它们全部称为功能源文件。完整新增列表在verification_v22_2/changed-files.json。

| 原文件 | 修改原因 |
|---|---|
| CHANGELOG_WAYPOINT.md | 本版说明与当前证据入口；原文历史归档保留 |
| FINAL_DELIVERY_SUMMARY.md | 本版说明与当前证据入口；原文历史归档保留 |
| README.md | 本版说明与当前证据入口；原文历史归档保留 |
| START_WAYPOINT_OFFLINE100.md | 本版说明与当前证据入口；原文历史归档保留 |
| v8_platform/UAV-project/UAV-project/package.json | 正式test:presentation命令；依赖未改 |
| v8_platform/UAV-project/UAV-project/src/components/common/WaypointDetails.vue | 业务/安全/原始证据分层，按真实事件时间显示 |
| v8_platform/UAV-project/UAV-project/src/components/topology/WaypointMap.vue | 真实机体坐标、标签避让、固定视口、三机/15机、时间同步、HOLD和轨迹 |
| v8_platform/UAV-project/UAV-project/src/components/WaypointOnline.vue | 统一视觉、请求/定时器/失败隔离、原操作入口保留 |
| v8_platform/UAV-project/UAV-project/src/layouts/AppShell.vue | 仅新模式增加样式作用域，legacy启动不变 |
| v8_platform/UAV-project/UAV-project/src/stores/offlinePlayback.ts | 浏览器原字节校验、失败禁播、页面时间独立 |
| v8_platform/UAV-project/UAV-project/src/types/waypoint.ts | 补充既有数据字段类型，无后端数据变更 |
| v8_platform/UAV-project/UAV-project/src/views/WaypointOverview.vue | 统一视觉、证据/队列切换、时序滑块和控制 |
| WAYPOINT_ATTACK_VERIFICATION.md | 本版说明与当前证据入口；原文历史归档保留 |
| SHA256_FILES.json | 封存本版全部实际文件哈希 |

新增功能源码：waypointScene.ts（当前时刻与摘要、映射与标签布局）、offlineIntegrity.ts（原字节与关联验证）、WaypointOutcome.vue（主业务结果）、waypoint.css（隔离视觉规范）。新增测试：run-presentation-tests.mjs、test-v222-presentation.mjs、verify-v222-browser.mjs；新增打包和复验工具不更改业务。DroneGlyph.vue、waypointPresentation.ts、五个攻击View分支、路由、后端全部保持原字节。

验证方法：前端22项、原11闭环、类型/构建、四个Node版本、两轮真实Chrome、后端580/Person-A37、数据与历史逐文件哈希；详见当前验收报告。历史失败日志保留。
