# V25.1 逐文件变更

## 运行源码（5个文件）

前缀：`v8_platform/UAV-project/UAV-project/`。

|文件|修改原因与验证|
|---|---|
|src/utils/waypointPlayback.ts|增加明确导航API、started/playLabel、完成后禁止普通重播、阶段起点提交与过期意图取消。单元测试检查完成/重播/边界/时钟/速度/阶段。|
|src/views/WaypointOverview.vue|完成按钮禁用，导航连接新API，阶段自动播放，首页默认队列，容器内滚动。六页浏览器测试检查实际DOM、当前行和路由隔离。|
|src/utils/waypointScene.ts|0%使用before，不让相同时间戳的后续本条事件提前发生。100条×五进度及Eaves同时间戳专项。|
|src/components/common/WaypointDetails.vue|向事件查询传入当前记录，确保0%事件与地图一致；最终证据仍完整可查看。|
|src/components/topology/WaypointMap.vue|只修复0%同时间戳轨迹与HOLD事件选择。未修改模板、样式、图形和布局。三分辨率端点与中间状态回归。|

## 测试与工具

- scripts/run-presentation-tests.mjs：加入新增专项，不改变TS兼容构建方法。
- scripts/test-v24-presentation.mjs：原阶段定位检查由seek改为playFrom，仍要求来源为真实family+phase首条。
- scripts/test-v25-replay.mjs：原记录导航改用seekStart；全部17项保留，数据相等与时钟断言保留。
- scripts/test-v251-playback.mjs（新增）：20项，原46项共66项。包含每条记录0/25/50/75/100%真实性与同时间戳事件边界。
- scripts/verify-v25-browser.mjs：旧终点验收显式拖至100%；阶段验收改为自动起点播放。保留原matrix/playback/controls/motion/interaction/tamper，新增samples/navigation/flow。
- verification_v25_1/protect_versions.py：只读核验历史ZIP、目录、后端与静态数据；不生成仿真数据。
- v8_platform/tools/package_waypoint_v251.py（新增）：独立封包、逐文件摘要、ZIP完整性和外置ZIP摘要。

README、启动说明和最终入口更新为V25.1，原件另存history/V25。新增本规格、变更、验收报告和独立日志截图。全部旧日志与首次失败记录保留；失败原因分别为旧seek断言、浏览器测试误把status字段当motion_state、保护工具把附件目录当源码目录。均修正对应检查并复测，没有删除真实性断言。

实际新增/修改/删除文件总数及每个文件摘要见verification_v25_1/file-diff.json；大量新增文件是本轮截图和测试日志，不是功能扩展。正式包独立解压日志在包外验证附件，不能与开发目录日志混用。
