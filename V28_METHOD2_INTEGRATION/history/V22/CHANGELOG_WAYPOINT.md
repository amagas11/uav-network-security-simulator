# V22 原版与新版差异

基线来自本次上传的V21_FINAL附件。原目录和ZIP没有改动；旧Git历史不改写，不推送main。新增隔离航点路径，保留历史模式。没有删除原有文件或测试。

## 修改的原文件

- `README.md`
- `v8_platform/UAV-project/UAV-project/package-lock.json`
- `v8_platform/UAV-project/UAV-project/package.json`
- `v8_platform/UAV-project/UAV-project/src/components/common/Sidebar.vue`
- `v8_platform/UAV-project/UAV-project/src/components/common/TopBar.vue`
- `v8_platform/UAV-project/UAV-project/src/layouts/AppShell.vue`
- `v8_platform/UAV-project/UAV-project/src/views/OverviewView.vue`
- `v8_platform/UAV-project/UAV-project/src/views/attacks/DosView.vue`
- `v8_platform/UAV-project/UAV-project/src/views/attacks/EavesdroppingView.vue`
- `v8_platform/UAV-project/UAV-project/src/views/attacks/FdiView.vue`
- `v8_platform/UAV-project/UAV-project/src/views/attacks/ReplayView.vue`
- `v8_platform/UAV-project/UAV-project/src/views/attacks/SpoofingView.vue`
- `v8_platform/app/app.py`

## 新增代码、测试与工具

- `v8_platform/app/waypoint_api.py`
- `v8_platform/swarm_sim/waypoint_demo.py`
- `v8_platform/tests/test_waypoint_api.py`
- `v8_platform/tests/test_waypoint_demo.py`
- `v8_platform/tools/build_waypoint_offline100.py`
- `v8_platform/tools/package_waypoint_v22.py`
- `v8_platform/tools/verify_waypoint_offline100.py`
- `v8_platform/UAV-project/UAV-project/scripts/verify-waypoint-browser.mjs`
- `v8_platform/UAV-project/UAV-project/scripts/verify-waypoint-online.mjs`
- `v8_platform/UAV-project/UAV-project/scripts/verify-waypoint-visual.mjs`
- `v8_platform/UAV-project/UAV-project/src/components/WaypointOnline.vue`
- `v8_platform/UAV-project/UAV-project/src/stores/offlinePlayback.ts`
- `v8_platform/UAV-project/UAV-project/src/types/waypoint.ts`
- `v8_platform/UAV-project/UAV-project/src/views/WaypointOverview.vue`
- `v8_platform/UAV-project/UAV-project/src/components/common/WaypointDetails.vue`
- `v8_platform/UAV-project/UAV-project/src/components/topology/WaypointMap.vue`

静态JSON、manifest、说明和验证证据另见SHA256_FILES.json完整清单。

后端原runtime、domain、attacks、network、application_auth、security、mission、traffic和Person-A源码均未修改；app.py仅注册独立API路由。新逻辑位于waypoint_demo.py，与离线生成及在线五页面共享。前端原View主体保留在显式legacy分支；仅默认展示改为航点模式，Shell避免默认在线初始化。新增playwright-core仅用于可复现浏览器验收。
