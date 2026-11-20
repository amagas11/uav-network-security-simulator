# V28融合修改清单

原V27与原方法一七JSON均不变。以下为实际产品源码/测试/新数据范围；文档和verification_v28为额外新增证据。未删除原测试。

修改8个产品文件；新增19个产品文件；删除0。

- `v8_platform/UAV-project/UAV-project/scripts/run-presentation-tests.mjs`：编译并执行新增专项，原专项不删除。
- `v8_platform/UAV-project/UAV-project/src/components/WaypointReplay.vue`：四类切换及独立保留状态，窃听不显示第二入口。
- `v8_platform/UAV-project/UAV-project/src/components/common/WaypointDetails.vue`：新增RFF证据，原协议检查保留。
- `v8_platform/UAV-project/UAV-project/src/types/waypoint.ts`：可选RFF证据类型，方法一无需新增字段。
- `v8_platform/UAV-project/UAV-project/src/utils/offlineIntegrity.ts`：为独立80条复用结构校验，默认五类100条不变。
- `v8_platform/UAV-project/UAV-project/src/utils/waypointScene.ts`：RFF拒绝原因独立显示，不冒用HMAC/新鲜度。
- `v8_platform/UAV-project/UAV-project/src/views/WaypointOverview.vue`：方法二独立加载，失活暂停，检测与防护阶段措辞。
- `v8_platform/tools/package_person_a_final.py`：排除历史交付/验证副本，原ASCII打包断言不变。

新增文件：

- `v8_platform/UAV-project/UAV-project/public/waypoint-offline/method2/dos.json`
- `v8_platform/UAV-project/UAV-project/public/waypoint-offline/method2/fdi.json`
- `v8_platform/UAV-project/UAV-project/public/waypoint-offline/method2/manifest.json`
- `v8_platform/UAV-project/UAV-project/public/waypoint-offline/method2/records.json`
- `v8_platform/UAV-project/UAV-project/public/waypoint-offline/method2/replay.json`
- `v8_platform/UAV-project/UAV-project/public/waypoint-offline/method2/spoofing.json`
- `v8_platform/UAV-project/UAV-project/scripts/test-v28-method2.mjs`
- `v8_platform/UAV-project/UAV-project/scripts/verify-v28-browser.mjs`
- `v8_platform/UAV-project/UAV-project/src/components/common/RffEvidence.vue`
- `v8_platform/UAV-project/UAV-project/src/utils/method2Integrity.ts`
- `v8_platform/swarm_sim/rff.py`
- `v8_platform/swarm_sim/rff_policy.py`
- `v8_platform/swarm_sim/waypoint_rff.py`
- `v8_platform/swarm_sim/waypoint_rff_execution.py`
- `v8_platform/tests/test_rff_policy.py`
- `v8_platform/tests/test_rff_profiles.py`
- `v8_platform/tests/test_waypoint_rff.py`
- `v8_platform/tools/build_method2.py`
- `v8_platform/tools/verify_method2.py`

测试验证见verification_v28/round2；代码来源见SOURCE_ORIGIN.json。旧审计与失败原因分别见独立原审计包和FIRST_ROUND_FAILURES.md。正式包不递归携带旧ZIP和历史截图；完整历史仍在原V27及本地V28副本中。
