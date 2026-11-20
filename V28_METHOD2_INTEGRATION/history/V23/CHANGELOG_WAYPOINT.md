# V22.2 增量修改

本次只改新航点前端、浏览器完整性检查及相关测试/交付工具。后端580、Person-A37、前端专项22和原11闭环脚本通过；数据原字节不变。当前逐文件变化见V22_2_CHANGELOG.md，当前验收见VISUAL_ACCEPTANCE_REPORT.md。

---

以下为V22.1.1及更早历史验证，保留原文，不代表本次新增测试数量。

# V22.1.1逐文件增量修改

基线为正式V22.1；其完整修改记录原样归档history/V22.1/CHANGELOG_WAYPOINT.md。下列路径以项目根目录为基准。F表示v8_platform/UAV-project/UAV-project；B表示v8_platform。未列出的原源码保持不变；完整增改数量由verification_v22_1_1/changed-files.json给出（证据与源码分开列出）。

| 修改文件 | 原因、范围与验证 |
|---|---|
| B/swarm_sim/eaves_operator_hold.py | 三个固定编号事件改为角色通用事件，补齐动态node/target/waypoint；独立版本与Run ID。没有修改停止业务及运动；三组配置与旧类逐采样完全相同。 |
| B/tests/test_eaves_operator_hold.py | 仅三种事件名引用替换为新契约，原断言全部保留；20项通过。原文件归档。 |
| B/tools/verify_waypoint_offline100.py | 新事件顺序/节点字段检查，80条不变对比基线指向V22.1；真实重跑与哈希复算通过。 |
| B/tools/update_eaves_offline20.py | 局部更新来源改为正式V22.1 ZIP哈希；原20条更新机制不变，四Run和80条字节断言通过。 |
| F/src/components/topology/WaypointMap.vue | 共用四旋翼图标、动态角色、B合法航点、实际方向及HOLD保持；44px显示与避让线保护重叠节点可读性。位置/轨迹/任务不变，三分辨率浏览器验证。 |
| F/src/components/common/WaypointDetails.vue | 通用事件映射真实节点中文说明，保留operator与详情字段；三组在线角色及离线时间线验证。 |
| F/src/views/WaypointOverview.vue | 仅V22.1.1版本标签，不改播放器。 |
| F/public/waypoint-offline/v1/eavesdropping.json | 新Eaves真实运行20条及证据，新通用事件，停止位置与轨迹不变。 |
| F/public/waypoint-offline/v1/records.json | 仅061–080替换，其他80条原序列化字节不变。 |
| F/public/waypoint-offline/v1/manifest.json | 新Eaves Run、生成版本/时间、基线与文件/源码哈希；其他四Run不变。 |
| README.md | 标题与首段V22.1.1，旧V21说明明确历史。 |
| START_WAYPOINT_OFFLINE100.md | 新版本/目录与新增测试命令；启动方式不变。 |
| FINAL_DELIVERY_SUMMARY.md | 当前版本实际增量与验收，不再混用旧总结；原文已归档。 |
| WAYPOINT_DEMO_SPEC.md | 通用事件与图标方向/显示坐标边界；无业务算法变更。 |
| OFFLINE100_DATA_DICTIONARY.md | 通用事件、动态node_id/target_uav_id/waypoint_id定义。 |
| WAYPOINT_ATTACK_VERIFICATION.md | 新增本次实际验证表，原历史报告标明历史并完整保留。 |
| CHANGELOG_WAYPOINT.md | 本逐文件增量说明，旧文归档。 |
| SHA256_FILES.json | 打包时重算交付文件摘要，原摘要归档。 |

新增功能/测试/工具文件：

| 新增文件 | 用途 |
|---|---|
| F/src/components/topology/DroneGlyph.vue | 本地原生SVG四旋翼，角色色、方向、可访问名称，不加载外部图片。 |
| F/src/utils/waypointPresentation.ts | 角色/事件中文/方向保持纯展示函数，不读取未来轨迹。 |
| B/tests/test_v2211_role_events.py | 6项：三组动态角色、原运动全样本等价、80条和四Run字节一致、算法与历史证据保护。 |
| F/scripts/test-v2211-presentation.mjs | 6项：四向角度、HOLD/回退/未来隔离、角色、动态事件、operator与可访问标签。 |
| F/scripts/verify-v2211-browser.mjs | 无FastAPI生产浏览器三尺寸69关键点、100条访问、方向与HOLD、回退/刷新/切页截图。 |
| F/scripts/verify-v2211-online.mjs | 三组角色×三尺寸完整Eaves，手动停止、动态事件/机头/HOLD、其他四在线页面。 |
| B/tools/package_waypoint_v22_1_1.py | 独立ZIP及文件哈希，拒绝覆盖已有包；ZIP哈希只写外部。 |

新增verification_v22_1_1为本次日志、浏览器截图、基线/版本保护及差异清单；新增history/V22.1只归档被替换原件。其文件数不是源码修改数。原测试没有删除/跳过或降低断言；唯一旧测试修改是本任务明确要求的三个事件类型引用。
