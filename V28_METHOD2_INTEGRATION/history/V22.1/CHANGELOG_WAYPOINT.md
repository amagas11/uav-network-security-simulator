# V22.1逐文件变更

基线V22。只有Eaves后端编排改变；另外四类后端、认证算法和80条记录不变。原版变更记录见history/V22/CHANGELOG_WAYPOINT.md。

| 修改文件 | 原因与验证 |
|---|---|
| `v8_platform/app/waypoint_api.py` | Eaves默认选择新隔离配置；新增独立操作人员停止入口，其他四类运行时不变。API回归及在线按钮验证。 |
| `v8_platform/tools/verify_waypoint_offline100.py` | 识别V22.1 Eaves，验证操作顺序、精确HOLD和80条/四文件原字节保持；历史V22验证保留。 |
| `v8_platform/UAV-project/UAV-project/src/components/topology/WaypointMap.vue` | 增加真实UAV01和通信/捕获线、HOLD标记、任务与拒绝状态提示，修复标签裁切；三尺寸截图和DOM验证。 |
| `v8_platform/UAV-project/UAV-project/src/components/common/WaypointDetails.vue` | 主要安全判定/辅助诊断分层；操作时间线、停止来源和位置、密文不可读及Replay两层字段说明。 |
| `v8_platform/UAV-project/UAV-project/src/components/WaypointOnline.vue` | 增加停止跟随按钮并调用后端，修正窃听文案；五页完整在线回归。 |
| `v8_platform/UAV-project/UAV-project/src/types/waypoint.ts` | 新增可选操作/监听/运动字段，兼容未改的其他80条数据。 |
| `v8_platform/UAV-project/UAV-project/src/views/WaypointOverview.vue` | 版本标签V22.1，播放器逻辑未改。 |
| `v8_platform/UAV-project/UAV-project/public/waypoint-offline/v1/eavesdropping.json` | 由新后端真实运行替换20条窃听及因果证据。 |
| `v8_platform/UAV-project/UAV-project/public/waypoint-offline/v1/records.json` | 仅替换061–080，其余80条序列化字节保持。 |
| `v8_platform/UAV-project/UAV-project/public/waypoint-offline/v1/manifest.json` | 更新Eaves来源Run、生成代码哈希、文件哈希、局部更新追溯。 |
| `START_WAYPOINT_OFFLINE100.md` | 更新V22.1启动、局部更新命令、在线手动/脚本操作的区别。 |
| `WAYPOINT_DEMO_SPEC.md` | 仅更新版本来源和Eaves业务语义，说明历史配置边界。 |
| `OFFLINE100_DATA_DICTIONARY.md` | 新增操作停止/HOLD/密文不可读字段及20条覆盖定义。 |
| `WAYPOINT_ATTACK_VERIFICATION.md` | 新增本次独立验收，历史结论保留并标明历史测试口径。 |
| `FINAL_DELIVERY_SUMMARY.md` | 替换过时V21总结为V22.1实际交付；旧文件完整归档。 |
| `CHANGELOG_WAYPOINT.md` | 记录本次逐文件修改及验证，原变更记录归档。 |
| `SHA256_FILES.json` | 打包时重算整个交付内容的文件摘要；原V22清单归档。 |

新增源码：swarm_sim/eaves_operator_hold.py（独立操作及本地任务HOLD）；tools/update_eaves_offline20.py（仅20条更新）；tools/audit_replay_semantics.py（只读Frame及认证输入核查）；tools/package_waypoint_v22_1.py（独立打包、不覆盖）；tests/test_eaves_operator_hold.py（20项新增测试）；前端scripts/verify-v22-1-{browser,fixes,online,online-sizes}.mjs（真实浏览器独立记录）。新增REPLAY_FRAME_SEMANTICS_AUDIT.md及verification_v22_1日志、截图、基线清单；新增history/V22保留被替换原始数据和文档。源代码路径均在v8_platform内，前端脚本在UAV-project/UAV-project内。

原有任何测试未删除、修改或跳过。全部新增/修改文件明细及数量见verification_v22_1/changed-files.json（不包含node_modules、dist、缓存）。新增文件数量包含证据和历史归档，不将截图数量冒充源码改动数量。
