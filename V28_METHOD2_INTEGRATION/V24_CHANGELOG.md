# V24 修改原因与验证

|文件/范围|原因与修改|验证|
|---|---|---|
|swarm_sim/waypoint_demo.py|按真实洪泛到达触发中途HOLD；可信B才释放；三角色真实分离布局；状态闭合|34新增测试+完整614+真实Run验证|
|swarm_sim/eaves_operator_hold.py|仅生成版本元数据，Eaves业务不变|Person-A及Eaves回归、Chrome人工停止|
|tools/build_waypoint_offline100.py|统一调用真实Eaves扩展，五类新布局生成|100条验证与原数据归档|
|tools/verify_waypoint_offline100.py|增加M/HOLD/原A暂停一致性|真实再运行、引用、安全计算|
|tests/test_v24_dos_hold.py|新增DoS及时停止、可信B、边界、动态角色、布局验证|34通过|
|tests/test_eaves_operator_hold.py、test_v2211_role_events.py|历史80条/旧源码不可变断言针对完整V23归档，原断言不删除|614通过|
|src/components/topology/WaypointMap.vue|移除距离缩小，40屏幕像素、真实M、HOLD不画执行A、地图高度|三分辨率全100/全部在线、连续过程截图|
|src/utils/waypointScene.ts|DoS结果、视口布局、HOLD前最后步平滑积分|专项29+真实Chrome|
|src/utils/waypointPresentation.ts、types/waypoint.ts|悬停无障碍语义、配置类型、中文攻击名|type-check|
|src/components/WaypointOnline.vue|在线独立6秒/五档、清开发标识、快进|五档真实等待、五页暂停/清理|
|src/views/WaypointOverview.vue|真实四阶段导航、清版本小字|20导航+100完整播放|
|src/components/common/WaypointDetails.vue|M/暂停状态、DoS事件、技术码折叠、操作员中文|五类四阶段+完整证据保留|
|src/components/common/TopBar.vue、Sidebar.vue|清新模式开发字、保留legacy|六新页面+五legacy入口|
|vite.config.ts|可显式配置API端口，避免混用旧后端|独立4189/8115|
|scripts/run-presentation-tests.mjs、test-v222-presentation.mjs、test-v24-presentation.mjs|引入7新增验证，更新DoS显示要求，转译只改import|29专项、11闭环|
|scripts/verify-v24-browser.mjs、verify-v24-interaction.mjs|全矩阵/真实播放/变速/坐标/40px/连续截图|结构化浏览器结果|
|public/waypoint-offline/v1/*|五类真实位置变更及DoS业务变更，真实重生成100条+来源Run+manifest|后端重新运行逐证据复算、浏览器SHA|
|README、START、SPEC、数据字典、验收与本轮报告|说明实际V23关系、V24启动、HOLD抽象和真实测试口径|源码与日志核对|
|history/V23/*|保留旧数据、文档、旧断言/旧源码证据|原始字节SHA|
|verification_v24/*、tools/package_waypoint_v24.py|本轮日志、截图、保护报告、可复现独立封装|正式ZIP独立解压复验另附|

精确文件路径、原/新SHA、新增/修改/删除数量见verification_v24/file-diff.json，SHA256_FILES.json列出全部交付文件（自身除外）。不存在原版删除，开发失败日志也保留。脚本只在独立版本工作；正式包自身SHA在包外。
