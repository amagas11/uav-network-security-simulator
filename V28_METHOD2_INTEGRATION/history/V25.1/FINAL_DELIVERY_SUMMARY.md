# V25.1 最终交付入口

基于正式V25的独立播放器修正版。完成后主按钮禁用，明确重播；四阶段从真实起点自动播放，一般导航暂停于起点；首页默认100条队列，五子页默认证据。修复0%同时间戳事件提前显示，后端、七个静态文件、轨迹与地图布局不变。

启动见START_WAYPOINT_OFFLINE100.md；本轮见V25_1_PLAYBACK_SPEC.md、V25_1_ACCEPTANCE.md、V25_1_CHANGELOG.md和verification_v25_1/protection-results.json。V25原交付入口文档保留history/V25/，其他版本报告均为历史证据。

正式ZIP封包后的独立解压、重新安装构建、完整回归和无后端六页播放结果随包外V25_1_PACKAGE_VERIFICATION.zip交付。最终大小、成员数、SHA-256在包外V25.1_SHA256.json，不写入ZIP内部。正式包复验结果以外置summary.json为准，不能用开发目录日志代替。
