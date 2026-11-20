# 无人机网络攻防仿真平台 V22.2

独立版本：V22_2_VISUAL_FINAL_CANDIDATE。唯一基线为指定SHA-256的正式V22.1.1；四个历史目录和ZIP保持不变。

总览与五个在线页面统一为紧凑控制、醒目业务摘要、约62%真实位置地图和38%证据区。总览右侧证据/100条队列切换，三机默认、15机展开；四旋翼与HOLD航向保留，移除机体避让偏移，只移动标签。安全字段和最终原始证据分层，当前时刻与本条最终结果明确区分。

浏览器验证六文件SHA-256及记录/Run/事件/帧/轨迹关系；失败禁止播放。Node正式测试命令兼容实际测试的20.19、22.12、22.16和24.19。后端、密码算法、DoS8、操作人员停止和100条数据完全不变。

实际测试、两轮浏览器与逐图结果仅在VISUAL_ACCEPTANCE_REPORT.md汇总；逐文件清单见V22_2_CHANGELOG.md，数据保护见V22_2_DATA_INTEGRITY_REPORT.md。完整日志与截图在verification_v22_2；历史报告归档history/V22.1.1。正式ZIP的SHA、大小、文件数与独立解压复验另附包外文件，不能由开发目录测试替代。

启动以START_WAYPOINT_OFFLINE100.md为准。最短首页启动：进入v8_platform/UAV-project/UAV-project，npm ci，npm run build，npm run preview -- --host 127.0.0.1 --port 4188 --strictPort。首页不需要FastAPI；在线后端在v8_platform执行python -m uvicorn app.app:app --host 127.0.0.1 --port 8114。
