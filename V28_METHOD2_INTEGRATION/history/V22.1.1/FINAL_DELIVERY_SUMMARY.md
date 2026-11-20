# 无人机网络攻防仿真平台 V22.1.1 最终交付

任务：V22.1.1_UAV_ICON_ROLE_DISPLAY_FIX。基于正式V22.1（SHA-256：9d5af6579da8e3eac6adcac870381907ded3b0a860875a3f37394e785e6f69e4；80,275,480 bytes；849文件），在V22_1_UAV_ICON_ROLE_DISPLAY_FIX独立修改。原V21、V22、V22.1目录与ZIP完整保留；不修改Git历史、不推送main。

本次仅完成通用角色事件、动态中文时间线、监听角色文字、原生四旋翼SVG与方向保持、B名称和交付版本说明。五种攻击算法、8pps DoS、认证算法、接管/恢复、操作人员停止业务、Person-A及离线播放器逻辑均未改。

1. ATTACKER_ENTER_HOLDING、RECEIVER_DECRYPT_C、RECEIVER_EXECUTE_C携带真实动态节点，顺序不变；支持01/02/03、04/07/15、09/12/06完整流程。
2. Eaves全局/局部均显示监听；所有新航点页共用DroneGlyph。四旋翼、四支臂、方向机身、机头及无障碍文字均可见；局部约44–46px，全局14px。
3. 机头按实际direction经地图Y轴反转计算；HOLD读取同一节点截至当前时刻的最后非零方向，回退/刷新不丢失。真实位置、所有运动采样和任务状态与V22.1逐项一致。图标避让用灰线连接真实位置点，不更改地图坐标。
4. B统一称“合法航点”，ACTIVE仍由后端任务决定。只运行新的Eaves场景并替换061–080；其他80条原序列化字节、四个源Run文件完全不变。
5. 后端580通过（原574+新增6），Person-A37通过；受影响子集84通过（包含在580内）；前端新增6通过、原11闭环脚本通过、type-check/build通过。三种尺寸实际生产浏览器、离线100条访问/播放控制、在线三组动态角色完整20条及其他四页均有本次证据。

权威本次证据位于verification_v22_1_1；原verification、verification_v22_1不变。被替换的V22.1源码、数据、文档归档history/V22.1；旧版报告数字不是本次新增测试数字。逐文件原因见CHANGELOG_WAYPOINT.md；文件增改清单见verification_v22_1_1/changed-files.json。

最终文件：无人机网络攻防仿真平台_V22.1.1.zip。包内SHA256_FILES.json验证除自身外每个文件；ZIP最终SHA-256、大小、文件数和正式ZIP独立解压复验在包外提供，避免自引用。保留完整历史失败日志；本次最终未解决功能失败见验收报告。不宣称真实硬件或全新机器离线安装已验证。

启动首页（无需FastAPI）：

```powershell
cd v8_platform/UAV-project/UAV-project
npm ci
npm run build
npm run preview -- --host 127.0.0.1 --port 4188 --strictPort
```

访问http://127.0.0.1:4188/。在线页另开终端进入v8_platform，按START_WAYPOINT_OFFLINE100.md安装Python依赖，然后执行 `python -m uvicorn app.app:app --host 127.0.0.1 --port 8114`。
