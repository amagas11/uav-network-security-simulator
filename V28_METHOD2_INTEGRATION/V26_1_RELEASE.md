# 无人机网络攻防仿真平台 V26.1

基于正式V26的显示文字专项修复。运行源码只修改 `v8_platform/UAV-project/UAV-project/src/components/topology/WaypointMap.vue`，不改变任何攻击机制、坐标、示意运动映射、播放器、SVG、集群模型、数据或依赖。

## 三处修复

- DoS接收机：`UAV编号 · 中途悬停`，删除第二行，标签24 CSS px高；原双行标签保持40 CSS px高。空副标题不渲染，主文字垂直居中。宽高仍交给原placeLabels计算，连接线继续使用原示意位置。
- M：第一行仍为“中途悬停位置M”；悬停时第二行“正在悬停”，解除悬停后“此前悬停位置”。真实事件位置和暂停图形保留。验收发现恢复后M原来不在标签障碍列表，现仅将该标记半径加入已有避让，防止文字盖住M。
- Eaves：第二行改为“人工停止跟随”；同时必须存在当前时间以前、目标节点匹配的OPERATOR_STOP_FOLLOW事件。不提前显示，不解释成AES自动停止。

## 修改边界与证据

七个静态JSON原字节不变，五类后台代码不变；仅更新项目级SHA256_FILES.json以记录实际代码/测试/文档增量。原有114个前端专项及11个闭环脚本未修改。新增 `scripts/verify-v261-labels.mjs` 使用原记录检查456个标签状态点，覆盖六页、三种分辨率及0/25/50/100%时间位置、空行、尺寸、M避让、人工停止因果、缩放复位和总览/子页一致性。

`verification_v26_1/` 保存本轮开发日志、真实Chrome截图、保护报告、逐文件差异及可复现验证/打包脚本。round1和labels-diagnostic记录已发现的M遮挡与SVGMatrix精度读取问题，保留原始失败记录；最终结果以round2及外置正式解压证明为准。精度测试改读SVG原始transform字符串，没有放松原坐标容差或改数据。

正式ZIP的SHA-256、成员数以及正式解压后的安装、构建、六页Chrome结果另附在ZIP外的交付证明中，避免自引用哈希。历史V26文档、日志和截图原样保留，不能将历史记录当作本轮结果。

## 启动

解压到独立目录，进入 `v8_platform/UAV-project/UAV-project`：

```powershell
npm ci
npm run build
npm run preview -- --host 127.0.0.1 --port 4190 --strictPort
```

访问 `http://127.0.0.1:4190/`。六个正式页面均无需FastAPI。端口被占用时换一个空闲端口，不终止其他版本服务。

## 本轮验证入口

```powershell
# 项目根目录：安装依赖、前后端回归、生产preview及Chrome，输出至新目录
python verification_v26_1/verify.py --install --backend --out verification_v26_1/local-check --port 4192
```

独立运行新增标签测试：在前端目录，设置WAYPOINT_PREVIEW_URL为本版生产preview地址、V261_EVIDENCE为新的证据目录，执行 `node scripts/verify-v261-labels.mjs`。脚本使用Windows已安装Chrome；其他系统需配置对应浏览器路径，本轮未声称跨平台视觉验证。
