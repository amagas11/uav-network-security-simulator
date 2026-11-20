# V22.1.1 航点与离线100条演示启动

将本次 `无人机网络攻防仿真平台_V22.1.1.zip` 解压到独立目录。开发副本名为 `V22_1_UAV_ICON_ROLE_DISPLAY_FIX`，交付包内部顶层目录为 `无人机网络攻防仿真平台_V22.1.1`。不要与旧V22预览版或V21合并。

环境：Python 3.10以上（本次3.13验证），Node.js 20.19或22.12以上（本次24.19验证）。所有命令从本版根目录开始。

## 只播放首页：不需要Python或FastAPI

```powershell
Set-Location .\v8_platform\UAV-project\UAV-project
npm ci
npm run build
npm run preview -- --host 127.0.0.1 --port 4188 --strictPort
```

访问 http://127.0.0.1:4188/ 。数据已经封存，按开始播放即可。默认3秒一条，可选1.5/2/3/4/5秒。暂停冻结位置和播放进度，前后条仅定位已保存状态。刷新回到未播放，切换页面暂停播放。

## 五个在线航点页面

在另一个PowerShell终端从本版根目录执行：

```powershell
Set-Location .\v8_platform
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
python -m pip install -r ..\person_a_crypto\upstream\requirements-crypto.txt
python -m uvicorn app.app:app --host 127.0.0.1 --port 8114
```

前端仍使用4188。打开 `/spoofing`、`/fdi`、`/dos`、`/eavesdropping`、`/replay`，选择三个不同UAV后点击“启动新航点场景”。每次启动建立独立WAYPOINT_DEMO Run，20个主记录依次经过四阶段。暂停后可逐条推进。参数更改在启动新场景时生效。

“V21历史模式”链接使用 `?mode=legacy`，保留旧GCS/Leader/Follower、遥测、SKG、原仿真控制与接口。它与新的航点模式语义不同。首页默认绝不初始化该在线Run。

## 重新生成与验证（开发时才运行）

在 `v8_platform` 下：

```powershell
python -m tools.update_eaves_offline20
python tools/verify_waypoint_offline100.py
python -m pytest -q
python -m compileall -q swarm_sim app tools
```

本版只局部重建Eaves 061–080；其他80条及四个Run文件保持原始字节。旧build_waypoint_offline100.py仅用于历史V22复现，不用于V22.1更新。修改生成逻辑后需重新生成再校验；播放、刷新、速度切换均不调用这两个脚本。前端生产包需要重新build才使用新数据。

前端目录下执行 `npm run test:closure`、`npm run type-check`、`npm run build`。浏览器回归脚本为 `scripts/verify-v22-1-browser.mjs`（前端4188已启动、后端未启动）及 `scripts/verify-v22-1-online.mjs`（后端8114已启动）。默认使用本机Chrome，可用 `CHROME_PATH` 指定可执行文件。

停止服务：在各自终端按Ctrl+C。不要结束不属于本版的服务。端口占用时自行选择空端口；更改后端端口须同步修改Vite代理并重启前端。

本包不含node_modules、Python虚拟环境和真实私钥。首次安装需要联网。本次验证在现有Windows开发机进行，不宣称完成全新机器离线安装。

## V22.1操作人员停止跟随

在线窃听场景在第10条完成后，点击“停止UAV02跟随”：后端先记录ENCRYPTION_ENABLED，再调用独立operator_stop_follow，保存真实停止位置、取消B任务并进入HOLDING，然后继续发送加密C。按钮支持所选攻击节点ID。若直接推进第11条，确定性演示操作脚本会调用同一个业务函数，并记录operator:demo-script；手动按钮记录operator:ui。AES函数不隐式发出停止指令。

独立入口：POST /api/waypoint/runs/{token}/operator-stop-follow，JSON为{"operator_id":"operator:ui"}；仅允许窃听Run第10条后的FOLLOWING状态，重复或越阶段请求返回409。首次操作后，再调用/step实际发送C。

新增测试：python -m pytest -q tests/test_eaves_operator_hold.py（在v8_platform）。专项浏览器：node scripts/verify-v22-1-fixes.mjs（前端目录，生产preview4188，FastAPI未启动）。Replay核查：python tools/audit_replay_semantics.py。

当前默认在线Eaves使用EavesOperatorHoldRuntime；原WaypointRuntime的V22历史窃听语义保留用于历史测试/数据复现。不要以历史类直接构造的旧Run冒充V22.1新演示。

## V22.1.1专项验证

运行命令和端口不变；操作人员停止业务不变。本次只使用通用角色事件、动态中文显示及原生四旋翼SVG。
在v8_platform执行 `python -m pytest -q`、`python tools/verify_waypoint_offline100.py`、`python tools/audit_replay_semantics.py`。
在前端目录执行 `node --test scripts/test-v2211-presentation.mjs`、`npm run test:closure`、`npm run type-check`、`npm run build`。
生产preview4188启动后，后端未启动时执行 `node scripts/verify-v2211-browser.mjs`；再启动FastAPI8114执行 `node scripts/verify-v2211-online.mjs`。当前证据只写verification_v22_1_1，不覆盖旧浏览器脚本指向的历史目录。可用CHROME_PATH配置Chrome。
