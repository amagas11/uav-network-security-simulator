# V25.1 独立启动说明

将正式ZIP解压到独立目录，不合并覆盖历史版本。正式演示只启动前端，不需要Python或FastAPI。首次安装依赖需要联网；运行后数据从本机静态文件加载，无远程服务依赖。

在解压后的项目根目录打开PowerShell：

```powershell
Set-Location .\v8_platform\UAV-project\UAV-project
npm ci
npm run build
npm run preview -- --host 127.0.0.1 --port 4190 --strictPort
```

打开 http://127.0.0.1:4190/ 。端口占用时选择其他空闲端口，不要终止其他项目服务。使用127.0.0.1、localhost或HTTPS，浏览器必须支持Web Crypto；不支持校验时禁止播放。不要直接双击index.html。

首页100条默认3秒/条，可选1.5、2、3、4、5秒。侧边栏五个攻击页面各20条，默认6秒，可选3、5、6、8、10秒。进入子页从第1条开始；首页保留本次访问进度，离开任何页面都暂停。速度仅影响回放节奏，不改变仿真时间或结果。

四阶段按钮从真实记录0%自动播放；上一条、下一条、队列点击和类别定位暂停于0%。完成后主按钮“已完成”禁用，只能通过“重新播放”从首条重启。首页默认100条队列，子页默认详情；“本条时间定位”可检查事件发生前后。队列显示原全局编号，未播放记录隐藏最终结果。查看集群会真正替换主画布为15机示意，返回攻防视图保持当前时间与任务。Eaves人工停止和DoS阈值来自原始Run，不提供改变固定结果的按钮或参数输入。

## 可复现验证

本轮实际环境：Windows、Python3.13.1、Node24.19.0、Chrome156.0.8078.80。依赖声明Node ^20.19.0 或 >=22.12.0；其他Node版本本轮未重新执行，历史兼容日志不冒充本轮结果。专项测试通过现有TypeScript编译器生成测试副本，不直接要求Node原生加载.ts。

```powershell
npm run test:presentation
npm run test:closure
npm run type-check
npm run build
# 另一个终端运行上面的production preview后执行：
$env:V25_EVIDENCE=(Resolve-Path '..\..\..\verification_v25_1').Path+'\browser\recheck'
node scripts/verify-v25-browser.mjs navigation
node scripts/verify-v25-browser.mjs samples
node scripts/verify-v25-browser.mjs flow
node scripts/verify-v25-browser.mjs matrix
node scripts/verify-v25-browser.mjs playback
node scripts/verify-v25-browser.mjs controls
node scripts/verify-v25-browser.mjs tamper
node scripts/verify-v25-browser.mjs motion
```

浏览器脚本默认4190和Windows本机Chrome，必须如上设置V25_EVIDENCE指向新的证据目录，不覆盖历史证据。

## 后端生成与验证（正式演示不需要）

从项目根目录：

```powershell
Set-Location .\v8_platform
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
python -m pip install -r ..\person_a_crypto\upstream\requirements-crypto.txt
python -m pytest -q
python tools/verify_waypoint_offline100.py
python tools/audit_replay_semantics.py
Set-Location ..\person_a_crypto\upstream
python -m pytest -q
```

既有waypoint_api、WaypointOnline和?mode=legacy源码继续保留供开发/历史验证；正式导航不会创建在线Run，不需要配置API代理。不要在演示中重新运行数据生成器。DoS中途悬停是可配置模拟失联安全策略，M不是新航点；人工停止监听机与AES-GCM保护C是不同因果事件。
