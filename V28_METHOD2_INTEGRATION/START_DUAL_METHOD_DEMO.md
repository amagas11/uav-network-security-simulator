# V28 双检测方法演示启动

解压本版到独立目录，进入其中V28项目根目录。不要在原V27安装、构建或覆盖文件。

在PowerShell运行：

```powershell
Set-Location .\v8_platform\UAV-project\UAV-project
npm ci
npm run build
npm run preview -- --host 127.0.0.1 --port 4288 --strictPort
```

浏览器打开 http://127.0.0.1:4288/ 。保持终端打开，停止本次前端按Ctrl+C。端口占用请改用空闲端口，不终止其他版本服务。不要双击index.html；使用localhost/127.0.0.1或HTTPS以启用Web Crypto数据校验。

正式九组演示和首页均不需要FastAPI或Python进程。首次npm ci需要网络，之后正式数据均为本地预生成静态文件。

- 总览：首次进入方法一，原100条保持不变；切换“方法二 · RFF”播放已有四类共80条。两种方法默认3秒/条，各自保存进度与速度，切换时暂停。
- 伪装、FDI、DoS、重放：默认方法一；点击“方法二 · RFF”查看独立20条。每方法默认6秒/条，支持3/5/6/8/10秒。
- 窃听：原方法一20条，没有RFF按钮。
- 切换方法暂停前一个时钟，保留各自进度、速度及任务。阶段按钮从0%开始播放；列表定位暂停于0%。完成后主按钮禁用，由“重新播放”明确重启。
- 方法二证据分别列出报文声明设备、射频识别设备、两个设备的模板距离与匹配条件、观测质量和反制结果。展开“设备模板与判决依据”可查看15个模板及原始参数。DoS默认注册攻击机身份匹配，防护阶段仍悬停；攻击停止且可信B接受后才恢复。这是预存算法结果，不能现场改阈值伪造成功。

Python仅用于验证/生成新数据。在v8_platform内安装本机Python对应的依赖：`python -m pip install -e ".[dev]"`，然后运行：

```powershell
python -m pytest -q
python tools/verify_waypoint_offline100.py
python tools/verify_method2.py
python tools/audit_replay_semantics.py
```

前端验证：`npm run test:presentation`、`npm run test:closure`、`npm run type-check`、`npm run build`。独立Person-A测试在person_a_crypto目录运行`python -m pytest -q`。

方法二重生成专用命令：`python tools/build_method2.py`。它只写method2目录，不修改v1原七JSON。无需为正常播放运行此命令。

前端沿用项目Node声明`^20.19.0 || >=22.12.0`，使用既有TypeScript编译测试入口；本轮实际运行版本记录在验收证据，未另行宣称所有Node版本均已实测。
