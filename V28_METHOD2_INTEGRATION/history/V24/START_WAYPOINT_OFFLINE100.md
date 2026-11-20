# V24 独立启动说明

将正式ZIP解压到独立目录，不合并到任何历史版本。本次验收使用Python 3.13.1和Node 24.19.0；前端依赖声明兼容^20.19.0或>=22.12.0，其他版本本轮未重新逐一验证。首次安装需要联网。

为避免覆盖正在运行的V23，推荐新端口4189/8115。两个终端都必须进入同一个V24根目录。无需停止旧4188/8114服务。

## 离线总览

```powershell
Set-Location .\v8_platform\UAV-project\UAV-project
npm ci
npm run build
$env:WAYPOINT_API_TARGET='http://127.0.0.1:8115'
npm run preview -- --host 127.0.0.1 --port 4189 --strictPort
```

打开 http://127.0.0.1:4189/ 。首页无需后端；加载后验证六个文件原始字节SHA-256和全部证据引用。使用localhost、127.0.0.1或HTTPS；不要用file://。

完整回放为100条、每类20条。默认3秒，可选1.5/2/3/4/5秒。攻击类别和正常/攻击/防护/恢复按钮定位真实记录，暂停后可用本条时间定位查看事件前后。队列隐藏未播放结果并自动滚动。五类是五个独立Run。

## 在线五种攻击

另一个终端从本版根目录执行：

```powershell
Set-Location .\v8_platform
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
python -m pip install -r ..\person_a_crypto\upstream\requirements-crypto.txt
python -m uvicorn app.app:app --host 127.0.0.1 --port 8115
```

从首页侧边栏进入五个攻击页。选择三个不同节点后启动；默认6秒/条，可选3、5、6、8、10秒。在线和离线速度互相独立；速度只影响展示时长，不改变仿真时序。长区间显示“仿真快进”。暂停后可推进一次。Eaves第10条后“停止所选监听机跟随”仍为独立操作人员动作。

DoS默认阈值8pps，按实际到达量触发。旧A途中在真实M点悬停，防护开关本身不释放；只有新的可信B被接受后从M飞向B。M不是任务航点。阈值、洪泛速率可在启动前设置；模拟安全策略可由Python WaypointConfig.dos_hold_enabled配置。

若更换后端端口，同步修改WAYPOINT_API_TARGET并重新启动preview。默认未设置该变量仍指向8114，因此切勿把V24前端误接到旧版后端。Ctrl+C仅停止自己终端启动的服务。

## 复验命令

```powershell
Set-Location .\v8_platform
python -m pytest -q
python tools/verify_waypoint_offline100.py
python tools/audit_replay_semantics.py
Set-Location ..\person_a_crypto\upstream
python -m pytest -q
Set-Location ..\..\v8_platform\UAV-project\UAV-project
npm run test:closure
npm run test:presentation
npm run type-check
npm run build
```

生产浏览器脚本：scripts/verify-v24-browser.mjs（offline、online、layout、tamper、controls）以及verify-v24-interaction.mjs。默认真实Chrome和4189端口。先在8115后端未启动时检查offline，再启动本版后端检查online。包外正式解压复验日志与ZIP哈希随附件提供。
