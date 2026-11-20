# V23 独立解压运行说明

解压“无人机网络攻防仿真平台_V23.zip”到新目录，不与历史版本合并。以下命令从包内顶层目录开始。

说明：V23是V22.2完整封装版，功能及依赖不变。下文已有环境和浏览器验收结论来自V22.2；本次打包复验结果另见包外V23_VERIFICATION.json。

环境：Python依赖定义在v8_platform/pyproject.toml；本次验证Python 3.13.1。前端声明Node ^20.19.0或>=22.12.0；本次实际检查20.19.0、22.12.0、22.16.0、24.19.0，不代表所有未来版本已经测试。首次依赖安装需要联网。

## 离线总览（无需FastAPI）

```powershell
Set-Location .\v8_platform\UAV-project\UAV-project
npm ci
npm run test:presentation
npm run build
npm run preview -- --host 127.0.0.1 --port 4188 --strictPort
```

打开 http://127.0.0.1:4188/ 。浏览器先验证六个文件的原始字节SHA-256和证据关联，成功后允许播放。默认3秒，可选1.5/2/3/4/5秒。暂停、前后定位、时间滑块及“100条报文队列”均只读取已封存结果。队列和当前证据可切换；展开集群不改变任务。地图机体位于真实坐标，只有文字避让；靠近/重合节点可局部放大。HOLD保持最后有效航向。

需使用127.0.0.1/localhost或HTTPS安全上下文；不支持Web Crypto时明确拒绝未校验播放。不使用file://直接打开。数据是五个独立Run，页面播放时间不是仿真时间。完整技术证据为本条最终结果，可能晚于当前回放时刻，界面已单独标明。

## 在线五类航点场景

在另一个PowerShell从本版根目录执行：

```powershell
Set-Location .\v8_platform
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
python -m pip install -r ..\person_a_crypto\upstream\requirements-crypto.txt
python -m uvicorn app.app:app --host 127.0.0.1 --port 8114
```

前端仍用4188。打开/spoofing、/fdi、/dos、/eavesdropping、/replay。选择三个不同节点，启动新场景，暂停后可推进下一条。参数仅在新场景生效；每Run20条。Eaves第10条后可点击“停止所选监听机跟随”，调用原有独立操作人员业务；直接推进第11条仍使用原有可审计演示操作。人工停止与AES-GCM防泄露是不同因果事件。网络失败会清空旧画面并提示，避免把旧Run当作成功状态。

?mode=legacy保留V21历史模式，不使用本次新视觉样式。历史说明及原测试证据保留，但不能作为本版验收结果。

## 复验

```powershell
Set-Location .\v8_platform
python -m pytest -q
python tools/verify_waypoint_offline100.py
python tools/audit_replay_semantics.py
Set-Location .\UAV-project\UAV-project
npm run test:closure
npm run test:presentation
npm run type-check
npm run build
```

test:presentation使用项目既有TypeScript编译器临时编译测试，不依赖Node原生.ts识别，也不需要实验参数。Person-A独立测试在person_a_crypto/upstream运行python -m pytest -q。

生产preview启动后，无后端执行node scripts/verify-v222-browser.mjs offline及tamper；启动后端后执行online。默认读取Windows已安装Chrome；其他位置用CHROME_PATH指定。V222_ROUND=round2指定第二轮目录；V222_EVIDENCE可指定独立解压复验的包外证据目录。完整离线计时播放约150秒，此外还遍历三分辨率的全部100条快照。

本次禁止重新生成100条数据。旧生成脚本仅保留历史复现能力，正常运行和验收不要调用。包内SHA256_FILES.json不包含自身；最终ZIP哈希及独立解压日志在包外提供，避免自引用。

停止：各自启动终端Ctrl+C。不要结束其他项目服务。8114或4188被占用时先确认归属，不要强行结束；改用其他端口需同步调整代理和验证脚本。未宣称真实无人机硬件、全新机器离线依赖安装或所有浏览器均已验证。
