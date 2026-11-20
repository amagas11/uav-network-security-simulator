# V22.2 视觉与功能验收

开发副本第二轮：PASS。正式ZIP独立解压结论以包外package-verification/的结果为准；本报告不提前声称一个尚未封存的ZIP已经复验。

环境：Windows，Python 3.13.1，Chrome 156.0.8078.48，生产preview 127.0.0.1:4188。自动化由真实Chrome执行，不使用模板静态渲染或编辑截图。截图逐图复核清单在verification_v22_2/visual-inspection.json。

最终窄窗修正另执行760、1000、1366、1600、1920五宽度全100条共500快照，证据区铺满且图标与真实位置一致；layout-results.json通过。五个在线页面各自真实等待超过一个周期，验证暂停不推进、继续仅产生一个step、离开路由停止定时器，controls-results.json通过。

| 实际命令/验收 | 结果 | 证据 |
|---|---|---|
| python -m pytest -q | 580通过，0失败；原测试未删除或改断言 | backend-pytest.log |
| Person-A独立pytest | 37通过，0失败 | person-a-pytest.log |
| Python compileall | 退出0 | python-compile.log |
| verify_waypoint_offline100.py | 100条、五类各20、密码与业务证据通过 | offline-verification.log |
| audit_replay_semantics.py | 原始Frame/认证输入与重放一致 | replay-audit.json |
| npm ci | 通过；依赖定义与锁文件未升级 | npm-ci-final.log |
| npm run test:presentation | 22通过：原6 + 新16，无跳过 | presentation-final.log |
| npm run test:closure | 原11个闭环脚本通过 | closure-final.log |
| npm run type-check / build | 退出0 | type-check-final.log / build-final.log |
| Node20.19.0、22.12.0、22.16.0 | 各自专项22、闭环11、类型及构建均通过 | node-compatibility.json及各版本日志 |
| Node24.19.0 | 同上正式npm命令通过 | *-final.log |
| 第二轮离线 | 3尺寸×100=300快照；真实计时001–100完整播放；0 API、0 pageerror、0 console error | browser/round2/offline-results.json |
| 第二轮篡改 | 4种均明确失败并禁止播放 | browser/round2/tamper-results.json |
| 第二轮在线 | 5场景×3角色×3尺寸×20=900快照，45完整Run | browser/round2/online-results.json |
| DoS显示边界 | 7/8/9 pps，阈值8：低于正常，等于/高于阻断，防护后实际B交付 | dos-boundary-*.png与online-results |
| 历史模式 | 五个?mode=legacy页面打开，未使用新模式CSS；原闭环脚本通过 | online-results.json |

第一轮完成300离线快照、真实100条计时播放、4种篡改、21个在线Run（420快照）和阈值边界。第一轮发现并修复：顶部过高导致地图首屏不足、报文滚动坐标错误、HOLD文字过长、原始英文占主视觉、证据和队列纵向堆积。详情展开测试原先未等待Vue渲染，补足等待；队列改为标签面板后测试改为等待节点加载、显式点击标签。失败日志和截图保留，没有修改旧测试结果。

第二轮逐图发现Eaves恢复摘要把历史密文捕获误说成本条捕获，依据本条capture_status修正文案并增加第22项测试。修复前第二轮证据保存在round2-before-eaves-copy-fix；最终round2重建、全部重新测试并截图。

封存报告严格顺序检查发现早期浏览器记录器在点击重新播放前采集了当前第72条，导致集合齐全但顺序证据不严谨。保留offline-results-before-observer-fix.json，记录器改为只从实际第001条开始采集、严格断言001→100，重新完整计时运行通过；未修改播放器或数据。窄窗证据区双列空白已修正为单列，并追加五宽度500快照及截图复核。

| 场景 | 正常 | 未防护 | 防护 | 恢复 |
|---|---|---|---|---|
| Spoofing | B唯一有效 | 自构X、声明/实际身份分离，B→X | 新X拒绝，旧X仍执行提示 | 真实B恢复、轨迹回转 |
| FDI | 真实B | 捕获B→X、原HMAC不重算 | HMAC主要失败、CRC与辅助重复分层 | B重新有效 |
| DoS | 旧A正常执行 | 合法B阻断、保持A | 过滤后B真实交付 | B继续执行 |
| Eaves | 明文B可读、尚未跟随 | 监听机本地跟随B | 独立人工停止、HOLD位置航向保持；接收C，C无泄露 | 无新捕获、不恢复跟随，C继续 |
| Replay | 历史A后合法B | 原帧A使接收机返回A | 新鲜度拒绝、旧A仍执行提示 | 可信B实际恢复 |

1366×900、1600×900、1920×1080：全记录DOM校验真实机体中心、4旋翼/4支臂、唯一目标、标签无重叠裁切、无水平溢出；五类四阶段均保存截图。默认局部三机，展开5×3集群明确为示意；切换不变更Run/时间/任务。三组角色1/2/3、4/7/15、9/12/6在所有五类完整运行。760/1000窄窗、125%布局缩放和Chrome页面缩放、键盘播放暂停、刷新、随机访问、同条时间定位、减少动画、路由清理均检查。

地图图标中心严格在真实坐标，靠近节点适度缩小并提供纯显示放大，不伪造位置；标签自动避让。固定同Run范围，蓝色实际轨迹、紫色监听轨迹、真实目标切换点、当前目标方向线。HOLD使用截至当前时刻的最后有效方向。主要动作和地图在首屏，完整证据默认折叠但可复制/下载。显示的安全/任务结果来自实际事件时刻；完整最终证据另有醒目标识。同一仿真时间事件按后端稳定顺序展示。

未发现本次范围内未解决P0/P1。在线失败测试故意注入一次503，该预期控制台错误单独记录；正常在线无pageerror。原依赖npm audit报告30项（1低、19中、9高、1严重，严重项shell-quote）；完整告警保留，锁文件未改，不把此视觉验收当作依赖安全审计通过。旧构建的大chunk提示、后端2项弃用警告保留。未经实际验证：其他浏览器/操作系统、所有未来Node版本、真实无人机硬件、全新机器离线安装；均不标PASS。
