# V22.2 当前验证入口

本次只改新航点前端、浏览器完整性检查及相关测试/交付工具。后端580、Person-A37、前端专项22和原11闭环脚本通过；数据原字节不变。当前逐文件变化见V22_2_CHANGELOG.md，当前验收见VISUAL_ACCEPTANCE_REPORT.md。

---

以下为V22.1.1及更早历史验证，保留原文，不代表本次新增测试数量。

# V22.1.1 UAV_ICON_ROLE_DISPLAY_FIX验收

正式基线V22.1：9d5af6579da8e3eac6adcac870381907ded3b0a860875a3f37394e785e6f69e4，80,275,480 bytes，849文件。只在独立副本修改。
本次证据统一位于verification_v22_1_1。环境：Windows、Python3.13.1、Node24.19、npm11.17、本机Chrome。历史记录在后文明确分隔；计数不跨版本相加。

| 本次执行 | 实际结果 | 日志/证据 |
|---|---|---|
| 全量后端 python -m pytest -q | 580通过，0失败/跳过；原574+新增6，2条依赖弃用警告 | backend-pytest.log |
| 受影响子集最终复测 | 84通过（580的子集，不重复加总） | backend-affected-final.log |
| Person-A独立pytest | 37通过，0失败/跳过 | person-a-pytest.log |
| 新增前端纯展示测试 | 6通过 | presentation-tests.log |
| 原npm run test:closure | 11脚本通过，未删改 | frontend-closure.log |
| npm run type-check / build | 通过；保留原大chunk提示 | type-check-final.log / frontend-build-release.log |
| Python语法 | 通过 | python-compile.log |
| 100条验证 | 100、每类20；61–80真实重跑；其他80原字节与四Run不变、引用及哈希通过 | offline-verification-final.log |
| Replay专项审计 | 通过，原始Frame/应用认证输入不变 | replay-audit.json及原专项说明 |
| 无后端生产浏览器 | 三尺寸69关键点、全部100条可访问、真实播放暂停/回退/刷新/切页；API请求0 | browser/offline-results.json |
| 在线生产浏览器 | 三尺寸×三角色=9个完整20条Eaves；其他四页打开/启动/图标正常 | browser/online-results.json |
| 原版保护 | 三个原目录及三个ZIP逐文件哈希不变 | original-preservation.json |

动态角色01/02/03、04/07/15、09/12/06均验证ENCRYPTION_ENABLED→OPERATOR_STOP_FOLLOW→ATTACKER_ENTER_HOLDING→ENCRYPTED_C_SENT→RECEIVER_DECRYPT_C→RECEIVER_EXECUTE_C；node_id、target_uav_id、C与operator字段真实。操作人员停止业务没有改变。监听者停止位置和方向保持，接收者解密执行C，恢复后监听者仍HOLD，未获得C。

图标四旋翼圆环、四支臂、非对称机身及机头由本地SVG绘制；角色文字与色彩一致。地图Y反转与东/北/西/南分别0/-90/-180/90度测试通过。HOLD使用当前时间之前同一节点最后有效方向，刷新/跳转可重复；图标避让仅显示，真实位置点、data-position、trajectory与任务样本保持原数据。B名称五类统一为合法航点；当前任务/新报文判定仍独立。其他四类核心代码、DoS8pps、HMAC/CRC/AES、Person-A保持字节不变。

本次开发中三次浏览器首次检查分别发现旋转图标外接框尺寸、ResizeObserver尚未完成、描边边界与几何边界口径问题。修正图标旋转包围尺寸和等待观察稳定后，最终检查通过。保留browser-initial-size-failure.log、browser-resize-readiness-failure.log、browser-stroke-bounds-failure.log及失败截图，不伪装成第一次即通过。

补充开发检查：在线脚本首次在/step响应后、完整Run证据GET和Vue渲染完成前断言时间线，已改为等待证据加载及busy解除，保持原断言，9组完整流程通过。截图核查发现旧fleet CSS覆盖全局角色图标颜色，已删除三个过时颜色规则，并新增全局与局部每个图标实际computed color断言。失败日志与截图保留。

最终独立ZIP的解压复验结果在包外V22.1.1_PACKAGE_SMOKE.json及日志附件中提供，避免修改已验ZIP。未执行/不宣称PASS：真实无人机、真实无线协议、全新机器离线依赖安装。本任务为仿真展示增量；未解决功能失败以最终包外报告为准。

## 以下为V22.1及V22历史报告（原文保留，非本次测试口径）

# V22.1 EAVES_OPERATOR_HOLD_AND_UI_FIX验收

正式V22基线SHA-256：668e4d070526e1d67c9e8bc5a4354a8d79f789b27c74189b9ec7e8b811087da5。
本次权威记录位于verification_v22_1；下方V22历史报告保留其当时结论，不与本次测试数量混加。

| 本次检查 | 实际结果 | 证据 |
|---|---|---|
| 原V21目录、原V22目录及ZIP保护 | PASS；18,500 / 11,761个原文件及两个ZIP不变 | original-preservation.json |
| 主后端 python -m pytest -q | 574 passed，0 failed，0 skipped；原554项+新增20项；2项依赖弃用警告 | backend-pytest.log |
| 最后受影响子集复测 | 78 passed，0 failed；包含20新增及58原航点/API测试 | waypoint-final-regression.log |
| Person-A独立pytest | 37 passed，0 failed，0 skipped | person-a-pytest.log |
| Python compileall | exit 0 | python-compile.log |
| npm run test:closure | 11个现有闭环脚本全部通过 | frontend-closure.log |
| npm run type-check / build | 全部通过；现有大chunk提示保留 | frontend-type-check.log / frontend-build-delivery.log |
| 无FastAPI真实100条播放 | PASS，001–100每条被观测，API请求0，暂停/恢复/回退/刷新/切页通过 | browser/offline-results.json |
| 三分辨率专项UI | PASS，1366×900、1600×900、1920×1080；33组重点画面和附加动作断言 | browser/v22-1-fixes.json |
| 五个在线页 | PASS，各20条闭环；04/07/15角色变更、五个历史页挂载通过 | browser/online-results.json |
| 在线人工停止与三分辨率 | PASS，按钮调用operator:ui，原地HOLD保持到恢复结束 | browser/online-sizes.json |
| 100条局部更新 | PASS；只替换061–080，其他80条序列化字节与四个源Run文件原样保留 | offline-verification-final.json及新增测试 |
| Replay核查 | PASS；完整Frame原样重放，实际emission发送2，原Frame发送字段1 | replay-audit.json、REPLAY_FRAME_SEMANTICS_AUDIT.md |

Eaves实际顺序：正常B被动监听→本地FOLLOWING→ENCRYPTION_ENABLED→operator:demo-script（离线）或operator:ui（在线手动）OPERATOR_STOP_FOLLOW→CANCELLED_BY_OPERATOR / HOLDING→加密C发送→03解密及执行C。停止位置为后端积分得到的[108.7653932269541,57.649721159708406,60]，后续全部HOLD样本完全相同。恢复不再跟随B；03最终COMPLETED C。监听者仅知B，密文C记录NOT_ATTEMPTED_NO_KEY，非认证失败。

需求对应：A1–16由新增后端捕获/本地跟随/独立停止/状态积分/密文隔离/恢复测试验证；B17–25由三尺寸和真实动画HOLD、刷新验证；C26–29由拒绝后旧任务持续测试和011/091/012/092截图验证（FDI031的辅助B已先恢复，单独测试）；D30–37为三节点真实位置、通信方向、被动捕获与截图人工检查；E38–42为HMAC主要判定、CRC及SEQUENCE_DUPLICATE辅助信息DOM断言；F43–49为完整Frame、应用字段投影和实际MAC输入三组哈希、发送/到达事件核查；G50–55为数据验证器和80条字节比对；H56–64为上表完整回归、历史保留和原版哈希检查。

其他四类后端、8pps DoS阈值、接管仲裁、HMAC/AES算法、Person-A代码全部未改。DoS原0/7低于阈值、8等于阈值、9/20高于阈值测试本次全部通过。

已解决的开发中失败：新增测试最初误把FDI辅助B流量等同于Spoofing，保留initial-new-test-failure.md；开发服务器浏览器检查误将静态/src/api模块算作接口调用、恢复等待错过第2条，保留initial-dev日志。修正测试观测口径后生产构建验证通过，没有删除原测试或旧失败记录。

未解决功能失败：无。未验证范围：真实无人机/无线二层/厂家SDK、新机器离线依赖安装；这些不在本次仿真交付范围。Replay无真实二层重新封装，应用投影哈希不是厂家独立应用wire协议哈希。浏览器为本机Chrome自动化加截图人工核查。

## V22历史验收记录（仅作基线，历史测试计数不代表本次）

# V22 航点攻防实际验收

本次交付使用隔离的WAYPOINT_DEMO后端应用路径；既不是前端伪造结果，也不是V21旧算法改标签。每条主记录关联真实仿真发送、接收、安全和任务执行事件。具体模型边界见WAYPOINT_DEMO_SPEC.md。

## 已执行结果

| 检查 | 结果 | 证据 |
|---|---|---|
| 原V21_FINAL保护 | PASS：18,500个文件及原ZIP均不变 | verification/original-preservation.json |
| Python语法 | PASS | verification/compileall.log |
| 后端全量pytest | 554 passed，2条依赖弃用警告 | verification/backend-pytest.log |
| 新增航点/API测试 | 58项，已包含在554项中；原有496项保留通过 | tests/test_waypoint_demo.py、test_waypoint_api.py |
| Person-A独立测试 | 37 passed | verification/person-a-tests.log |
| 100条生成与复算 | PASS：5Run，各20条；完整数据与重跑结果逐字段相同 | verification/generate.log、verify.log |
| 前端type-check | PASS | verification/type-check.log |
| 前端build | PASS；保留旧ECharts大chunk提示 | verification/frontend-build.log |
| 现有前端测试 | 原11组test:closure全部PASS，无删除或改写旧测试 | verification/frontend-closure.log |
| 无后端完整播放 | PASS：真实1.5秒/条计时播放001–100；默认3秒、暂停与恢复另验 | verification/browser/offline-results.json |
| 前端联调 | PASS：五个在线页面各20条；4/7/15角色切换 | verification/browser/online-results.json |
| 三尺寸视觉与同步 | 1366×900、1600×900、1920×1080；105组位置/目标/滚动检查 | verification/browser/visual-results.json及截图 |
| 候选ZIP独立解压复验 | 逐文件SHA一致、数据复算PASS、58项新增测试PASS、npm ci及build PASS | verification/package-smoke.json、package-*.log |

无FastAPI测试时后端没有启动，所有API请求计数为0，浏览器pageerror为0。前端播放仅读取静态JSON。在线测试之后另行启动本版FastAPI；五个新模式页面实际创建Run并逐条执行全部四阶段，五个历史模式页面也实际打开。

## 五种攻击与DoS边界

| 攻击 | 未防护业务结果 | 防护结果 | 恢复证据 |
|---|---|---|---|
| Spoofing | 2自构造X、声明1；X替代B，后续B受抑制 | X的HMAC FAIL并拒绝，无新X任务 | 新合法B被接受、轨迹转回B并完成 |
| FDI | 实际捕获B→修改为X，原HMAC保留，CRC PASS；X接管 | HMAC FAIL并拒绝 | 新B接受、执行、完成 |
| DoS | 实际12pps≥8pps，六条主B的业务接收/接受/执行均为0，保持A | 原洪泛观测仍12pps，过滤攻击流后B真实交付 | B执行并完成，不用DROP攻击包充当恢复 |
| Eaves | 明文B被读取，2以本地任务跟随B；不发攻击报文 | 3解密C；2捕获密文且知识集合仍只有B | 停止2跟随，3完成C |
| Replay | 合法A先接收、捕获，随后B接收，再原字节A重放使3转回A | HMAC PASS、DUPLICATE，拒绝旧A | 新合法B实际恢复并完成 |

DoS阈值测试：0、7pps（低于8）全部合法业务正常；8pps（等于）和9、20pps（高于）未防护完全阻断。开启防护后各强度均能接受与执行B。另测配置12、实际只到达6的场景：按6判定，不阻断。没有渐进额外丢包函数。

## 66项需求追溯

下表中的PASS均由已执行的后端测试、数据验证或浏览器检查支撑，不把build等同视觉验收。

| 编号 | 要求 | 结果与直接证据 |
|---|---|---|
| 1 | 合法B执行 | PASS，test_normal_last_accepted_wins_and_one_active |
| 2 | 攻击未收到不执行X | PASS，test_lost_attack_cannot_change_target（开/关防护） |
| 3 | 接受X唯一有效 | PASS，四阶段测试及record-005/025截图 |
| 4 | 接管抑制B | PASS，四阶段测试、TASK_SUPPRESSED、record-006/026 |
| 5 | 拒绝X不激活X | PASS，HMAC/CRC/AES失败测试及数据事件校验 |
| 6 | 新B恢复 | PASS，四阶段测试、record-012/032/092 |
| 7 | 场景状态不残留 | PASS，test_role_selection_and_clean_scenario |
| 8 | 角色源/目标/声明同步 | PASS，10组后端角色测试及online-role-selection-04-07-15 |
| 9 | 同时到达确定性 | PASS，test_simultaneous_arrival_stable_ordinal |
| 10 | 2自构造X声明1 | PASS，test_spoof_self_constructed_no_legitimate_key |
| 11 | 无防护执行X | PASS，Spoofing四阶段测试 |
| 12 | HMAC开启拒绝X | PASS，Spoofing四阶段测试和SECURITY_CHECKED |
| 13 | 实际新B恢复 | PASS，Spoofing在线第12条与离线012 |
| 14 | FDI真实捕获B | PASS，test_fdi_capture_difference_preserves_auth_and_crc |
| 15 | B实际改X | PASS，同上及modified_fields |
| 16 | 原HMAC不重算 | PASS，同上逐字段比对 |
| 17 | 普通校验正确 | PASS，CRC已知向量0xBB3D、损坏CRC拒绝测试 |
| 18 | FDI无防护执行X | PASS，FDI四阶段测试 |
| 19 | FDI防护HMAC失败 | PASS，FDI四阶段及实际验签复算 |
| 20 | DoS低阈正常 | PASS，0/7pps参数化测试 |
| 21 | 等阈全阻断 | PASS，8pps参数化测试 |
| 22 | 高阈全阻断 | PASS，9/20pps参数化测试 |
| 23 | B接受/执行0 | PASS，同上检查三个业务计数增量 |
| 24 | 防护B恢复 | PASS，所有强度保护测试、record-051 |
| 25 | 无渐进丢包 | PASS，二值判定、无概率业务损失路径 |
| 26 | 发送/到达分开 | PASS，配置12发送12实际到达6测试 |
| 27 | DROP不等于恢复 | PASS，test_dos_uses_arrivals_not_config_and_drop_not_recovery |
| 28 | 02读明文B | PASS，test_eaves_plain_follow_and_ciphertext_does_not_disclose_C |
| 29 | 02本地跟随 | PASS，同上及capture_id关联本地任务事件 |
| 30 | 03解密C | PASS，真实AES-GCM解密及071/072截图 |
| 31 | 02不能读C | PASS，capture.readable=false及known_waypoint=null |
| 32 | 02不跟随C | PASS，知识仅B、02任务仍B及072截图 |
| 33 | 02不获合法密钥 | PASS，攻击者无HMAC键；密钥精确泄漏扫描 |
| 34 | 先有真实A | PASS，Replay首条发送/接受事件 |
| 35 | 后有真实B | PASS，Replay第二条接受事件 |
| 36 | 02捕获A | PASS，capture关联原A发送emission |
| 37 | 原样重放 | PASS，frame引用和wire SHA完全相同 |
| 38 | 无防护回A | PASS，test_replay_original_bytes_hmac_pass_freshness_fail |
| 39 | 防护HMAC通过 | PASS，同上与复算 |
| 40 | 新鲜度失败 | PASS，同上DUPLICATE |
| 41 | 拒绝旧A | PASS，保护阶段无旧A激活事件 |
| 42 | 恰好100条 | PASS，verify_waypoint_offline100 |
| 43 | 每类20条 | PASS，同上 |
| 44 | 四阶段完整 | PASS，同上及在线五Run |
| 45 | 数据与后端一致 | PASS，五Run重新执行逐字段比较 |
| 46 | ID引用哈希完整 | PASS，验证器与篡改拒绝测试 |
| 47 | 前端无假报文 | PASS，静态文件读取；100个唯一emission |
| 48 | 播放不触发仿真 | PASS，无后端浏览器API请求0 |
| 49 | 重复播放相同 | PASS，重新播放/回退读取同一快照及源Run复现 |
| 50 | 03唯一目标 | PASS，所有浏览器检查data-active=true数量为1 |
| 51 | 攻击成功转向 | PASS，后端方向点积测试、005/025/085轨迹截图 |
| 52 | 失败无错误新轨迹 | PASS，拒绝无TASK_ACTIVATED、轨迹由当前任务积分 |
| 53 | DoS保持A | PASS，045截图与A后端状态 |
| 54 | 窃听跟B不跟C | PASS，065/071/072截图与本地任务 |
| 55 | Replay返回A | PASS，085轨迹、原B方向与新A方向 |
| 56 | 恢复与事件同步 | PASS，012/032/051/092实际合法接受、目标快照 |
| 57 | 前后条状态完整 | PASS，105组位置与末状态精确比较 |
| 58 | 暂停无跳帧 | PASS，暂停时进度与节点位置均保持 |
| 59 | 刷新和切页 | PASS，刷新未播放、切页playing=false且索引不变 |
| 60 | 无FastAPI播100 | PASS，offline-results记录实际100次定时播放 |
| 61 | 原V21不变 | PASS，18,500个文件+ZIP哈希复核 |
| 62 | 五攻击页打开 | PASS，新在线五页和历史五页浏览器检查 |
| 63 | 在线Runtime正常 | PASS，新在线五页各20条及原后端496项回归 |
| 64 | 离线不污染在线 | PASS，API隔离测试、首页零API请求 |
| 65 | 无关功能回归 | PASS，旧496项、Person-A37、原前端11组 |
| 66 | 不删除/伪造旧测试 | PASS，原文件差异中无旧测试修改或删除 |

## 已修复问题与边界

首次type-check发现旧TS目标不支持Array.at，改用数组索引；最终检查通过。首次浏览器切页断言发生在懒加载卸载前，已增加onBeforeRouteLeave立即暂停及目标页面等待；完整播放测试重跑通过。首次截图的地图注释靠近X标签、窃听两机标签靠近，已调整注释与攻击者标签位置；最终105组截图重新检查。保留 `verification/browser/offline-failure.json` 和 `failure.png` 作为首次失败记录，不将它们当成最终未解决项。

当前未解决硬性验收失败：无。非失败提示：pytest依赖弃用警告2条、原ECharts chunk体积提示。未验证/不属于本次交付：真实无人机、厂家DLL/二进制协议、真实RF阻断、真实密钥部署、全新Windows机器首次安装；这些不作为PASS宣称。历史模式页面只在浏览器验证打开与连接，旧功能的执行回归依据原后端及前端自动化测试。

动画进行中按当前采样时间展示目标与位置；详情为该主记录完整处理结果。新攻击拒绝不会创建新任务，上一未防护恶意任务须等实际合法恢复报文到达才改变，不能提前恢复。这一过渡在事件与地图中保留。
