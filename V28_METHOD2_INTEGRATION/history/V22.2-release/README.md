# 无人机网络攻防仿真平台 V22.2

本目录为基于正式V22.1.1的独立视觉候选版。改进新航点总览、五种在线场景、真实位置地图、业务结果与证据层级，并补齐浏览器数据完整性检查及Node测试命令。后端业务、100条离线数据、五个Run、manifest与安全结果均不重建、不改写。

启动以 [START_WAYPOINT_OFFLINE100.md](START_WAYPOINT_OFFLINE100.md) 为准。视觉规范见VISUAL_DESIGN_SPEC.md，验收见VISUAL_ACCEPTANCE_REPORT.md，数据与版本保护见V22_2_DATA_INTEGRITY_REPORT.md，本轮证据在verification_v22_2/。V22.1.1原始文档和前端源码归档在history/V22.1.1/；更早历史证据保留。

---

以下为V21_FINAL历史说明，仅作历史版本资料，不能作为V22.2启动或验收依据。

# 无人机网络攻防仿真平台 V21_FINAL

当前正式交付候选版为 V21_FINAL，是V21基础上的最终显示收口，不是新攻击机制版本。安装、构建、启动和停止见 `START_V21_FINAL.md`，后端8114，前端4185；代理均指向本版后端。原V21为只读基线，不合并目录。

## 源码结构

- `v8_platform/`：Python 仿真、FastAPI、Vue 前端与主工程测试。
- `person_a_crypto/upstream/`：Person-A 必要上游源码及测试。
- `history/docs/`：旧版本启动说明与校验记录，仅作历史资料。

## 正式场景

报文伪装与遥测数据篡改均由 External 捕获真实合法报文后额外注入攻击副本，原件仍正常传输；分别修改声明身份和遥测业务内容，原 HMAC 不重算。DoS 为应用层报文洪泛；窃听为被动捕获与敏感业务保密保护；重放原样重发已捕获合法报文。

正式前端显式使用专项检测配置：只有 DoS 启用 Flooding 告警，基础 HMAC 与重放安全处理保留。旧 API 未提供开关时保持综合检测。未启用检测器的性能为 N/A。

DoS目标及全网双评价保持V21定义，GCS次生告警完整保留。目标正常样本不足仍为N/A。本轮仅修复认证失败累计、布尔和缺失值显示，并删除趋势提示与共享Footer；不改变检测规则、阈值或发包逻辑。

源码校验以 `SOURCE_MANIFEST_V21_FINAL.json` 为准；本轮记录、截图、测试及评价复算见 `V21_FINAL_VERIFICATION.zip`。历史清单不能用于本版验收。
