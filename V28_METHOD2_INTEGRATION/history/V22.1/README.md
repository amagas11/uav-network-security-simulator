# V22 航点攻防与离线100条正式交付

本目录是独立的V22版本。请先阅读 [START_WAYPOINT_OFFLINE100.md](START_WAYPOINT_OFFLINE100.md)、[WAYPOINT_DEMO_SPEC.md](WAYPOINT_DEMO_SPEC.md) 和 [WAYPOINT_ATTACK_VERIFICATION.md](WAYPOINT_ATTACK_VERIFICATION.md)。默认首页完全离线，五个攻击页面使用新的在线航点模式。下方原V21说明保留作历史背景，不是新模式启动入口。

---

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
