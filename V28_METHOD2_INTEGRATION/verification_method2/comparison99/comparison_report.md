# 检测模式对比结果

实验数：99；全部检查通过：True。
检查通过表示实际机制符合该用例的验证目标，不表示所有攻击都被检出。

| 用例 | 模式 | 种子 | 检查 | 封装认证失败 | HMAC失败 | 重放拒绝 | 射频异常 | 射频丢弃 | 中心报告 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 正常多跳通信 | APPLICATION_ONLY | 0 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 正常多跳通信 | PHYSICAL_ONLY | 0 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 正常多跳通信 | COMBINED | 0 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 正常多跳通信 | APPLICATION_ONLY | 1 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 正常多跳通信 | PHYSICAL_ONLY | 1 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 正常多跳通信 | COMBINED | 1 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 正常多跳通信 | APPLICATION_ONLY | 42 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 正常多跳通信 | PHYSICAL_ONLY | 42 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 正常多跳通信 | COMBINED | 42 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 外部复制报文后伪装 | APPLICATION_ONLY | 0 | True | 6 | 0 | 0 | 0 | 0 | 6 |
| 外部复制报文后伪装 | PHYSICAL_ONLY | 0 | True | 0 | 0 | 0 | 6 | 6 | 3 |
| 外部复制报文后伪装 | COMBINED | 0 | True | 0 | 0 | 0 | 6 | 6 | 3 |
| 外部复制报文后伪装 | APPLICATION_ONLY | 1 | True | 6 | 0 | 0 | 0 | 0 | 6 |
| 外部复制报文后伪装 | PHYSICAL_ONLY | 1 | True | 0 | 0 | 0 | 6 | 6 | 3 |
| 外部复制报文后伪装 | COMBINED | 1 | True | 0 | 0 | 0 | 6 | 6 | 3 |
| 外部复制报文后伪装 | APPLICATION_ONLY | 42 | True | 6 | 0 | 0 | 0 | 0 | 6 |
| 外部复制报文后伪装 | PHYSICAL_ONLY | 42 | True | 0 | 0 | 0 | 6 | 6 | 3 |
| 外部复制报文后伪装 | COMBINED | 42 | True | 0 | 0 | 0 | 6 | 6 | 3 |
| 外部修改载荷并额外注入 | APPLICATION_ONLY | 0 | True | 0 | 5 | 0 | 0 | 0 | 5 |
| 外部修改载荷并额外注入 | PHYSICAL_ONLY | 0 | True | 0 | 0 | 0 | 5 | 5 | 3 |
| 外部修改载荷并额外注入 | COMBINED | 0 | True | 0 | 0 | 0 | 5 | 5 | 3 |
| 外部修改载荷并额外注入 | APPLICATION_ONLY | 1 | True | 0 | 5 | 0 | 0 | 0 | 5 |
| 外部修改载荷并额外注入 | PHYSICAL_ONLY | 1 | True | 0 | 0 | 0 | 5 | 5 | 3 |
| 外部修改载荷并额外注入 | COMBINED | 1 | True | 0 | 0 | 0 | 5 | 5 | 3 |
| 外部修改载荷并额外注入 | APPLICATION_ONLY | 42 | True | 0 | 5 | 0 | 0 | 0 | 5 |
| 外部修改载荷并额外注入 | PHYSICAL_ONLY | 42 | True | 0 | 0 | 0 | 5 | 5 | 3 |
| 外部修改载荷并额外注入 | COMBINED | 42 | True | 0 | 0 | 0 | 5 | 5 | 3 |
| 外部拦截后修改替换 | APPLICATION_ONLY | 0 | True | 0 | 5 | 0 | 0 | 0 | 5 |
| 外部拦截后修改替换 | PHYSICAL_ONLY | 0 | True | 0 | 0 | 0 | 5 | 5 | 3 |
| 外部拦截后修改替换 | COMBINED | 0 | True | 0 | 0 | 0 | 5 | 5 | 3 |
| 外部拦截后修改替换 | APPLICATION_ONLY | 1 | True | 0 | 5 | 0 | 0 | 0 | 5 |
| 外部拦截后修改替换 | PHYSICAL_ONLY | 1 | True | 0 | 0 | 0 | 5 | 5 | 3 |
| 外部拦截后修改替换 | COMBINED | 1 | True | 0 | 0 | 0 | 5 | 5 | 3 |
| 外部拦截后修改替换 | APPLICATION_ONLY | 42 | True | 0 | 5 | 0 | 0 | 0 | 5 |
| 外部拦截后修改替换 | PHYSICAL_ONLY | 42 | True | 0 | 0 | 0 | 5 | 5 | 3 |
| 外部拦截后修改替换 | COMBINED | 42 | True | 0 | 0 | 0 | 5 | 5 | 3 |
| 外部捕获后重放 | APPLICATION_ONLY | 0 | True | 0 | 0 | 1 | 0 | 0 | 1 |
| 外部捕获后重放 | PHYSICAL_ONLY | 0 | True | 0 | 0 | 0 | 1 | 1 | 1 |
| 外部捕获后重放 | COMBINED | 0 | True | 0 | 0 | 0 | 1 | 1 | 1 |
| 外部捕获后重放 | APPLICATION_ONLY | 1 | True | 0 | 0 | 1 | 0 | 0 | 1 |
| 外部捕获后重放 | PHYSICAL_ONLY | 1 | True | 0 | 0 | 0 | 1 | 1 | 1 |
| 外部捕获后重放 | COMBINED | 1 | True | 0 | 0 | 0 | 1 | 1 | 1 |
| 外部捕获后重放 | APPLICATION_ONLY | 42 | True | 0 | 0 | 1 | 0 | 0 | 1 |
| 外部捕获后重放 | PHYSICAL_ONLY | 42 | True | 0 | 0 | 0 | 1 | 1 | 1 |
| 外部捕获后重放 | COMBINED | 42 | True | 0 | 0 | 0 | 1 | 1 | 1 |
| 外部洪泛与严格模式恢复 | APPLICATION_ONLY | 0 | True | 100 | 0 | 0 | 0 | 0 | 102 |
| 外部洪泛与严格模式恢复 | PHYSICAL_ONLY | 0 | True | 0 | 0 | 0 | 100 | 100 | 3 |
| 外部洪泛与严格模式恢复 | COMBINED | 0 | True | 0 | 0 | 0 | 100 | 100 | 4 |
| 外部洪泛与严格模式恢复 | APPLICATION_ONLY | 1 | True | 100 | 0 | 0 | 0 | 0 | 102 |
| 外部洪泛与严格模式恢复 | PHYSICAL_ONLY | 1 | True | 0 | 0 | 0 | 100 | 100 | 3 |
| 外部洪泛与严格模式恢复 | COMBINED | 1 | True | 0 | 0 | 0 | 100 | 100 | 4 |
| 外部洪泛与严格模式恢复 | APPLICATION_ONLY | 42 | True | 100 | 0 | 0 | 0 | 0 | 102 |
| 外部洪泛与严格模式恢复 | PHYSICAL_ONLY | 42 | True | 0 | 0 | 0 | 100 | 100 | 3 |
| 外部洪泛与严格模式恢复 | COMBINED | 42 | True | 0 | 0 | 0 | 100 | 100 | 4 |
| 合法无线设备在HMAC后篡改 | APPLICATION_ONLY | 0 | True | 0 | 5 | 0 | 0 | 0 | 5 |
| 合法无线设备在HMAC后篡改 | PHYSICAL_ONLY | 0 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 合法无线设备在HMAC后篡改 | COMBINED | 0 | True | 0 | 5 | 0 | 0 | 0 | 5 |
| 合法无线设备在HMAC后篡改 | APPLICATION_ONLY | 1 | True | 0 | 5 | 0 | 0 | 0 | 5 |
| 合法无线设备在HMAC后篡改 | PHYSICAL_ONLY | 1 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 合法无线设备在HMAC后篡改 | COMBINED | 1 | True | 0 | 5 | 0 | 0 | 0 | 5 |
| 合法无线设备在HMAC后篡改 | APPLICATION_ONLY | 42 | True | 0 | 5 | 0 | 0 | 0 | 5 |
| 合法无线设备在HMAC后篡改 | PHYSICAL_ONLY | 42 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 合法无线设备在HMAC后篡改 | COMBINED | 42 | True | 0 | 5 | 0 | 0 | 0 | 5 |
| 异常业务内容经过正常认证 | APPLICATION_ONLY | 0 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 异常业务内容经过正常认证 | PHYSICAL_ONLY | 0 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 异常业务内容经过正常认证 | COMBINED | 0 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 异常业务内容经过正常认证 | APPLICATION_ONLY | 1 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 异常业务内容经过正常认证 | PHYSICAL_ONLY | 1 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 异常业务内容经过正常认证 | COMBINED | 1 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 异常业务内容经过正常认证 | APPLICATION_ONLY | 42 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 异常业务内容经过正常认证 | PHYSICAL_ONLY | 42 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 异常业务内容经过正常认证 | COMBINED | 42 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 正常弱信号与低质量指纹 | APPLICATION_ONLY | 0 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 正常弱信号与低质量指纹 | PHYSICAL_ONLY | 0 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 正常弱信号与低质量指纹 | COMBINED | 0 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 正常弱信号与低质量指纹 | APPLICATION_ONLY | 1 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 正常弱信号与低质量指纹 | PHYSICAL_ONLY | 1 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 正常弱信号与低质量指纹 | COMBINED | 1 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 正常弱信号与低质量指纹 | APPLICATION_ONLY | 42 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 正常弱信号与低质量指纹 | PHYSICAL_ONLY | 42 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 正常弱信号与低质量指纹 | COMBINED | 42 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 上报链路断开后恢复 | APPLICATION_ONLY | 0 | True | 20 | 0 | 0 | 0 | 0 | 23 |
| 上报链路断开后恢复 | PHYSICAL_ONLY | 0 | True | 0 | 0 | 0 | 20 | 20 | 4 |
| 上报链路断开后恢复 | COMBINED | 0 | True | 0 | 0 | 0 | 20 | 20 | 8 |
| 上报链路断开后恢复 | APPLICATION_ONLY | 1 | True | 20 | 0 | 0 | 0 | 0 | 23 |
| 上报链路断开后恢复 | PHYSICAL_ONLY | 1 | True | 0 | 0 | 0 | 20 | 20 | 4 |
| 上报链路断开后恢复 | COMBINED | 1 | True | 0 | 0 | 0 | 20 | 20 | 8 |
| 上报链路断开后恢复 | APPLICATION_ONLY | 42 | True | 20 | 0 | 0 | 0 | 0 | 23 |
| 上报链路断开后恢复 | PHYSICAL_ONLY | 42 | True | 0 | 0 | 0 | 20 | 20 | 4 |
| 上报链路断开后恢复 | COMBINED | 42 | True | 0 | 0 | 0 | 20 | 20 | 8 |
| 完全被动窃听的不可检测边界 | APPLICATION_ONLY | 0 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 完全被动窃听的不可检测边界 | PHYSICAL_ONLY | 0 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 完全被动窃听的不可检测边界 | COMBINED | 0 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 完全被动窃听的不可检测边界 | APPLICATION_ONLY | 1 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 完全被动窃听的不可检测边界 | PHYSICAL_ONLY | 1 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 完全被动窃听的不可检测边界 | COMBINED | 1 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 完全被动窃听的不可检测边界 | APPLICATION_ONLY | 42 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 完全被动窃听的不可检测边界 | PHYSICAL_ONLY | 42 | True | 0 | 0 | 0 | 0 | 0 | 0 |
| 完全被动窃听的不可检测边界 | COMBINED | 42 | True | 0 | 0 | 0 | 0 | 0 | 0 |

## 边界与阅读说明

- 当前缺少对正常认证后的异常业务内容进行独立识别的规则；对应边界用例检查通过不代表检测成功。
- 当前攻击枚举只支持 Flooding，不支持独立 Jamming 用例；不能声称射频白名单能消除干扰。
- 被动窃听、合法硬件内部攻击及无合格观测的物理检测率为不可评估，不填成成功率。
- 物理模式的透明到达不等同于业务执行成功；管理协议认证与未知业务解析分开处理。
- 各模式使用同一用例输入和种子；防御改变报告与后续流量，因此不保证每次空口观测完全相同。
- HMAC、重放和射频计数是各层实际事件数，不是可相加的攻击数或检测率。
- 每次运行的 result.json 保存检查依据、实际中心报告和物理评估分母；未导出数据时 schema_validation.valid 为 null。
