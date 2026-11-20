# V22.2 数据与原版保护

正式V22.1.1基线：87,287,329 bytes，960成员，SHA-256 b141fd6cc16f6d84ad4eb12227754dceafb1d915405ecaab1d476c4826220a85；ZIP CRC完整性通过。

V21_FINAL、V22、V22.1、V22.1.1四个原始目录的全部文件集合及字节哈希、四个ZIP均与开始前一致。详细数量和哈希见verification_v22_2/protection-results.json。后端swarm_sim/app/tests及Person-A未修改。没有重新运行数据生成器、重选报文或修改manifest。

浏览器先读取manifest，六个原始字节流Web Crypto SHA-256一致后解析；检查100条、每类20、连续唯一编号、四阶段、Run身份、Frame/发送/事件/轨迹/捕获关联和最终任务。篡改报文、Run、关联以及缺少Web Crypto的四种真实Chrome测试全部禁止播放。该校验信任本地manifest，不宣称它是远程签名认证。

| 文件（均为原字节） | SHA-256 |
|---|---|
| dos.json | 124219b1e0d2dc74f68935f61f038100aafd2559f12c3d8f90c19f2ea3807834 |
| eavesdropping.json | bc4923224c8dd8b902c740fc592bc3c768382fcf6b3402ede3ab2baffd3f2fca |
| fdi.json | fb182b86778f61f795dd096921e1155f6dbd27b8b6528d031ea8ed7ccf6202a8 |
| manifest.json | 6e41ea3b21d27867fdde5b11eceb924f8d2819b7d702a6361950c6dfb68418fd |
| records.json | cc9a7da9507feed8cef8248dfe940c57106d338e7a88581b580be76c40506756 |
| replay.json | fcd8a36bab3bb6807ad2b9e1917530cd2cbf0e26532fea9d2e56182c2409120d |
| spoofing.json | ce70b40183f7b563b97856ec5347f42026f6c85cc188c92d1f1b906c6d95030e |

整个records.json不变，因而不仅其他80条，全部100条、原Frame、认证结果、位置、轨迹和事件引用均不变。包内SHA256_FILES.json校验除自身之外的实际文件；最终ZIP摘要和独立解压复验在包外提供。
