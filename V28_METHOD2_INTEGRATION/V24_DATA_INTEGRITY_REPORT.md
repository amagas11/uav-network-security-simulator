# V24 数据变更与保护

V23是V22.2的完整封装版，源码、Run、100条及安全结果相同，只有交付文档改名。当前运行的4188前端和8114后端来自同一V23解压目录，基线核对无文件差异；路径和PID见verification_v24/baseline.json。父工作区存在历史未提交修改，本次不写Git、不操作main。

新布局影响全部五类，因此重新运行全部五个后端Run，未手工修改JSON位置或安全结果。DoS新增中途HOLD，其他四种攻击业务机制保持。历史V23六个数据文件和manifest逐字节归档；详细前后文件哈希见verification_v24/data-integrity.json。原历史ZIP和源文件保护复验见protection-results.json。

验证器实际重新运行五个后端场景，比对整个Run的规范序列化内容，并重算HMAC、AES-GCM、CRC、重放帧、引用、事件顺序、任务及位置。浏览器额外验证原始字节摘要，篡改记录/Run、破坏引用和缺失Web Crypto均禁止播放。
