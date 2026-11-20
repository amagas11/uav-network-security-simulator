# V24 五种攻击验收

当前验收见V24_DELIVERY_REPORT.md的五类闭环、614项后端与Chrome矩阵；完整日志见verification_v24。V23历史验收完整保留在history/V23/WAYPOINT_ATTACK_VERIFICATION.md。

DoS测试覆盖0、7、8、9、20pps及配置12实际6；阈值HOLD不是A完成，保护开关不自动移动。只有真实可信B接受释放，动态角色、M连续性与最终完成都有断言。其他四种算法保持，新的初始布局由真实运行生成；Eaves操作员停止和AES防密文泄露仍为两项独立因果。
