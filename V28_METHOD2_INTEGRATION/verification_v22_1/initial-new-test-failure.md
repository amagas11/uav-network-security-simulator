首次新增测试执行：`python -m pytest -q tests/test_eaves_operator_hold.py`

结果：18 passed，1 failed（FDI参数），2 warnings，4.36s。
失败断言：预期第11条FDI主记录之后 current_task_source == 2，实际为1。

原因：新测试错误地假定FDI与Spoofing/Replay在该记录内具有相同辅助流量。
源码及事件证明，FDI捕获新B时，可信B先被03接受，随后篡改X被拒绝。
修正方式：将“单独拒绝恶意报文不能清除旧任务”的新增测试隔离为直接发送既有恶意帧；另增测试确认FDI正常演示的辅助B真实恢复先于X拒绝。
未修改任何V22原有测试或后端FDI逻辑。保留此次失败记录，不标为通过。
