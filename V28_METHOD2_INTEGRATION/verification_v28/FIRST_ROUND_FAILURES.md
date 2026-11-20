# 首轮实际失败与修复

首次在项目根目录运行新增pytest时，3个模块因未进入v8_platform而无法导入swarm_sim。改为在v8_platform运行，145项通过（rff-first-run.log）。

首次完整后端回归：757通过、2失败、2第三方警告。失败项目：

- test_sealed_dataset_and_replay_reproducibility：提取共享入口改变了waypoint_demo.py的生成源码摘要。原manifest禁止更改，因此恢复原文件完整字节；将扩展接收逻辑放入waypoint_rff_execution.py，继承原reject/activate/运动，而方法一仍直接使用原文件。
- test_final_package_has_ascii_directories_and_default_extractall_works：旧打包工具扫描了原版已存在的delivery/independent-extract中文历史目录。调整打包工具排除交付、历史和验证目录，不修改测试断言或Person-A算法。

同轮offline100验证也因生成源码摘要不一致失败；原因及修复同上。该轮npm ci、前端专项、11个闭环、type-check、build、Person-A及RFF独立数据验证通过。

run_checks.py第二次运行覆盖了同名首轮文本日志；本文件如实保留首轮失败项目与原因，未将首轮标记为PASS。最终独立包复验采用独立目录保存新日志。
