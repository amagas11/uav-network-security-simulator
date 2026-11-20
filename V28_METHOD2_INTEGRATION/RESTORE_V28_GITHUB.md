# 从 GitHub 恢复 V28

V28 位于仓库的 `V28_METHOD2_INTEGRATION/`，原仓库文件保持原样。请进入该子目录运行，避免误启动仓库根目录的旧版。

## 前端演示

安装 Node.js（满足 `^20.19.0 || >=22.12.0`，以 package.json 为准）。在 PowerShell 中：

```powershell
git clone --branch feature/v28-method2-integration https://github.com/amagas11/uav-network-security-simulator.git
cd uav-network-security-simulator/V28_METHOD2_INTEGRATION/v8_platform/UAV-project/UAV-project
npm ci
npm run build
npm run preview -- --host 127.0.0.1 --port 4173
```

打开 http://127.0.0.1:4173 。端口如被占用，请选其他空闲端口，不要终止其他项目。

正式演示读取预生成数据，无需启动 FastAPI。方法一 100 条、方法二 80 条均在 `public/waypoint-offline/`，保留原始 JSON、manifest 和来源 Run；不需要另外下载模型、Git LFS 文件或重新生成数据。RFF 是特征级模拟方法，模板和判决证据保存在 Run 中；窃听不适用第二种 RFF 检测。

## 后端与验证

安装 Python >=3.10（本轮恢复测试使用版本见发布报告），在新克隆的 V28 子目录执行：

```powershell
cd v8_platform
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe tools/verify_waypoint_offline100.py
.\.venv\Scripts\python.exe tools/verify_method2.py
.\.venv\Scripts\python.exe tools/audit_replay_semantics.py
```

前端测试命令：`npm run test:presentation`、`npm run test:closure`、`npm run type-check`。

## 文件范围和字节校验

`GITHUB_SOURCE_MANIFEST.json` 列出纳入本次发布的原始文件大小和 SHA-256。可用 Python 遍历清单并与实际文件摘要比较。目录内 `.gitattributes` 禁止 Git 自动转换这些文件的换行，以保护原始数据及历史回归摘要。

发布保留现用源码、配置、依赖声明、方法一/二数据、Person-A、历史回归引用、实验结果和必要测试证据。node_modules、缓存、dist 可以按上述命令重建。历史交付 ZIP、其解压副本、旧来源仓库副本、本地通信记录及非测试依赖的重复截图不重复上传，仍保留在原始本地工程中。未使用分片规避 Git 限制，未配置 LFS。

原有 `SHA256_FILES.json` 等历史清单及文档按原字节保留，可能描述历史正式包或本地路径；它们不是此次 GitHub 发布范围的清单。此次范围以 `GITHUB_SOURCE_MANIFEST.json` 和外部上传报告为准。历史打包脚本仍是原始代码，不会在启动演示时自动执行。

本文是新增的恢复说明，不改变任何原始业务代码、配置或离线数据。
