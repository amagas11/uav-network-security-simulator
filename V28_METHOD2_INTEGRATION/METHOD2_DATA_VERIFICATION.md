# 双数据源完整性与复算

方法一public/waypoint-offline/v1的七JSON原字节保持；总览仍100条、五类各20。原manifest不修改。verify_waypoint_offline100.py未改，仍重执行原五组运行并严格比较全部结果、认证、任务和轨迹。

新增public/waypoint-offline/method2：四个Run、records.json、独立manifest.json；80条真实主发射记录（4/6/6/4阶段）。每条都有实际emission/frame/RFF_CHECKED/任务及轨迹引用。附带全部辅助洪泛/FDI捕获，不复制主记录凑数。

verify_method2.py检查文件SHA、80条与四Run一致、引用、20记录/组、Replay wire，并重新执行全部四Run和每个RFF身份识别，比较全部数据。浏览器在解析JSON前核对五个文件原始字节SHA，再检验记录、事件、Frame、轨迹、模板及观测关联。篡改records或Run导致显式错误并禁止播放。

RFF_CHECKED记录身份/距离/质量/阈值、模板版本和策略；SHARED_COUNTERMEASURE_EXECUTED记录真实调用后的结果。HMAC和新鲜度仅诊断。当前页面按真实事件时间显示；完整技术折叠区明确标为本条最终结果，保留原XYZ。

本轮实际复验日志在verification_v28/round2。正式ZIP的独立解压及运行证据以ZIP外部release验证报告为准，不用开发日志冒充。
