# V25.1 播放交互修正

本版只修正正式六页的播放器及其当前时刻显示。正式基线V25：SHA-256 `5424adcd1469dc23bf5b312ef8a5fb88a31602a4a3cb940ab13162a81ad709c3`，320339960字节，2638个ZIP成员，CRC通过。全部开发位于独立副本。

## 调用关系与修改矩阵

五个攻击View → WaypointReplay → WaypointOverview(family) → 独立createWaypointPlayback；总览 → WaypointOverview → offlinePlayback Pinia包装 → 同一createWaypointPlayback。两类页面共享已校验数据，拥有独立时钟、速度和进度。current/evidence/trajectory按index推导；recordTime按progress计算仿真时间；Outcome、Details、Map据真实样本和已发生事件显示。

|问题|修复位置|规则|自动与截图验收|
|---|---|---|---|
|完成仍显示继续、普通播放重置|waypointPlayback、WaypointOverview|completed优先，已完成禁用；play不重启，restart明确重启|六页完成、重播、再次完成、单时钟|
|阶段直接落在终点|waypointPlayback、WaypointOverview|playFrom先seekStart，Vue提交0%，再启动时钟；操作代次取消过期意图|MutationObserver记录0%真实DOM，随后检查自动运动|
|所有导航共享含糊seek|同上|seekStart、seekEnd、seekProgress分离；一般导航暂停于0%，阶段自动播放|前后边界、队列、类别、滑块、快速连点|
|起始时间相同但事件顺序不同|waypointScene、Details、Map|0%严格取before；排除本条同时间戳的后续事件与轨迹样本|100条×五进度，Eaves停止前后截图|
|首页默认详情、全局查询列表|WaypointOverview|首页默认队列，子页默认详情；容器ref限定自动滚动|001至100连续回放与十个边界截图|

## 状态与交互

- 首次加载首条0%，started=false，按钮“开始播放”。playing=true时“暂停”；未完成且已交互时“继续”；completed时“已完成”且禁用。
- completed = 最后一条且progress≥1。普通play在completed时无操作；重新播放只由restart明确启动，清除时钟、index=0、progress=0、elapsed=0。
- seekStart定位并暂停；seekEnd仅用于明确查看最终快照；seekProgress暂停并限制进度在[0,1]。索引限制在本页范围。
- playFrom先提交起始状态再自动播放。pause、重新定位、路由离开递增操作代次，失效的异步启动和旧回调无法推进。
- 总览3秒默认，子页6秒默认；已有速度选项不变。变速保留进度，不能更改仿真数据。路由离开暂停；子页重建，首页会话进度独立保留。
- 队列/详情及局部/集群切换不修改播放状态。队列自动滚动限定当前组件，卸载后ref为空。

## 相同仿真时间的边界

Eaves第071条before与OPERATOR_STOP_FOLLOW均为20.2秒，但before在该事件之前。0%使用before和此前事件；progress>0后按照原始时间和稳定样本顺序显示HOLD。没有人为延后事件、插入轨迹或改变停止位置。FDI防护阶段的合法B可能在同一条内先于篡改拒绝恢复，严格遵循该真实顺序。技术详情保留“本条最终结果”提示。

地图文件仅调整当前时刻的样本/事件选择；没有改布局、坐标、SVG、航点图形、颜色、缩放、15机示意或运动算法。七个静态文件、Python和全部历史证据保持原字节。
