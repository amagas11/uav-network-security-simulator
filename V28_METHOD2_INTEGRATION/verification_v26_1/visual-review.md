# V26.1 开发最终构建视觉复核

实际打开round2截图检查；不是只检查截图文件存在。Chrome生产preview、无FastAPI。

- labels/1366-DOS-01.png：A正常执行，无提前悬停文案。
- labels/1366-DOS-05.png：动态UAV03中途悬停为紧凑单行，M正在悬停；文字不遮机体。
- labels/1366-DOS-11.png：接收机由M向B移动，M此前悬停位置，标记保留。
- labels/1366-DOS-20.png：B完成、主按钮已完成禁用；M历史标记无遮挡。
- labels/1366-EAVESDROPPING-05.png：本地跟随B，没有人工停止跟随。
- labels/1366-EAVESDROPPING-11.png：原地悬停/人工停止跟随两行，接收机执行C。
- labels/1600-DOS-05.png、1600-DOS-11.png、1600-EAVESDROPPING-11.png：上述三处分支清楚，无空白第二行。
- labels/1920-DOS-05.png、1920-DOS-11.png、1920-EAVESDROPPING-11.png：大分辨率下文字高度、居中、连接线与机体关系正常。
- labels/1366-SPOOFING-05.png、1366-FDI-11.png、1366-REPLAY-11.png：其他攻击任务标签保持原样，未混淆报文拒绝与当前任务。
- browser/1600-0-045.png：系统总览的单行DoS标签与子页面一致，右侧旧A暂停及完整证据仍保留。

初轮实际打开labels-diagnostic/failure.png，确认第60条0%时M自己的文字框盖住暂停圆环顶部；修复为把M加入现有避让障碍，最终图不再覆盖。未移动M、无人机、航点或轨迹。另一初轮失败是SVGMatrix单精度舍入；测试改读原始transform属性保留双精度，不降低容差。所有失败日志保留。

本记录是开发构建复核。正式ZIP解压后另行生成、打开对应截图，结果在外部正式证明中保存。运行方式为真实Chrome headless自动操作；并非人工逐帧看完每一帧。三种分辨率为1366×900、1600×900、1920×1080，full-page截图高度可能大于视口，符合页面原有纵向滚动布局。
