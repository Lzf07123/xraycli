package app

type compValueKind int

const (
	compBool compValueKind = iota
	compString
	compInt
	compEnum
	compFile
	compDir
	compZipFile
	compDynamic
)

type compItem struct {
	Value string
	Desc  string
}

type flagSpec struct {
	Name        string
	Desc        string
	Kind        compValueKind
	Repeatable  bool
	Enums       []compItem
	Dynamic     string
	Exclusive   []string
	DefaultTrue bool
}

type cmdSpec struct {
	Name    string
	Desc    string
	Subcmds []cmdSpec
	Flags   []flagSpec
}

var exportFormatEnums = []compItem{
	{Value: "uri", Desc: "默认客户端链接（含握手提示）"},
	{Value: "stash", Desc: "Stash 链接（含握手提示）"},
	{Value: "shadowrocket", Desc: "小火箭原始链接"},
	{Value: "substore", Desc: "Sub-Store 共用 JSON 源"},
	{Value: "substore-jsonl", Desc: "Sub-Store 每条线路两行 JSONL"},
	{Value: "universal", Desc: "Sub-Store 每条线路一行 JSONL"},
	{Value: "universal-script", Desc: "Sub-Store 配套适配脚本"},
	{Value: "json", Desc: "Xray 客户端 JSON 配置"},
}

func sharedSelectFlags(hasAutoSNI bool) []flagSpec {
	sniFileEx := []string{"target"}
	targetEx := []string{"sni-file", "rotate-sni"}
	if hasAutoSNI {
		sniFileEx = append(sniFileEx, "sni-dir")
		targetEx = append(targetEx, "auto-sni", "sni-dir")
	}
	return []flagSpec{
		{Name: "sni-file", Desc: "授权域名列表文件", Kind: compFile, Exclusive: sniFileEx},
		{Name: "target", Desc: "固定 REALITY 目标与 SNI", Kind: compDynamic, Dynamic: "sni", Exclusive: targetEx},
		{Name: "port-range", Desc: "随机端口范围，默认 49152-65535", Kind: compString, Exclusive: []string{"port"}},
		{Name: "port", Desc: "固定 TCP 端口", Kind: compInt, Exclusive: []string{"port-range", "rotate-port"}},
		{Name: "rotate-port", Desc: "选择不同的端口", Kind: compBool, Exclusive: []string{"port"}},
		{Name: "rotate-sni", Desc: "从授权候选中选择不同的 SNI", Kind: compBool, Exclusive: []string{"target"}},
		{Name: "zone", Desc: "firewalld 入站区域", Kind: compDynamic, Dynamic: "zone"},
	}
}

func deployFlags(includeUpOnly bool) []flagSpec {
	flags := sharedSelectFlags(true)
	if includeUpOnly {
		flags = append(flags, flagSpec{
			Name: "dry-run", Desc: "仅预览变更，不写入文件、服务与防火墙", Kind: compBool, Exclusive: []string{"show-uri"},
		})
	}
	flags = append(flags,
		flagSpec{Name: "hy2", Desc: "启用 Hysteria2 应急入口", Kind: compBool, Exclusive: []string{"no-hy2"}},
		flagSpec{
			Name: "no-hy2", Desc: "关闭本机 Hy2 入口，保留所有上游", Kind: compBool,
			Exclusive: []string{"hy2", "hy2-port", "hy2-cert", "hy2-key", "hy2-sni", "rotate-hy2-cert", "rotate-hy2-password"},
		},
		flagSpec{Name: "hy2-port", Desc: "启用 Hy2，指定 same 或固定 UDP 端口", Kind: compDynamic, Dynamic: "hy2-port", Exclusive: []string{"no-hy2"}},
		flagSpec{Name: "hy2-cert", Desc: "CA 签发的 PEM 证书链文件", Kind: compFile, Exclusive: []string{"no-hy2", "rotate-hy2-cert"}},
		flagSpec{Name: "hy2-key", Desc: "与证书配套的私有 PEM 密钥文件", Kind: compFile, Exclusive: []string{"no-hy2", "rotate-hy2-cert"}},
		flagSpec{Name: "hy2-sni", Desc: "CA 证书对应名称（需配合 --hy2-cert）", Kind: compString, Exclusive: []string{"no-hy2"}},
		flagSpec{Name: "rotate-hy2-cert", Desc: "重新生成 Hy2 自签证书", Kind: compBool, Exclusive: []string{"no-hy2", "hy2-cert", "hy2-key"}},
		flagSpec{Name: "rotate-hy2-password", Desc: "更换指定上游或 @direct 的 Hy2 入口密码", Kind: compDynamic, Dynamic: "hy2-password-target", Exclusive: []string{"no-hy2"}},
		flagSpec{Name: "force", Desc: "覆盖与当前修订不一致的托管 server.json", Kind: compBool},
		flagSpec{Name: "host", Desc: "客户端连接的服务器 IPv4 或域名", Kind: compString},
		flagSpec{Name: "tag", Desc: "追加入口标签（可重复指定，传空清空）", Kind: compString, Repeatable: true},
		flagSpec{Name: "allow-direct", Desc: "中转时同时提供本机直出线路", Kind: compBool, Exclusive: []string{"no-direct"}},
		flagSpec{Name: "no-direct", Desc: "停用本机直出，至少保留一个上游", Kind: compBool, Exclusive: []string{"allow-direct"}},
		flagSpec{Name: "auto-sni", Desc: "从授权资产优选 SNI 并验证本机连接", Kind: compBool, Exclusive: []string{"target"}},
		flagSpec{Name: "sni-dir", Desc: "授权资产目录（需配合 --auto-sni）", Kind: compDir, Exclusive: []string{"sni-file", "target"}},
	)
	if includeUpOnly {
		flags = append(flags,
			flagSpec{Name: "json", Desc: "以 JSON 输出预览（需配合 --dry-run）", Kind: compBool},
			flagSpec{Name: "show-uri", Desc: "正式部署后在交互终端显示客户端链接", Kind: compBool, Exclusive: []string{"dry-run"}},
			flagSpec{Name: "archive", Desc: "官方 Xray-core 本地 ZIP 文件", Kind: compZipFile},
			flagSpec{Name: "non-interactive", Desc: "缺少首次参数时直接报错，不交互询问", Kind: compBool},
			flagSpec{Name: "upgrade-core", Desc: "将已验证的旧核心迁移到内置版本", Kind: compBool},
		)
	} else {
		flags = append(flags, flagSpec{Name: "json", Desc: "以 JSON 输出变更预览", Kind: compBool})
	}
	return flags
}

func editPreviewFlags() []flagSpec {
	return []flagSpec{
		{Name: "dry-run", Desc: "预览变更，不写入文件、服务或防火墙", Kind: compBool},
		{Name: "json", Desc: "以 JSON 输出预览（需配合 --dry-run）", Kind: compBool},
	}
}

func completionCommands() []cmdSpec {
	selectFlags := append(sharedSelectFlags(false),
		flagSpec{Name: "dry-run", Desc: "仅预览，保留现有文件、服务与防火墙", Kind: compBool},
		flagSpec{Name: "state", Desc: "由 root 管理的选参状态文件", Kind: compFile},
	)
	return []cmdSpec{
		{Name: "up", Desc: "部署或更新节点并配置服务与防火墙", Flags: deployFlags(true)},
		{Name: "plan", Desc: "预览配置、服务与防火墙变更", Flags: deployFlags(false)},
		{Name: "list", Desc: "列出当前入口和全部可导出线路", Flags: []flagSpec{
			{Name: "json", Desc: "以 JSON 列出配置，不输出凭据", Kind: compBool},
		}},
		{Name: "upstream", Desc: "管理服务端中转上游", Subcmds: []cmdSpec{
			{Name: "list", Desc: "列出全部中转上游", Flags: []flagSpec{
				{Name: "json", Desc: "以 JSON 列出上游，不输出凭据", Kind: compBool},
			}},
			{Name: "add", Desc: "按名称添加一条上游", Flags: append([]flagSpec{
				{Name: "name", Desc: "新上游名称（区分大小写，可用 default）", Kind: compString},
				{Name: "file", Desc: "只含一条上游链接的私有文件", Kind: compFile},
				{Name: "allow-direct", Desc: "同时保留本机直出线路", Kind: compBool},
			}, editPreviewFlags()...)},
			{Name: "update", Desc: "更换同名上游的落地配置", Flags: append([]flagSpec{
				{Name: "name", Desc: "要更新的已有上游名称", Kind: compDynamic, Dynamic: "upstream"},
				{Name: "file", Desc: "只含一条上游链接的私有文件", Kind: compFile},
			}, editPreviewFlags()...)},
			{Name: "remove", Desc: "删除指定名称的上游", Flags: append([]flagSpec{
				{Name: "name", Desc: "要删除的已有上游名称", Kind: compDynamic, Dynamic: "upstream"},
			}, editPreviewFlags()...)},
			{Name: "clear", Desc: "清空全部上游并恢复直连", Flags: editPreviewFlags()},
			{Name: "prune", Desc: "预览或清理连续两次转发失败的上游", Flags: []flagSpec{
				{Name: "apply", Desc: "重新检测并实际移除故障上游", Kind: compBool},
			}},
		}},
		{Name: "tag", Desc: "管理节点入口标签", Subcmds: []cmdSpec{
			{Name: "list", Desc: "列出当前入口标签", Flags: []flagSpec{
				{Name: "json", Desc: "以 JSON 列出入口标签", Kind: compBool},
			}},
			{Name: "add", Desc: "追加入口标签", Flags: append([]flagSpec{
				{Name: "tag", Desc: "要追加的入口标签（可重复指定）", Kind: compString, Repeatable: true},
			}, editPreviewFlags()...)},
			{Name: "remove", Desc: "删除指定入口标签", Flags: append([]flagSpec{
				{Name: "tag", Desc: "要删除的已有入口标签（可重复指定）", Kind: compDynamic, Dynamic: "tag", Repeatable: true},
			}, editPreviewFlags()...)},
			{Name: "set", Desc: "替换全部入口标签（传空字符串清空）", Flags: append([]flagSpec{
				{Name: "tag", Desc: "新的入口标签（可重复指定）", Kind: compString, Repeatable: true},
			}, editPreviewFlags()...)},
		}},
		{Name: "history", Desc: "列出本节点保留的完整历史修订", Flags: []flagSpec{
			{Name: "json", Desc: "以 JSON 列出修订历史", Kind: compBool},
		}},
		{Name: "diff", Desc: "比较本节点两份历史修订的差异", Flags: []flagSpec{
			{Name: "from", Desc: "起始修订号，默认上一修订", Kind: compDynamic, Dynamic: "revision"},
			{Name: "to", Desc: "目标修订号，默认当前修订", Kind: compDynamic, Dynamic: "revision"},
			{Name: "json", Desc: "以 JSON 输出修订差异", Kind: compBool},
		}},
		{Name: "doctor", Desc: "一键诊断修订、服务、防火墙、SNI 和各条线路", Flags: []flagSpec{
			{Name: "json", Desc: "以 JSON 输出诊断汇总", Kind: compBool},
		}},
		{Name: "sni", Desc: "列出、优选或复测授权 SNI 站点", Subcmds: []cmdSpec{
			{Name: "list", Desc: "离线列出授权 SNI 候选域名", Flags: []flagSpec{
				{Name: "sni-file", Desc: "授权域名列表文件", Kind: compFile, Exclusive: []string{"sni-dir"}},
				{Name: "sni-dir", Desc: "授权资产目录", Kind: compDir, Exclusive: []string{"sni-file"}},
			}},
			{Name: "best", Desc: "检测候选站点并推荐最佳 SNI", Flags: []flagSpec{
				{Name: "sni-file", Desc: "授权域名列表文件", Kind: compFile, Exclusive: []string{"sni-dir"}},
				{Name: "sni-dir", Desc: "授权资产目录", Kind: compDir, Exclusive: []string{"sni-file"}},
				{Name: "json", Desc: "以 JSON 输出检测排名", Kind: compBool},
			}},
			{Name: "check", Desc: "复测当前节点的 SNI 目标握手", Flags: []flagSpec{
				{Name: "json", Desc: "以 JSON 输出检测结果", Kind: compBool},
			}},
		}},
		{Name: "verify", Desc: "验证本机转发和目标 TLS 握手", Flags: []flagSpec{
			{Name: "json", Desc: "以 JSON 输出线路验证结果", Kind: compBool},
		}},
		{Name: "status", Desc: "检查服务、监听、活动区域与防火墙规则", Flags: []flagSpec{
			{Name: "json", Desc: "以 JSON 显示检查结果（默认开启，传 --json=false 显示文本）", Kind: compBool, DefaultTrue: true},
		}},
		{Name: "export", Desc: "导出客户端链接或 JSON 配置", Flags: []flagSpec{
			{Name: "protocol", Desc: "客户端入口协议", Kind: compEnum, Enums: []compItem{
				{Value: vless, Desc: "VLESS + REALITY 日常入口"},
				{Value: hy2, Desc: "Hysteria2 应急 UDP 入口"},
			}},
			{Name: "direct", Desc: "仅导出本机直出线路", Kind: compBool, Exclusive: []string{"upstream"}},
			{Name: "upstream", Desc: "按名称导出单条中转线路", Kind: compDynamic, Dynamic: "upstream", Exclusive: []string{"direct"}},
			{Name: "format", Desc: "导出格式", Kind: compDynamic, Dynamic: "export-format"},
			{Name: "out", Desc: "保存至新文件，默认输出至终端", Kind: compFile},
		}},
		{Name: "rollback", Desc: "回滚到上一修订或指定修订", Flags: []flagSpec{
			{Name: "revision", Desc: "要恢复的 64 位完整修订号", Kind: compDynamic, Dynamic: "revision"},
			{Name: "dry-run", Desc: "仅预览回滚，不修改文件与服务", Kind: compBool, Exclusive: []string{"show-uri"}},
			{Name: "json", Desc: "以 JSON 输出回滚预览（需配合 --dry-run）", Kind: compBool},
			{Name: "show-uri", Desc: "正式回滚后在交互终端显示客户端链接", Kind: compBool, Exclusive: []string{"dry-run"}},
			{Name: "archive", Desc: "官方 Xray-core 本地 ZIP 文件", Kind: compZipFile},
		}},
		{Name: "recover", Desc: "预览或恢复中断的部署变更", Flags: []flagSpec{
			{Name: "apply", Desc: "执行中断恢复，默认仅预览", Kind: compBool},
			{Name: "state", Desc: "独立 select 使用的状态文件", Kind: compFile},
		}},
		{Name: "prune", Desc: "预览或清理非当前、非上一历史修订", Flags: []flagSpec{
			{Name: "apply", Desc: "实际删除符合条件的历史修订", Kind: compBool},
			{Name: "all", Desc: "仅限无已部署节点时清理全部修订", Kind: compBool},
			{Name: "json", Desc: "以 JSON 输出修订清理预览或结果", Kind: compBool},
		}},
		{Name: "uninstall", Desc: "预览或移除托管服务、端口与规则，--purge 完整清理", Flags: []flagSpec{
			{Name: "apply", Desc: "执行清理，默认仅预览", Kind: compBool},
			{Name: "purge", Desc: "完整清理节点、托管端口、全部修订、全部核心及空目录", Kind: compBool},
			{Name: "remove-core", Desc: "额外删除全部摘要匹配的独立核心", Kind: compBool},
			{Name: "force", Desc: "允许卸载已改动的托管 server.json", Kind: compBool},
			{Name: "resolve-pending", Desc: "校验并直接拆解中断的 .pending 变更与关联端口", Kind: compBool},
			{Name: "json", Desc: "以 JSON 输出清理预览或结果", Kind: compBool},
			{Name: "state", Desc: "独立 select 使用的状态文件", Kind: compFile},
		}},
		{Name: "select", Desc: "部署前独立选参并放行端口", Flags: selectFlags},
		{Name: "completion", Desc: "输出 Shell 自动补齐脚本（RPM 安装已自动配置）", Subcmds: []cmdSpec{
			{Name: "bash", Desc: "输出 Bash 自动补齐脚本"},
			{Name: "zsh", Desc: "输出 Zsh 自动补齐脚本"},
			{Name: "fish", Desc: "输出 Fish 自动补齐脚本"},
		}},
		{Name: "version", Desc: "显示 xrayctl 与内置 Xray-core 版本", Flags: []flagSpec{
			{Name: "json", Desc: "以 JSON 输出版本信息", Kind: compBool},
		}},
		{Name: "help", Desc: "显示命令帮助说明"},
	}
}
