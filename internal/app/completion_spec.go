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
		sniFileEx = append(sniFileEx, "sni-directory")
		targetEx = append(targetEx, "auto-sni", "sni-directory")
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
			Exclusive: []string{"hy2", "hy2-port", "hy2-certificate", "hy2-key", "hy2-sni", "rotate-hy2-certificate", "rotate-hy2-password"},
		},
		flagSpec{Name: "hy2-port", Desc: "启用 Hy2，指定 same 或固定 UDP 端口", Kind: compDynamic, Dynamic: "hy2-port", Exclusive: []string{"no-hy2"}},
		flagSpec{Name: "hy2-certificate", Desc: "CA 签发的 PEM 证书链文件", Kind: compFile, Exclusive: []string{"no-hy2", "rotate-hy2-certificate"}},
		flagSpec{Name: "hy2-key", Desc: "与证书配套的私有 PEM 密钥文件", Kind: compFile, Exclusive: []string{"no-hy2", "rotate-hy2-certificate"}},
		flagSpec{Name: "hy2-sni", Desc: "CA 证书对应名称（需配合 --hy2-certificate）", Kind: compString, Exclusive: []string{"no-hy2"}},
		flagSpec{Name: "rotate-hy2-certificate", Desc: "重新生成 Hy2 自签证书", Kind: compBool, Exclusive: []string{"no-hy2", "hy2-certificate", "hy2-key"}},
		flagSpec{Name: "rotate-hy2-password", Desc: "更换指定上游或 @direct 的 Hy2 入口密码", Kind: compDynamic, Dynamic: "hy2-password-target", Exclusive: []string{"no-hy2"}},
		flagSpec{Name: "force", Desc: "覆盖与当前修订不一致的托管 server.json", Kind: compBool},
		flagSpec{Name: "host", Desc: "客户端连接的服务器 IPv4 或域名（省略时自动探测公网 IPv4）", Kind: compString},
		flagSpec{Name: "tag", Desc: "追加入口标签（可重复指定，传空清空）", Kind: compString, Repeatable: true},
		flagSpec{Name: "allow-direct", Desc: "中转时同时提供本机直出线路", Kind: compBool, Exclusive: []string{"no-direct"}},
		flagSpec{Name: "no-direct", Desc: "停用本机直出，至少保留一个上游", Kind: compBool, Exclusive: []string{"allow-direct"}},
		flagSpec{Name: "auto-sni", Desc: "从授权资产优选 SNI 并验证本机连接", Kind: compBool, Exclusive: []string{"target"}},
		flagSpec{Name: "sni-directory", Desc: "授权资产目录（需配合 --auto-sni）", Kind: compDir, Exclusive: []string{"sni-file", "target"}},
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

var meshRoleEnums = []compItem{
	{Value: "entry", Desc: "入口中转机"},
	{Value: "exit", Desc: "纯落地机"},
	{Value: "relay", Desc: "双向互备节点"},
	{Value: "none", Desc: "纯控制机（无代理业务）"},
}

var meshMemberRoleEnums = []compItem{
	{Value: "auto", Desc: "按 cluster.yaml roleByRegion 自动赋角色"},
	{Value: "entry", Desc: "入口中转机"},
	{Value: "exit", Desc: "纯落地机"},
	{Value: "relay", Desc: "双向互备节点"},
}

var meshLevelEnums = []compItem{
	{Value: "info", Desc: "常规事件"},
	{Value: "warn", Desc: "告警事件"},
	{Value: "error", Desc: "错误事件"},
}

func meshSubcommands() []cmdSpec {
	return []cmdSpec{
		{Name: "init", Desc: "初始化集群控制面与 Cluster CA", Flags: []flagSpec{
			{Name: "role", Desc: "控制机兼任角色", Kind: compEnum, Enums: meshRoleEnums},
			{Name: "name", Desc: "显式指定集群识别编号（如 HK01）", Kind: compString},
			{Name: "control-host", Desc: "显式指定控制机公网 IPv4（默认自动探测）", Kind: compString},
			{Name: "dry-run", Desc: "仅预览初始化结果", Kind: compBool},
			{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool},
		}},
		{Name: "token", Desc: "签发与管理短期入群口令", Subcmds: []cmdSpec{
			{Name: "create", Desc: "签发短期入群口令", Flags: []flagSpec{
				{Name: "role", Desc: "允许角色边界", Kind: compEnum, Enums: meshMemberRoleEnums},
				{Name: "name", Desc: "为单个节点预指定集群识别编号", Kind: compString},
				{Name: "ttl", Desc: "口令有效期（如 30m、2h）", Kind: compString},
				{Name: "uses", Desc: "口令最大使用次数", Kind: compInt},
				{Name: "print-join-command", Desc: "输出复制即用 heredoc 加入命令", Kind: compBool},
				{Name: "output", Desc: "将加入口令保存至 0600 新文件", Kind: compFile},
				{Name: "show-secret", Desc: "配合 --output 时显式允许标准输出回显明文口令（慎用）", Kind: compBool},
				{Name: "json", Desc: "以 JSON 输出口令元数据", Kind: compBool},
			}},
			{Name: "list", Desc: "查看活跃加入口令（不显示 secret）", Flags: []flagSpec{
				{Name: "json", Desc: "以 JSON 列出令牌元数据", Kind: compBool},
			}},
			{Name: "revoke", Desc: "立即作废指定令牌", Flags: []flagSpec{
				{Name: "id", Desc: "要作废的令牌 ID", Kind: compDynamic, Dynamic: "mesh-token"},
				{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool},
			}},
		}},
		{Name: "join", Desc: "使用加入口令完成 TLS Bootstrapping 加入集群", Flags: []flagSpec{
			{Name: "token-stdin", Desc: "从标准输入读取加入口令", Kind: compBool, Exclusive: []string{"file"}},
			{Name: "file", Desc: "从 0600 文件读取加入口令", Kind: compFile, Exclusive: []string{"token-stdin"}},
			{Name: "role", Desc: "请求加入角色", Kind: compEnum, Enums: meshMemberRoleEnums},
			{Name: "name", Desc: "显式请求集群识别编号", Kind: compString},
			{Name: "dry-run", Desc: "仅预览加入参数", Kind: compBool},
			{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool},
		}},
		{Name: "leave", Desc: "平滑通告下线并退出集群，恢复单机独立代理", Flags: []flagSpec{
			{Name: "apply", Desc: "执行退群与清理", Kind: compBool},
			{Name: "force", Desc: "控制机失联时强制清理本机集群状态", Kind: compBool},
			{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool},
		}},
		{Name: "validate", Desc: "离线校验声明或模拟节点匹配", Flags: []flagSpec{
			{Name: "file", Desc: "集群 YAML", Kind: compFile},
			{Name: "nodes", Desc: "模拟节点 YAML", Kind: compFile},
			{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool},
		}},
		{Name: "diff", Desc: "预览集群变更或比较历史修订", Flags: []flagSpec{
			{Name: "file", Desc: "候选集群 YAML", Kind: compFile},
			{Name: "from", Desc: "起始集群修订", Kind: compDynamic, Dynamic: "mesh-revision"},
			{Name: "to", Desc: "目标集群修订", Kind: compDynamic, Dynamic: "mesh-revision"},
			{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool},
		}},
		{Name: "history", Desc: "查看集群配置修订", Flags: []flagSpec{{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool}}},
		{Name: "rollback", Desc: "恢复历史声明并按当前成员编译", Flags: []flagSpec{
			{Name: "revision", Desc: "目标集群修订", Kind: compDynamic, Dynamic: "mesh-revision"},
			{Name: "dry-run", Desc: "仅预览回滚影响", Kind: compBool},
			{Name: "apply", Desc: "执行回滚", Kind: compBool},
			{Name: "wait", Desc: "等待集群收敛", Kind: compBool},
			{Name: "timeout", Desc: "等待超时时间", Kind: compString},
			{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool},
		}},
		{Name: "apply", Desc: "编译校验并应用声明式 cluster.yaml", Flags: []flagSpec{
			{Name: "file", Desc: "ClusterSpec YAML 配置文件路径", Kind: compFile},
			{Name: "dry-run", Desc: "预览全网变更与订阅切片", Kind: compBool},
			{Name: "wait", Desc: "等待全网节点收敛与 Sub-Store 推送完成", Kind: compBool},
			{Name: "timeout", Desc: "等待收敛超时时间（如 2m）", Kind: compString},
			{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool},
		}},
		{Name: "spec", Desc: "查看声明式配置或导出示例模板", Subcmds: []cmdSpec{
			{Name: "show", Desc: "查看当前 cluster.yaml 或生效拓扑", Flags: []flagSpec{
				{Name: "effective", Desc: "显示编译后的生效 NodeSpec/拓扑", Kind: compBool},
				{Name: "json", Desc: "以 JSON 输出配置", Kind: compBool},
			}},
			{Name: "init-template", Desc: "输出带完整注释的 YAML 示例模板", Flags: []flagSpec{
				{Name: "secret", Desc: "输出 substore.secret.example.yaml 模板", Kind: compBool},
				{Name: "output", Desc: "保存至新文件", Kind: compFile},
			}},
		}},
		{Name: "rollout", Desc: "查看全网配置生效收敛进度", Subcmds: []cmdSpec{
			{Name: "status", Desc: "汇总全网收敛比例与各订阅覆盖缺口", Flags: []flagSpec{
				{Name: "json", Desc: "以 JSON 输出收敛状态", Kind: compBool},
			}},
		}},
		{Name: "versions", Desc: "查看集群构建及核心版本分布", Flags: []flagSpec{{Name: "json", Desc: "以 JSON 输出版本分布", Kind: compBool}}},
		{Name: "alerts", Desc: "检查当前集群告警", Flags: []flagSpec{{Name: "json", Desc: "以 JSON 输出告警", Kind: compBool}}},
		{Name: "metrics", Desc: "输出 Prometheus 指标", Flags: []flagSpec{{Name: "listen", Desc: "回环监听地址与端口", Kind: compString}}},
		{Name: "nodes", Desc: "列出全网节点编号、角色、版本与收敛状态", Flags: []flagSpec{
			{Name: "json", Desc: "以 JSON 输出节点列表", Kind: compBool},
		}},
		{Name: "node", Desc: "查看节点详情、调整角色、踢出或清理节点", Subcmds: []cmdSpec{
			{Name: "describe", Desc: "展开节点 6 项 Conditions 与近期事件", Flags: []flagSpec{
				{Name: "node", Desc: "集群节点编号", Kind: compDynamic, Dynamic: "mesh-node"},
				{Name: "json", Desc: "以 JSON 输出节点详情", Kind: compBool},
			}},
			{Name: "set-role", Desc: "在线调整节点数据面角色", Flags: []flagSpec{
				{Name: "node", Desc: "集群节点编号", Kind: compDynamic, Dynamic: "mesh-node"},
				{Name: "role", Desc: "新角色", Kind: compEnum, Enums: meshRoleEnums},
				{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool},
			}},
			{Name: "kick", Desc: "踢出集群节点（吊销证书并移除记录）", Flags: []flagSpec{
				{Name: "node", Desc: "要踢出的集群节点编号", Kind: compDynamic, Dynamic: "mesh-node"},
				{Name: "apply", Desc: "执行踢出并移除记录", Kind: compBool},
				{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool},
			}},
			{Name: "prune", Desc: "清理全部已移除/离线节点记录", Flags: []flagSpec{
				{Name: "apply", Desc: "执行清理", Kind: compBool},
				{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool},
			}},
		}},
		{Name: "kick", Desc: "踢出集群节点（mesh node kick 快捷别名）", Flags: []flagSpec{
			{Name: "node", Desc: "要踢出的集群节点编号", Kind: compDynamic, Dynamic: "mesh-node"},
			{Name: "apply", Desc: "执行踢出并移除记录", Kind: compBool},
			{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool},
		}},
		{Name: "events", Desc: "检索有界脱敏集群事件时间线", Flags: []flagSpec{
			{Name: "node", Desc: "按节点编号过滤", Kind: compDynamic, Dynamic: "mesh-node"},
			{Name: "level", Desc: "按日志级别过滤", Kind: compEnum, Enums: meshLevelEnums},
			{Name: "since", Desc: "仅显示最近时长内事件（如 1h）", Kind: compString},
			{Name: "json", Desc: "以 JSON 输出事件流", Kind: compBool},
		}},
		{Name: "status", Desc: "查看本机集群身份、证书到期与守护进程状态", Flags: []flagSpec{
			{Name: "json", Desc: "以 JSON 输出集群状态", Kind: compBool},
		}},
		{Name: "policy", Desc: "管理本机集群逃生开关", Subcmds: []cmdSpec{
			{Name: "local", Desc: "查看或开关本机协议冻结", Flags: []flagSpec{
				{Name: "freeze-protocols", Desc: "冻结本机协议变更", Kind: compBool, Exclusive: []string{"unfreeze-protocols"}},
				{Name: "unfreeze-protocols", Desc: "解除本机协议冻结", Kind: compBool, Exclusive: []string{"freeze-protocols"}},
				{Name: "json", Desc: "以 JSON 输出本机策略", Kind: compBool},
			}},
		}},
		{Name: "sub", Desc: "管理外部 Sub-Store 私有凭据与无损推送", Subcmds: []cmdSpec{
			{Name: "set", Desc: "安全导入 0600 substore.secret.yaml 凭据", Flags: []flagSpec{
				{Name: "file", Desc: "0600 私有凭据文件路径", Kind: compFile},
				{Name: "json", Desc: "以 JSON 输出导入结果", Kind: compBool},
			}},
			{Name: "test", Desc: "只读 GET 校验 Sub-Store 后端契约", Flags: []flagSpec{
				{Name: "subscription", Desc: "仅测试指定订阅名", Kind: compDynamic, Dynamic: "mesh-sub"},
				{Name: "json", Desc: "以 JSON 输出测试结果", Kind: compBool},
			}},
			{Name: "status", Desc: "查看各订阅指纹与推送状态", Flags: []flagSpec{
				{Name: "json", Desc: "以 JSON 输出订阅状态", Kind: compBool},
			}},
			{Name: "sync", Desc: "预览或立即无损推送订阅至外部 Sub-Store", Flags: []flagSpec{
				{Name: "subscription", Desc: "仅同步指定订阅名", Kind: compDynamic, Dynamic: "mesh-sub"},
				{Name: "apply", Desc: "执行无损推送", Kind: compBool},
				{Name: "force", Desc: "强制忽略指纹缓存推送", Kind: compBool},
				{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool},
			}},
			{Name: "clear", Desc: "预览或清理本地 Sub-Store 凭据与状态", Flags: []flagSpec{
				{Name: "apply", Desc: "执行清理", Kind: compBool},
				{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool},
			}},
		}},
		{Name: "rotate-exit", Desc: "预览或轮换本机集群专用出口凭据 (mesh-exit)", Flags: []flagSpec{
			{Name: "apply", Desc: "执行凭据轮换", Kind: compBool},
			{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool},
		}},
		{Name: "revoke", Desc: "吊销失陷节点证书并从全网摘除", Flags: []flagSpec{
			{Name: "node", Desc: "要吊销的节点编号", Kind: compDynamic, Dynamic: "mesh-node"},
			{Name: "apply", Desc: "执行证书吊销与全网摘除", Kind: compBool},
			{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool},
		}},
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
		{Name: "list", Desc: "列出当前入口或集群订阅的全部可导出线路", Flags: []flagSpec{
			{Name: "cluster", Desc: "在控制机上按订阅列出全网集群线路", Kind: compBool},
			{Name: "subscription", Desc: "配合 --cluster 按订阅名过滤", Kind: compDynamic, Dynamic: "mesh-sub"},
			{Name: "node", Desc: "配合 --cluster 按集群节点编号过滤", Kind: compDynamic, Dynamic: "mesh-node"},
			{Name: "role", Desc: "配合 --cluster 按入口角色过滤", Kind: compEnum, Enums: meshRoleEnums},
			{Name: "json", Desc: "以 JSON 列出配置，不输出凭据", Kind: compBool},
		}},
		{Name: "upstream", Desc: "管理静态与集群自动托管中转上游", Subcmds: []cmdSpec{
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
			{Name: "detach", Desc: "将单条集群托管上游剥离转为静态接管", Flags: append([]flagSpec{
				{Name: "name", Desc: "要剥离的托管上游名称", Kind: compDynamic, Dynamic: "upstream"},
			}, editPreviewFlags()...)},
			{Name: "clear", Desc: "清空静态上游（加 --include-managed 含托管上游）", Flags: append([]flagSpec{
				{Name: "include-managed", Desc: "同时清空集群自动托管的上游", Kind: compBool},
			}, editPreviewFlags()...)},
			{Name: "prune", Desc: "预览或清理连续两次转发失败的上游", Flags: []flagSpec{
				{Name: "apply", Desc: "重新检测并实际移除故障上游", Kind: compBool},
			}},
			{Name: "policy", Desc: "管理本机集群上游覆盖策略", Subcmds: []cmdSpec{
				{Name: "show", Desc: "查看本机上游覆盖策略", Flags: []flagSpec{
					{Name: "json", Desc: "以 JSON 输出本机策略", Kind: compBool},
				}},
				{Name: "set", Desc: "设置本机上游覆盖策略", Flags: []flagSpec{
					{Name: "auto", Desc: "启停本机集群上游自动同步", Kind: compEnum, Enums: []compItem{{Value: "on", Desc: "启用"}, {Value: "off", Desc: "停用"}}},
					{Name: "match-role", Desc: "匹配落地角色", Kind: compString, Repeatable: true},
					{Name: "match-region", Desc: "匹配地区缩写", Kind: compString, Repeatable: true},
					{Name: "exclude-region", Desc: "排除地区缩写", Kind: compString, Repeatable: true},
					{Name: "exclude-self-region", Desc: "是否排除同地区节点", Kind: compEnum, Enums: []compItem{{Value: "true", Desc: "排除同地区"}, {Value: "false", Desc: "允许同地区"}}},
					{Name: "match-tag", Desc: "匹配辅助标签", Kind: compString, Repeatable: true},
					{Name: "exclude-tag", Desc: "排除辅助标签", Kind: compString, Repeatable: true},
					{Name: "include-peer", Desc: "仅包含指定对端节点", Kind: compDynamic, Dynamic: "mesh-node", Repeatable: true},
					{Name: "exclude-peer", Desc: "排除指定对端节点", Kind: compDynamic, Dynamic: "mesh-node", Repeatable: true},
					{Name: "protocols", Desc: "允许协议列表（vless 或 vless,hy2）", Kind: compString},
					{Name: "max-upstreams", Desc: "托管上游数量上限 (1-32)", Kind: compInt},
					{Name: "allow-direct", Desc: "覆盖启用本机直出", Kind: compBool, Exclusive: []string{"no-direct"}},
					{Name: "no-direct", Desc: "覆盖停用本机直出", Kind: compBool, Exclusive: []string{"allow-direct"}},
					{Name: "dry-run", Desc: "仅预览策略变更", Kind: compBool},
					{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool},
				}},
			}},
			{Name: "sync", Desc: "预览或立即执行本机集群协议与上游协调对账", Flags: []flagSpec{
				{Name: "apply", Desc: "执行协调对账", Kind: compBool},
				{Name: "internal", Desc: "后台 systemd 单元模式", Kind: compBool},
				{Name: "json", Desc: "以 JSON 输出结果", Kind: compBool},
			}},
		}},
		{Name: "mesh", Desc: "集群自动发现、协议编排与声明式上游维护", Subcmds: meshSubcommands()},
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
		{Name: "doctor", Desc: "一键诊断修订、服务、防火墙、SNI、线路或全网集群收敛", Flags: []flagSpec{
			{Name: "cluster", Desc: "在控制机上执行全网收敛与 Sub-Store 一致性全局巡检", Kind: compBool},
			{Name: "json", Desc: "以 JSON 输出诊断汇总", Kind: compBool},
		}},
		{Name: "sni", Desc: "列出、优选或复测授权 SNI 站点", Subcmds: []cmdSpec{
			{Name: "list", Desc: "离线列出授权 SNI 候选域名", Flags: []flagSpec{
				{Name: "sni-file", Desc: "授权域名列表文件", Kind: compFile, Exclusive: []string{"sni-directory"}},
				{Name: "sni-directory", Desc: "授权资产目录", Kind: compDir, Exclusive: []string{"sni-file"}},
			}},
			{Name: "best", Desc: "检测候选站点并推荐最佳 SNI", Flags: []flagSpec{
				{Name: "sni-file", Desc: "授权域名列表文件", Kind: compFile, Exclusive: []string{"sni-directory"}},
				{Name: "sni-directory", Desc: "授权资产目录", Kind: compDir, Exclusive: []string{"sni-file"}},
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
		{Name: "export", Desc: "导出本机或集群订阅客户端链接与 JSON 配置", Flags: []flagSpec{
			{Name: "cluster", Desc: "在控制机上导出集群订阅有效线路", Kind: compBool},
			{Name: "subscription", Desc: "配合 --cluster 导出指定 Sub-Store 订阅切片", Kind: compDynamic, Dynamic: "mesh-sub"},
			{Name: "protocol", Desc: "客户端入口协议", Kind: compEnum, Enums: []compItem{
				{Value: vless, Desc: "VLESS + REALITY 日常入口"},
				{Value: hy2, Desc: "Hysteria2 应急 UDP 入口"},
			}},
			{Name: "direct", Desc: "仅导出本机直出线路", Kind: compBool, Exclusive: []string{"upstream"}},
			{Name: "upstream", Desc: "按名称导出单条中转线路", Kind: compDynamic, Dynamic: "upstream", Exclusive: []string{"direct"}},
			{Name: "format", Desc: "导出格式", Kind: compDynamic, Dynamic: "export-format"},
			{Name: "output", Desc: "保存至新文件，默认输出至终端", Kind: compFile},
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
		{Name: "dashboard", Desc: "控制机只读集群看板", Flags: []flagSpec{
			{Name: "once", Desc: "只输出一次文本快照", Kind: compBool},
			{Name: "interval", Desc: "自动刷新间隔", Kind: compString},
		}},
		{Name: "version", Desc: "显示 CLI、内置核心与构建信息", Flags: []flagSpec{
			{Name: "json", Desc: "以 JSON 输出版本信息", Kind: compBool},
		}},
		{Name: "help", Desc: "显示命令帮助说明"},
	}
}
