package mesh

// ClusterExampleYAML is the canonical documented template for cluster.yaml,
// kept in sync with the repository-root cluster.example.yaml.
const ClusterExampleYAML = `# ==============================================================================
# xrayctl 集群声明式部署配置示例 (cluster.example.yaml)
# 用法:
#   sudo xrayctl mesh apply --file ./cluster.yaml --dry-run        # 预览全网变更与各订阅切片
#   sudo xrayctl mesh apply --file ./cluster.yaml --wait           # 生效并等待全网收敛
#
# 约定:
#   - [必填] 不可省略；[可选] 省略时使用注释中标明的默认值。
#   - 严禁在本文件写入私钥、密码或 Sub-Store 私有路径前缀；凭据单独放 substore.secret.yaml。
#   - 即使全集群仅有 1 台节点，只要命中 direct 链路或本机无上游，依然可直接提供代理服务。
# ==============================================================================

apiVersion: xrayctl/v1          # [必填] 固定版本标识，当前仅支持: xrayctl/v1
kind: ClusterSpec               # [必填] 固定资源类型，当前仅支持: ClusterSpec

# ------------------------------------------------------------------------------
# 1. 节点角色映射、协调防抖参数与派生协议模板 [可选，整块省略时采用默认值]
# ------------------------------------------------------------------------------
nodes:
  # [可选] 按节点初始化 VLESS 时的地区 --tag 自动映射默认角色（配合 token create --role auto）
  # 可用角色值: entry (入口中转) | exit (纯落地) | relay (双向互备) | none (仅控制机，无代理业务)
  roleByRegion:
    HK: entry
    SG: entry
    TW: exit
    JP: exit
    US: exit

  # [可选] 集群协调防抖、存活宽限与单机容量上限
  maintenance:
    heartbeatInterval: 30s      # [可选，默认 30s] 节点向控制机续约心跳间隔 (范围: 10s-5m)
    suspectThreshold: 3         # [可选，默认 3] 连续失联几次进入 Suspect 观察告警期（不重启）
    offlineGrace: 15m           # [可选，默认 15m] 持续失联超过该时长判定 Offline 并自动摘除 (范围: 3m-24h)
    tombstoneTTL: 168h          # [可选，默认 168h/7天] 摘除后保留路由名/Hy2密码/4位后缀的墓碑期
    syncDebounce: 15s           # [可选，默认 15s] 合并短时间多次集群变动的批处理窗口
    restartCooldown: 3m         # [可选，默认 3m] 常规同步重启 xrayctl.service 的最小冷却间隔
    maxAutoRevisions: 10        # [可选，默认 10] 自动同步历史修订保留数（current/previous 与手工修订永久保护）
    maxUpstreamsPerNode: 16     # [可选，默认 16，最大 32] 单台入口托管上游上限（保护 64 KiB 修订文件上限）

  # [可选] 附加协议参数模板（仅在被下方启用中的订阅引用时才在匹配节点自动派生，不会全网强开）
  protocolDefaults:
    hy2:
      portMode: same            # [可选，默认 same] 可选值: same (跟随 VLESS 同号 UDP) | auto (从范围随机选 UDP)
      fallbackRange: 49152-65535 # [可选，默认 49152-65535] portMode=auto 或 same 端口被本机占用时自动回退范围
      certMode: self-signed     # [可选，默认 self-signed] 可选值: self-signed（若本机已有手工 CA 证书则自动保留）
      autoRenewDays: 30         # [可选，默认 30，0=关闭] 自签证书到期前 N 天自动轮换并刷新全网 pinSHA256

# ------------------------------------------------------------------------------
# 2. 外部 Sub-Store 后端对接配置 [可选；省略时仅做集群组网与本地 export --cluster]
# ------------------------------------------------------------------------------
substore:
  credentialsFile: /var/lib/xrayctl/mesh/substore.secret.yaml # [可选] 0600 私有凭证文件路径
  defaultBackend: default       # [可选，默认 default] 对应 credentialsFile.backends 中的键名
  defaultFormat: universal      # [可选，默认 universal] 可选值: universal | uri | stash | shadowrocket | substore | substore-jsonl
  emptyGuard: true              # [可选，默认 true] 某订阅聚合结果为 0 条时拒绝清空远端 Sub-Store 并告警

# ------------------------------------------------------------------------------
# 3. 声明式订阅列表 [必填，至少 1 项] —— 以 Sub-Store 订阅为单位，不同订阅包含不同链路
#    首次仅启用 direct-nodes（HK、SG、US）。其他示例待匹配节点就绪后按需启用。
#    同一订阅下多条 routes[] 重叠时天然去重，无需人工避重
# ------------------------------------------------------------------------------
subscriptions:
  # 示例 1：单节点或全节点直出订阅（仅有 1 台控制机时即可直连代理、派生协议并推送订阅）
  - name: direct-nodes          # [必填] 对应外部 Sub-Store 的本地订阅名或托管文件名
    backend: default            # [可选，默认继承 substore.defaultBackend]
    targetKind: sub             # [可选，默认 sub] 可选值: sub (/api/sub/:name) | file (GET /api/wholeFile/:name + PATCH /api/file/:name)
    format: universal           # [可选，默认继承 substore.defaultFormat]
    enabled: true               # [可选，默认 true] false 时暂停该订阅的协议推导与推送
    emptyGuard: true            # [可选，覆盖 substore.emptyGuard]
    maxRoutes: 64               # [可选，默认不限] 该订阅最多输出的线路条数
    routes:                     # [必填，至少 1 条链路规则]
      - kind: direct            # [必填] 链路类型: direct (本机直出) | relay (入口中转至落地)
        entry:                  # [必填] 入口节点选择器（条件取交集；省略字段表示不限）
          regions: [HK, SG, US] # [可选] 地区缩写白名单
          # excludeRegions: []  # [可选] 地区缩写黑名单（优先于 regions）
          # roles: [entry, relay, exit] # [可选] 角色白名单: entry | relay | exit
          # nodes: [HK01]       # [可选] 精确集群识别编号白名单
          # excludeNodes: []    # [可选] 精确集群识别编号黑名单
          # tags: [residential] # [可选] 辅助标签白名单（须全部命中）
          # excludeTags: [tcp-only] # [可选] 辅助标签黑名单（命中任一即排除）
          protocol: vless       # [必填，与 protocols 二选一] 单协议: vless | hy2
          # protocols: [vless, hy2] # [可选，与 protocol 二选一] 多协议展开简写

  # 示例 2：日常主力订阅（纯 VLESS 跨地区中转）
  - name: daily-main
    targetKind: sub
    format: universal
    enabled: false
    routes:
      - kind: relay
        entry:
          regions: [HK, SG]
          roles: [entry, relay]
          protocol: vless
        exit:                   # [kind=relay 时必填；kind=direct 时禁止设置] 落地节点选择器
          regions: [TW, JP, US]
          roles: [exit, relay]
          excludeTags: [maintenance]
          protocol: vless       # [必填，与 protocols 二选一] 入口→落地协议: vless | hy2
          excludeSelfRegion: true # [可选，默认 true] 禁止同地区互转（如 HK01 → HK02）
          maxExitsPerEntry: 16  # [可选，默认继承 maintenance.maxUpstreamsPerNode]
        # includeStatic: []     # [可选] 将入口机上手工添加的静态上游（如 [US-WARP]）一并纳入该订阅

  # 示例 3：应急高抗干扰订阅（声明即自动触发 HK、JP、US 派生 Hy2 并 30 天自动续期）
  - name: emergency-hy2
    targetKind: sub
    format: uri                 # 含自签 Hy2 入口时必须使用 uri（强制保留 pinSHA256，写 universal 将在编译期拦截）
    enabled: false
    routes:
      - kind: relay
        entry:
          regions: [HK]
          excludeTags: [tcp-only]
          protocols: [vless, hy2]
        exit:
          regions: [JP, US]
          protocols: [vless, hy2]
          excludeSelfRegion: true
        excludeCombos:          # [可选，仅 kind=relay 可用] 排除指定协议组合，避免与日常订阅重复
          - entry: vless
            exit: vless

  # 示例 4：专用订阅（特定标签直连 + 单入口定点中转 + 混入手工静态上游）
  - name: us-special
    targetKind: sub
    format: universal
    enabled: false
    routes:
      - kind: direct
        entry:
          regions: [US]
          tags: [residential]
          protocol: vless
      - kind: relay
        entry:
          nodes: [SG01]
          protocol: vless
        exit:
          regions: [US]
          protocol: vless
        includeStatic: [US-WARP]
`

// SubStoreSecretExampleYAML is the canonical documented template for
// substore.secret.yaml, kept in sync with substore.secret.example.yaml.
const SubStoreSecretExampleYAML = `# ==============================================================================
# 外部 Sub-Store 后端私有凭据示例 (substore.secret.example.yaml)
# 警告: 包含后端安全路径前缀与鉴权 Header，切勿提交到版本控制！
# 导入命令:
#   chmod 0600 /root/substore.secret.yaml
#   sudo xrayctl mesh sub set --file /root/substore.secret.yaml
#   sudo xrayctl mesh sub test
# ==============================================================================

apiVersion: xrayctl/v1          # [必填] 固定版本标识
kind: SubStoreCredentials       # [必填] 固定资源类型

backends:                       # [必填] 命名后端映射，供 cluster.yaml 的 backend 字段引用
  default:
    backendUrl: https://sub.example.com/REPLACE_WITH_SECRET_BACKEND_PATH # [必填] 强制 https://
    timeout: 15s                # [可选，默认 15s] 单次 API 请求超时 (范围: 3s-60s)
    headers:                    # [可选] 前置反代鉴权请求头（如 Cloudflare Access / Basic Auth）
      # CF-Access-Client-Id: "replace-me"
      # CF-Access-Client-Secret: "replace-me"
      # Authorization: "Bearer replace-me"
`
