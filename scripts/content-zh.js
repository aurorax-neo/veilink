export const CONTENT_ZH = {
  lang: 'zh-CN',
  metaTitle: 'Veilink 文档 — 纯 Rust 对等（Peer）转发与内网穿透官方指南',
  ui: {
    mobileSub: '文档',
    docVersionLabel: '官方文档 · v0.9.1',
    searchPlaceholder: '搜索文档、CLI 或排障…',
    searchModalPlaceholder: '搜索章节、CLI 参数、协议栈、Nginx 配置或错误现象…',
    searchEmpty: '未找到匹配内容，请尝试搜索如 REALITY、Tsubasa、offline、Nginx 或 403。',
    searchClose: '关闭',
    calloutTitle: '60 秒快速部署',
    calloutSub: '一行 Docker 启动 · Web 集中编排',
    tocHeader: '本页目录',
    copyCode: '复制',
    copiedCode: '已复制',
    prevChapter: '上一篇',
    nextChapter: '下一篇',
    collapseSidebar: '收起侧边导航',
    expandSidebar: '展开侧边导航',
    externalLinks: [
      { label: 'GitHub 仓库', href: 'https://github.com/aurorax-neo/veilink' },
      { label: '发行版下载 (v0.9.1)', href: 'https://github.com/aurorax-neo/veilink/releases' },
      { label: 'Docker 镜像 (GHCR)', href: 'https://github.com/aurorax-neo/veilink/pkgs/container/veilink' }
    ],
    footerLeft: 'Veilink 原创代码与文档采用 PolyForm-Noncommercial-1.0.0 许可发布。',
    footerLinks: [
      { label: 'LICENSE', href: 'https://github.com/aurorax-neo/veilink/blob/main/LICENSE' },
      { label: 'NOTICE', href: 'https://github.com/aurorax-neo/veilink/blob/main/NOTICE' },
      { label: 'THIRD_PARTY_NOTICES', href: 'https://github.com/aurorax-neo/veilink/blob/main/THIRD_PARTY_NOTICES.md' },
      { label: 'llms.txt', href: './llms.txt' }
    ]
  },

  navGroups: [
    {
      label: '入门与架构',
      items: ['overview', 'quickstart', 'architecture']
    },
    {
      label: '部署与接入',
      items: ['production', 'nodes']
    },
    {
      label: '协议栈与参考',
      items: ['protocols', 'cli', 'benchmarks']
    },
    {
      label: '运维与工程',
      items: ['operations']
    }
  ],

  overview: {
    id: 'overview',
    navTitle: '总览门户',
    eyebrow: 'Veilink v0.9.1 · 纯 Rust 对等（Peer）转发与内网穿透系统',
    titleHtml: '把隧道建连方向，<br />与<span class="hero-mark">业务流量方向</span>彻底解耦。',
    lead:
      'Veilink 将所有数据面节点统一为能力对称的对等节点（Equal Peer，veilink node）。只需部署同一个多架构 Docker 镜像（或单一纯 Rust 静态可执行文件），即可在内嵌的 React 19 控制台中集中编排单跳 0-RTT 正向转发、1–4 跳无落地异构链式中转、双 NAT 桥接与反向内网穿透。',
    primaryCta: { label: '60 秒快速启动', target: '#/quickstart' },
    secondaryCta: { label: '查看协议栈与 CLI 参考', target: '#/protocols' },
    pillars: [
      {
        title: '统一对等节点',
        desc: '不再硬性割裂 Server 与 Client；同一进程可同时充当业务入口、零明文端口中继与落地出口。'
      },
      {
        title: '纯 Rust 协议栈',
        desc: '零 CGO 与外部代理内核依赖，原生实现 REALITY、Vision、Chrome 158 PQ+ECH QUIC、Tsubasa v2 FEC 与 XHTTP。'
      },
      {
        title: '最小权限热下发',
        desc: '服务端私钥永不下发至拨号节点；每一跳经由 Master 快照白名单钉死路由后缀与落地目标。'
      },
      {
        title: '统一镜像与脱机运行',
        desc: '同一 Docker 镜像（或单一可执行文件）内嵌 Web 控制台与按需主机遥测，同时支持导出 offline-state.json 在物理隔离网独立运行。'
      }
    ],
    sandbox: {
      windowTitle: 'peer-topology-inspector · veilink node',
      modes: [
        {
          id: 'forward',
          tab: '正向转发',
          desc: '入口节点 Peer A 监听本地业务端口并主动向远端 Peer B 发起加密拨号，在首个数据包内 0-RTT 携带路由头直达目标服务。',
          badges: ['0-RTT 首包携载', '单跳最高 14.45 Gbps', '无需预建闲置池'],
          kind: 'forward',
          nodes: [
            { id: 'v', label: '访问者', sub: 'TCP / UDP 请求', x: 54, y: 108, w: 84, role: 'edge' },
            { id: 'a', label: 'Peer A', sub: '入口节点 (主动拨号)', x: 186, y: 108, w: 120, role: 'peer' },
            { id: 'b', label: 'Peer B', sub: '远端节点 (入站监听)', x: 356, y: 108, w: 120, role: 'peer-accent' },
            { id: 't', label: '目标服务', sub: '内网 / 远端应用', x: 510, y: 108, w: 88, role: 'edge' }
          ],
          dials: [{ from: 'a', to: 'b', label: 'A 主动拨号 B' }],
          flows: [
            { from: 'v', to: 'a' },
            { from: 'a', to: 'b' },
            { from: 'b', to: 't' }
          ]
        },
        {
          id: 'multihop',
          tab: '多跳链式',
          desc: '支持 1–4 跳同构或异构协议串联（如 REALITY 转 Hysteria2 / Tsubasa）。中间节点在内存中直接流式桥接并自动完成 XUDP 与原生 Datagram 互转，零明文端口暴露。',
          badges: ['TTL <= 4 白名单钉死', '异构协议混编', 'XUDP <-> Datagram 自动桥接'],
          kind: 'multihop',
          nodes: [
            { id: 'a', label: 'Peer A', sub: '入口 · REALITY', x: 70, y: 108, w: 108, role: 'peer' },
            { id: 'b', label: 'Peer B', sub: '中继 · 零明文端口', x: 226, y: 108, w: 122, role: 'peer-accent' },
            { id: 'c', label: 'Peer C', sub: '出口 · Hy2 / Tsubasa', x: 392, y: 108, w: 122, role: 'peer-accent' },
            { id: 't', label: '目标服务', sub: '最终落地端口', x: 528, y: 108, w: 76, role: 'edge' }
          ],
          dials: [
            { from: 'a', to: 'b', label: 'TCP REALITY' },
            { from: 'b', to: 'c', label: 'QUIC / FEC' }
          ],
          flows: [
            { from: 'a', to: 'b' },
            { from: 'b', to: 'c' },
            { from: 'c', to: 't' }
          ]
        },
        {
          id: 'dualnat',
          tab: '双 NAT 桥接',
          desc: '入口 Peer A 与出口 Peer C 均位于无公网 IP 的 NAT 内网：两端各自向公网中继节点 Peer B 主动拨号，业务流量在 B 内存中跨会话直通桥接。',
          badges: ['收发两端均无公网 IP', '内存跨会话汇合', '双向白名单鉴权'],
          kind: 'dualnat',
          nodes: [
            { id: 'a', label: 'Peer A (NAT)', sub: '内网入口 · 纯出站', x: 92, y: 146, w: 124, role: 'peer' },
            { id: 'b', label: 'Peer B (公网)', sub: '公网中继汇合节点', x: 298, y: 66, w: 136, role: 'peer-accent' },
            { id: 'c', label: 'Peer C (NAT)', sub: '内网出口 · 纯出站', x: 496, y: 146, w: 124, role: 'peer' }
          ],
          dials: [
            { from: 'a', to: 'b', label: 'A 主动拨号 B' },
            { from: 'c', to: 'b', label: 'C 主动拨号 B' }
          ],
          flows: [
            { from: 'a', to: 'b' },
            { from: 'b', to: 'c' }
          ]
        },
        {
          id: 'reverse',
          tab: '反向穿透',
          desc: '经典内网穿透拓扑：无公网 IP 的内网节点 Peer B 主动向公网节点 Peer A 维持预建加密连接池（Pool 1–32），外部访问者连入 A 的映射端口时反向唤醒内网服务。',
          badges: ['兼容 FRP 穿透场景', 'Pool 1–32 热备池', 'v0.8 节点无缝兼容'],
          kind: 'reverse',
          nodes: [
            { id: 'v', label: '外部访问者', sub: '访问公网映射端口', x: 58, y: 108, w: 94, role: 'edge' },
            { id: 'a', label: 'Peer A (公网)', sub: '公网入口 + 隧道入站', x: 206, y: 108, w: 128, role: 'peer-accent' },
            { id: 'b', label: 'Peer B (内网)', sub: '无公网 IP · 预建池', x: 374, y: 108, w: 124, role: 'peer' },
            { id: 't', label: '内网服务', sub: 'NAS / SSH / Web', x: 522, y: 108, w: 90, role: 'edge' }
          ],
          dials: [{ from: 'b', to: 'a', label: 'B 主动拨号 A (连接池)' }],
          flows: [
            { from: 'v', to: 'a' },
            { from: 'a', to: 'b' },
            { from: 'b', to: 't' }
          ]
        }
      ]
    },
    boundaryCallout: {
      title: '定位与安全边界说明',
      html:
        'Veilink 是面向自有基础设施的<strong>私有授权四层（TCP / UDP）端口中转与内网穿透系统</strong>，所有中转跳点与落地目标均由 Master 签发快照白名单严格钉死，防止边缘节点被滥用为任意内网扫描跳板。它<strong>不是</strong>三层虚拟网卡组网工具（不创建 TUN/TAP 虚拟内网 IP），<strong>不是</strong>开放式正向代理（SOCKS/HTTP Proxy），也不承诺与外部第三方 Xray、mihomo、Hysteria2 或独立 Tsubasa CLI 客户端直接混连互通。'
    },
    startHeading: '从这里开始',
    startSub: '按你的部署阶段或查阅目标直达对应章节。原仓库完整技术手册已按主题拆分为以下独立文档页面：',
    startCards: [
      {
        kicker: '快速上手',
        title: '60 秒启动 Master 与首条路由',
        desc: '一行 Docker 命令拉起控制中心，通过一次性 .install_secret 认领唯一管理员，三步完成节点接入与热下发。',
        cta: '阅读快速启动指南',
        href: '#/quickstart'
      },
      {
        kicker: '架构原理',
        title: '对等节点模型与四种转发拓扑',
        desc: '理解 veilink master 与 veilink node 职责边界、PeerRouteHeader 多跳白名单鉴权与按需唤醒主机遥测。',
        cta: '查看架构与拓扑详解',
        href: '#/architecture'
      },
      {
        kicker: '生产入口',
        title: '配置 Nginx HTTPS 反代或内置 TLS',
        desc: '纯 HTTP / SSE 控制面反代配置（无需 grpc_pass）、proxy_buffering off 要点、CSRF 头保留与私有 CA 部署。',
        cta: '配置生产管理入口',
        href: '#/production'
      },
      {
        kicker: '节点部署',
        title: 'Host / Bridge 接入与脱机独立模式',
        desc: '区分入站监听节点与纯出站节点容器网络、导出 offline-state.json 物理隔离运行，以及注册令牌安全清理。',
        cta: '查看对等节点接入',
        href: '#/nodes'
      },
      {
        kicker: '协议与命令',
        title: '8 路并存协议矩阵与完整 CLI 参数',
        desc: '查阅 REALITY、Vision、VLESS PQ-Enc、Hysteria2、Tsubasa v2 FEC、XHTTP 组合边界及全部命令行 Flags。',
        cta: '查阅协议栈与 CLI',
        href: '#/protocols'
      },
      {
        kicker: '基准与运维',
        title: '实机吞吐/弱网 FEC 基准与滚动升级',
        desc: '24 核实机 14.45 Gbps 吞吐与 5% 双向丢包 FEC 实测表、离线成套备份恢复、v0.8 -> v0.9.1 滚动升级与分层排障。',
        cta: '查看性能与运维手册',
        href: '#/benchmarks'
      }
    ],
    compareHeading: '为什么采用统一对等转发架构',
    compareSub: '对比传统反向内网穿透工具与手工维护多端 JSON 的通用代理内核：',
    compareTable: {
      headers: ['能力维度', '传统反向穿透 (frp / rathole)', '手工拼装多跳代理 (Xray / sing-box)', 'Veilink v0.9.1'],
      rows: [
        [
          '<strong>建连与流量方向</strong>',
          '仅支持 <code>Client -> Server</code> 反向穿透',
          '支持正向与链式，但无内建集中编排',
          '<strong>正向转发 + 多跳链式 + 双 NAT 桥接 + 反向穿透全统一</strong>'
        ],
        [
          '<strong>底层协议栈</strong>',
          '普通 TLS / Noise，缺乏精细握手伪装',
          '完整协议栈，但需手工同步多端配置',
          '<strong>纯 Rust 原生 REALITY / Chrome 158 PQ QUIC / Tsubasa FEC / XHTTP</strong>'
        ],
        [
          '<strong>配置与密钥分发</strong>',
          '双端手动同步 TOML / INI',
          '每跳手工维护 UUID、公私钥与端口',
          '<strong>Web 集中编排，自动派生最小权限快照，服务端私钥永不下发</strong>'
        ],
        [
          '<strong>多跳中间节点安全</strong>',
          '需逐跳暴露明文端口串联',
          '可链式转发但缺少路由级目标钉死',
          '<strong>内存零端口直通 + 路由后缀与 FinalTarget 全链路白名单校验</strong>'
        ],
        [
          '<strong>主机负载与拓扑可观测</strong>',
          '仅基础连接计数',
          '需额外部署第三方探针面板',
          '<strong>内置多跳 Peer DAG 拓扑工作台 + 按需零闲置开销实时主机遥测</strong>'
        ],
        [
          '<strong>交付与隔离部署</strong>',
          '服务端/客户端分离，无内嵌管理台',
          '无中心控制台',
          '<strong>统一 Docker 镜像与单一可执行文件（内嵌 Web）/ 支持完全脱机独立运行</strong>'
        ]
      ]
    }
  },

  chapters: {
    quickstart: {
      id: 'quickstart',
      navTitle: '60 秒快速启动',
      breadcrumb: '入门与架构 / 快速启动',
      title: '60 秒快速启动',
      lead:
        '使用统一多架构容器镜像（amd64 / arm64）启动 Master 控制中心，认领唯一管理员账户，并在 Web 控制台内完成对等节点接入与首条转发路由热下发。',
      sections: [
        {
          id: 'start-master',
          title: '1. 一行命令启动 Master 控制中心',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                '拉取官方 GHCR 镜像并以 <code>master</code> 子命令启动控制中心（推荐 <code>--network host</code>，便于同时使用内置 <code>default</code> 对等节点）：'
            },
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · 启动 veilink-master',
              code: `docker pull ghcr.io/aurorax-neo/veilink:latest

docker run -itd --restart unless-stopped --name veilink-master \\
  -e TZ=Asia/Shanghai \\
  --network host \\
  -v /opt/docker/veilink-master/data:/data \\
  ghcr.io/aurorax-neo/veilink:latest master`
            },
            {
              type: 'p',
              html:
                '容器启动时由 <code>docker-entrypoint.sh</code> 自动完成 <code>/data</code> 权限修复并降权至非特权 <code>UID/GID 65532</code> 运行，同时自动启用<strong>防访客抢注安装锁（Install Lock）</strong>，生成一次性初始化安全令牌 <code>/data/.install_secret</code>（文件权限 <code>0600</code>）。'
            }
          ]
        },
        {
          id: 'claim-admin',
          title: '2. 获取一次性安全令牌并注册唯一管理员',
          level: 2,
          blocks: [
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · 读取一次性 Install Secret',
              code: `docker exec veilink-master /usr/local/bin/veilink admin show-install-secret
# 也可直接查看容器启动横幅：docker logs veilink-master`
            },
            {
              type: 'p',
              html:
                '默认情况下 Master 仅监听本机回环地址 <code>http://127.0.0.1:2545</code>（跨公网部署请先参阅 <a href="#/production">配置生产管理入口</a> 配置 Nginx HTTPS 反代或内置 TLS）。打开浏览器进入首次安装向导，输入形如 <code>VLK-XXXX-XXXX-XXXX-XXXX</code> 的安全令牌、管理员电子邮箱与高强度登录密码。'
            },
            {
              type: 'callout',
              tone: 'good',
              title: '一次性认领自动销毁机制',
              html:
                '唯一管理员注册完成后，磁盘上的 <code>.install_secret</code> 会立即自动销毁，公开注册 API 永久锁定（后续任何注册请求均直接返回 <code>403 Forbidden</code>）。'
            }
          ]
        },
        {
          id: 'orchestrate-routes',
          title: '3. 在 Web 控制台编排节点与转发路由',
          level: 2,
          blocks: [
            {
              type: 'list',
              ordered: true,
              items: [
                '<strong>创建对等节点（<code>/nodes</code>）</strong>：点击「新建节点」（名称默认自动生成随机 <code>UUIDv4</code>，可自定义备注名）。若为<strong>纯出站节点</strong>（如本地拨号入口机或内网穿透客户端），保持「开启入站隧道监听」未勾选直接保存；若为<strong>可被连入的中转 / 落地 / 公网网关节点</strong>，勾选「开启入站隧道监听」，配置 <code>1–8</code> 路协议（支持在居中弹窗内一键生成 X25519 / ML-DSA-65 / VLESS PQ-Enc / Tsubasa 密钥或自签 TLS 证书）及对外连接入口（<code>Connect Endpoints</code>）。',
                '<strong>一键复制接入命令</strong>：在节点行点击「快捷接入」，填写 Master 外部可达 URL，直接复制自动生成的 Docker 或宿主机二进制启动命令在目标机器执行。',
                '<strong>创建转发或中转路由（<code>/proxies</code>）</strong>：点击「新建路由」，选择<strong>正向转发</strong>、<strong>反向穿透</strong>或<strong>多跳链式中转 / 双 NAT 桥接</strong>，依次指定入口节点、中间跳（可选）、出口节点、监听端口、目标地址与连接池大小（<code>Pool 1–32</code>），保存后秒级热下发零重启生效。'
              ]
            }
          ]
        }
      ]
    },

    architecture: {
      id: 'architecture',
      navTitle: '对等架构与四种拓扑',
      breadcrumb: '入门与架构 / 对等架构与四种拓扑',
      title: '对等架构与四种转发拓扑',
      lead:
        'Veilink 用统一的对等节点引擎（PeerRuntime）取代了传统穿透工具固定的 Server/Client 二元划分，把隧道拨号方向与业务流量方向彻底解耦，并在每一跳强制执行快照白名单校验。',
      sections: [
        {
          id: 'control-roles',
          title: '控制面与二进制角色划分',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                '同一个静态编译可执行文件（以及同一个统一 Docker 镜像）通过子命令切换运行角色；只有 <code>master</code> 提供 Web 控制台与 SQLite 配置权威存储，所有数据面节点均零本地业务配置文件运行：'
            },
            {
              type: 'table',
              headers: ['子命令', '角色职责说明', '推荐容器网络'],
              rows: [
                [
                  '<code>veilink master</code>',
                  '提供内嵌 React 19 Web 控制台、REST/SSE 管理 API（<code>/api/v1/*</code>）与节点控制面（<code>/api/control/*</code>），默认同时运行同进程内置对等节点（<code>default</code>）',
                  '<code>--network host</code>'
                ],
                [
                  '<code>veilink node</code>',
                  '<strong>统一对等节点（推荐）</strong>：按 Master 签发快照动态启用 <code>0–8</code> 路入站隧道监听、本地业务入口端口、多跳内存流式转发或主动出站拨号会话池',
                  '需监听入站或业务入口端口时用 <code>--network host</code>；纯出站拨号用默认 Bridge'
                ],
                [
                  '<code>veilink server</code> / <code>client</code>',
                  '向后兼容 CLI 别名，底层运行同一个 <code>PeerRuntime</code> 对等节点引擎，100% 平滑兼容 <code>v0.8</code> 既有部署脚本与滚动升级',
                  '同上'
                ]
              ]
            }
          ]
        },
        {
          id: 'four-topologies',
          title: '四种业务转发拓扑详解',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                '在控制台「转发与中转路由（<code>/proxies</code>）」中，你可以根据各节点是否具备公网可达端口，自由编排以下四种拓扑（也可在 <a href="#/overview">总览门户</a> 顶部的交互沙盒中直观切换查看）：'
            },
            {
              type: 'table',
              headers: ['拓扑模式', '隧道拨号方向', '业务流量方向', '典型适用场景'],
              rows: [
                [
                  '<strong>① 单跳 0-RTT 正向转发</strong><br/>Forward Transit',
                  '<code>Peer A ===> Peer B</code><br/>入口 A 主动拨号远端 B',
                  '<code>访问者 -> A -> B -> 目标</code>',
                  '专线/跨境加速入口机主动连往远端落地机，首包内层 0-RTT 携载路由头，无需维持反向待命池'
                ],
                [
                  '<strong>② 多跳无落地链式中转</strong><br/>1–4 Hops Chain Transit',
                  '<code>A ===> B ===> C</code><br/>逐跳同构或异构协议拨号',
                  '<code>访问者 -> A -> B -> C -> 目标</code>',
                  '入口走 TCP REALITY 过墙、跨境段切 Hysteria2 或 Tsubasa v2 FEC 抗丢包；中间跳零明文端口落地'
                ],
                [
                  '<strong>③ 双 NAT 无公网桥接</strong><br/>Dual-NAT Relay Bridge',
                  '<code>A ===> B <=== C</code><br/>两端内网各自拨号公网 B',
                  '<code>访问者 -> A -> B -> C -> 目标</code>',
                  '入口端与目标端均在家庭宽带/企业 NAT 后无公网 IP，借助一台轻量公网节点 B 在内存中跨会话汇合'
                ],
                [
                  '<strong>④ 传统反向内网穿透</strong><br/>Reverse Penetration',
                  '<code>Peer B ===> Peer A</code><br/>内网 B 主动拨号公网 A 建池',
                  '<code>访问者 -> A -> B -> 内网服务</code>',
                  '经典 FRP 场景：通过公网网关 A 的映射端口直接暴露无公网 IP 的内网 NAS、SSH 或 Web 服务'
                ]
              ]
            }
          ]
        },
        {
          id: 'security-invariants',
          title: '多跳白名单安全边界与密钥隔离',
          level: 2,
          blocks: [
            {
              type: 'list',
              ordered: false,
              items: [
                '<strong><code>authorize_peer_route_hop</code> 逐跳白名单钉死</strong>：任何经由内层 <code>PeerRouteHeader</code>（<code>"VP\\x01"</code>）的单跳或多跳中继转发（含 TCP/XUDP 流与 <code>UdpFlowRegistry</code> 原生 Datagram 流），都会在当前节点校验 <code>ttl <= 4</code>、<code>route_id</code>、传输通道（TCP/UDP）、入站与出站 <code>binding_id</code>、剩余跳序列以及 <code>final_target</code> 是否严格匹配本节点 Master 签发的 <code>Snapshot.mappings</code> 白名单。即使某台边缘节点失陷，也无法借中继节点发起任意内网端口扫描或开放代理转发。',
                '<strong>内层封装零明文外泄</strong>：<code>PeerRouteHeader</code> 严格运行在已完成认证与加密的隧道流内部，绝不向外层 TCP/UDP 线上报文附加任何自定义明文字节，确保外层抗审查握手指纹零退化。',
                '<strong>服务端私钥永不下发</strong>：Master 为拨号侧节点派生公共连接模板时，会自动剥离 TLS 私钥、REALITY 私钥、ML-DSA-65 种子与 VLESS 服务端解密私钥，仅下发最小必需的客户端验证公钥与连接端点。'
              ]
            }
          ]
        },
        {
          id: 'viewer-gated-telemetry',
          title: '观察者门控实时主机遥测（Viewer-Gated Telemetry）',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                '为了兼顾控制台实时观测体验与无人值守时的零资源开销，Veilink 实现了按需唤醒的轻量级系统遥测采集器（支持 Linux 与 macOS）：当有管理员打开 Web 控制台订阅 <code>/api/v1/stream</code> 时，在线节点自动以 <code>2s</code> 周期上报 CPU 型号/核数、内存/Swap、根分区磁盘与物理网卡实时上下行速率；当所有控制台标签页关闭后，节点遥测循环自动休眠，不产生后台空转轮询流量。'
            }
          ]
        }
      ]
    },

    production: {
      id: 'production',
      navTitle: '生产管理入口与反代',
      breadcrumb: '部署与接入 / 生产管理入口与反代',
      title: '配置生产管理入口',
      lead:
        'Master 与节点之间的控制面（/api/control/*）以及浏览器管理面（/api/v1/*）均为纯 HTTP JSON / SSE 流量，无需配置复杂的 gRPC 代理。生产环境可按场景三选一。',
      sections: [
        {
          id: 'nginx-https',
          title: '方式一：Nginx 终止 HTTPS（推荐跨公网部署）',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                '将以下 <code>server</code> 段加入 Nginx <code>http {}</code> 配置（请替换域名与实际证书路径；首次开放公网前请确认防火墙或访问控制已就绪）：'
            },
            {
              type: 'code',
              lang: 'nginx',
              label: 'Nginx · Web 控制台与节点控制面统一 HTTPS 反代',
              code: `server {
    listen 8843 ssl;
    listen [::]:8843 ssl;
    http2 on;
    server_name panel.example.com;

    ssl_certificate     /etc/nginx/ssl/panel.example.com/fullchain.cer;
    ssl_certificate_key /etc/nginx/ssl/panel.example.com/private.key;

    if ($host != $server_name) {
        return 404;
    }

    location / {
        proxy_pass http://127.0.0.1:2545;
        client_max_body_size 1m;
        proxy_http_version 1.1;
        proxy_set_header Host $host:$server_port;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_read_timeout 60s;
        proxy_send_timeout 60s;
        proxy_buffering off;
    }
}`
            },
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · 校验并热重载 Nginx',
              code: `nginx -t && nginx -s reload
curl -fsS https://panel.example.com:8843/api/version`
            },
            {
              type: 'list',
              ordered: false,
              items: [
                '<strong>无需 <code>grpc_pass</code></strong>：控制面与管理面统一走标准 HTTP <code>proxy_pass</code>。',
                '<strong>必须保留 <code>proxy_buffering off;</code> 与原始 <code>Host: $host:$server_port</code></strong>：确保 <code>/api/v1/stream</code>（Web 实时 SSE 事件与主机遥测流）和 <code>/api/control/events</code>（节点长轮询）零缓冲即时推送，同时通过服务端针对 Cookie 写请求的 <code>Sec-Fetch-Site</code> 与 <code>Origin/Host</code> CSRF 源校验。',
                '<strong>非回环反代信任</strong>：若 Nginx 运行在独立 Docker Bridge 容器而非宿主机 <code>127.0.0.1</code>，请在 Master 容器设置环境变量 <code>VEILINK_TRUSTED_PROXIES=&lt;nginx容器IP&gt;</code>。',
                '<strong>端口职责分离</strong>：该反代仅承载 Web 管理台与控制面；业务入站隧道端口与映射监听端口须按协议（TCP / UDP）直通或四层透传。'
              ]
            }
          ]
        },
        {
          id: 'native-https',
          title: '方式二：Master 内置原生 HTTPS',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                '不经过外部反向代理时，可将证书与私钥挂载至只读 <code>/config</code> 目录（需确保容器内 <code>UID 65532</code> 可读），并在 <code>master</code> 子命令后附加 TLS 参数（设置会自动持久化至 SQLite）：'
            },
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · Master 内置原生 TLS 启动',
              code: `docker run -itd --restart unless-stopped --name veilink-master \\
  -e TZ=Asia/Shanghai --network host \\
  -v /opt/docker/veilink-master/config:/config:ro \\
  -v /opt/docker/veilink-master/data:/data \\
  ghcr.io/aurorax-neo/veilink:latest master \\
  -listen-addr 0.0.0.0:2545 \\
  -scheme https \\
  -cert-file /config/cert.pem \\
  -key-file /config/key.pem \\
  -control-server-name panel.example.com`
            },
            {
              type: 'callout',
              tone: 'info',
              title: '私有自签 CA 与切回 HTTP 注意事项',
              html:
                '若使用私有自签 CA，请为 Master（含内置节点）及外部对等节点同时挂载 CA 证书并追加 <code>-control-ca /config/master-ca.pem</code>。若将已有 HTTPS 实例切回纯 HTTP，除指定 <code>-scheme http</code> 外，还需显式置空 <code>-control-server-name= -control-ca=</code>。'
            }
          ]
        },
        {
          id: 'private-lan-http',
          title: '方式三：可信内网直接 HTTP',
          level: 2,
          blocks: [
            {
              type: 'callout',
              tone: 'warn',
              title: '严禁将明文 HTTP 控制面暴露于公网',
              html:
                '在纯物理隔离内网或 WireGuard / Tailscale 加密管理网内，可将 Master <code>-listen-addr</code> 设为内网 IP（如 <code>192.168.10.2:2545</code>），节点通过 <code>-master-addr 192.168.10.2:2545</code>（不带 <code>-control-server-name</code>）直连。因纯 HTTP 明文传输控制凭据，绝对不可直接暴露于不可信公网。'
            }
          ]
        }
      ]
    },

    nodes: {
      id: 'nodes',
      navTitle: '对等节点接入与脱机部署',
      breadcrumb: '部署与接入 / 对等节点接入与脱机部署',
      title: '对等节点接入（veilink node）',
      lead:
        '在控制台 /nodes 创建节点后，可直接使用「快捷接入」弹窗自动生成的命令。手工编写部署脚本时，只需根据该节点是否监听入站或映射入口端口来选择容器网络模式。',
      sections: [
        {
          id: 'host-network-peer',
          title: '1. 承载入站隧道或本地业务入口的对等节点（Host 网络）',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                '适用于：<strong>公网落地机、多跳中转中继机、本地正向转发入口机、公网反向穿透入口机</strong>。由于节点需要按 Web 下发快照动态绑定隧道入站端口或映射监听端口，推荐使用 <code>--network host</code>（无需手工逐个声明 <code>-p</code>）：'
            },
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · Host 网络启动对等节点',
              code: `docker run -itd \\
  --name veilink-node --restart unless-stopped --network host \\
  -e TZ=Asia/Shanghai \\
  -v /opt/docker/veilink-node/config:/config:ro \\
  -v /opt/docker/veilink-node/data:/data \\
  ghcr.io/aurorax-neo/veilink:latest node \\
  -master-addr panel.example.com:8843 \\
  -control-server-name panel.example.com \\
  -node-id '<节点 ID>' \\
  -enroll-token '<一次性或限时接入令牌>' \\
  -state-dir /data/state`
            }
          ]
        },
        {
          id: 'bridge-network-peer',
          title: '2. 纯出站拨号的内网节点（默认 Bridge 网络）',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                '适用于：<strong>仅作为反向穿透出口或双 NAT 桥接出口、不监听任何入站或映射入口端口的内网节点</strong>。保持 Docker 默认 Bridge 网络即可，无需暴露宿主机网络命名空间（注意：Bridge 容器内的 <code>127.0.0.1</code> 指向容器自身，访问宿主机或局域网目标服务请填写实际局域网 IP）：'
            },
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · 默认 Bridge 网络启动纯出站节点',
              code: `docker run -itd \\
  --name veilink-edge --restart unless-stopped \\
  -e TZ=Asia/Shanghai \\
  -v /opt/docker/veilink-edge/config:/config:ro \\
  -v /opt/docker/veilink-edge/data:/data \\
  ghcr.io/aurorax-neo/veilink:latest node \\
  -master-addr panel.example.com:8843 \\
  -control-server-name panel.example.com \\
  -node-id '<节点 ID>' \\
  -enroll-token '<接入令牌>' \\
  -state-dir /data/state`
            }
          ]
        },
        {
          id: 'airgapped-offline',
          title: '3. 脱机独立模式（Air-Gapped / 零控制面运行）',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                '若目标生产环境无法连接 Master，或希望数据面节点在物理隔离环境中彻底切断控制面独立运行：在控制台将节点运行模式设为「脱机独立」，编排好全部关联路由后点击「导出脱机配置」，将导出的 <code>offline-state.json</code> 分发至节点机器即可零控制面运行：'
            },
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · 宿主机脱机独立模式启动',
              code: `veilink node \\
  -master-addr 'offline' \\
  -node-id '<节点 ID>' \\
  -state-dir '/var/lib/veilink' \\
  -offline-state '/etc/veilink/offline-state.json'`
            }
          ]
        },
        {
          id: 'enroll-token-cleanup',
          title: '4. 首次注册后的接入令牌安全清理',
          level: 2,
          blocks: [
            {
              type: 'callout',
              tone: 'info',
              title: '生产安全最佳实践：落盘后移除 -enroll-token',
              html:
                '节点首次携带 <code>-enroll-token</code> 连接 Master 注册成功后，会将派生的独立长期节点凭据持久化至 <code>/data/state</code>。由于命令行参数会残留在 Shell 历史与 <code>docker inspect</code> 元数据中，生产环境建议在确认节点上线后：<strong>保留 <code>/opt/docker/.../data</code> 挂载目录</strong>，删除容器并使用去掉 <code>-enroll-token</code> 的命令重新创建容器，随后在 Web 控制台撤销该接入令牌。'
            }
          ]
        }
      ]
    },

    protocols: {
      id: 'protocols',
      navTitle: '协议栈与复用矩阵',
      breadcrumb: '协议栈与参考 / 协议栈与复用矩阵',
      title: '纯 Rust 协议栈与多跳复用矩阵',
      lead:
        '单台对等节点最多可同时启用 8 路入站协议栈，并支持 TCP 与 UDP 共享同一端口号（例如 REALITY TCP :443 + Hysteria2 UDP :443 或 Tsubasa UDP :443–446）。',
      sections: [
        {
          id: 'protocol-matrix',
          title: '传输协议与安全组合矩阵',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                '整个协议栈采用 100% 纯 Rust 静态实现（零 CGO、无外部 C/C++ TLS 或 Brotli 动态库依赖）。所有服务端敏感密钥材料（TLS 私钥、REALITY 私钥、ML-DSA-65 种子、VLESS 解密材料）<strong>仅保存在对应入站节点快照中</strong>，绝不下发至拨号对端：'
            },
            {
              type: 'table',
              headers: ['协议栈', '底层承载', '核心特性、指纹对齐与安全边界'],
              rows: [
                [
                  '<strong>VLESS + REALITY</strong>',
                  'TCP',
                  'X25519 + ShortID 隐式认证与真实目标站无缝回落；支持叠加 <strong>Vision</strong>（<code>xtls-rprx-vision</code> 无锁 TLS 1.3 直通拼接 <code>RustlsSpliceStream::into_split</code>）、<strong>ML-DSA-65</strong> 后量子证书扩展签名、<strong>VLESS PQ-Encryption</strong> 与 SpiderX/Y 爬虫回落伪装'
                ],
                [
                  '<strong>VLESS + TLS 1.3</strong>',
                  'TCP',
                  '标准 X.509 SAN 证书校验（拨号侧使用纯 Rust 浏览器指纹 TLS + 纯 Rust Brotli <code>0x001b</code> 证书压缩扩展）；可选叠加 <strong>Vision</strong> 与 <strong>VLESS PQ-Encryption</strong>'
                ],
                [
                  '<strong>VLESS + Plain</strong>',
                  'TCP',
                  '无外层 TLS 握手，<strong>强制要求启用 VLESS Encryption</strong>（推荐使用混合后量子 <code>mlkem768x25519plus</code>，支持 <code>native</code> / <code>xorpub</code> / <code>random</code> 与 0-RTT 票据恢复）；禁止启用 Vision'
                ],
                [
                  '<strong>XHTTP</strong>',
                  'TCP / QUIC',
                  '支持 <code>packet-up</code>、<code>stream-up</code>、<code>stream-one</code>、<code>auto</code> 及上下行双入口分离；覆盖 <code>HTTP/1.1</code>、<code>HTTP/2</code>（内置定制 <code>h2</code> 补丁严格对齐 Chromium <code>:method, :authority, :scheme, :path</code> 伪头顺序、<code>WINDOW_UPDATE 15663105</code> 与 <code>PRIORITY</code> 帧）与 <code>HTTP/3</code>（Chrome 158 PQ+ECH QUIC）'
                ],
                [
                  '<strong>Hysteria2</strong>',
                  'UDP (QUIC)',
                  '纯 Rust 实现 <code>quinn::crypto::Session</code>，严格对齐 Chrome 158 QUIC v1 Initial 指纹（<code>0x11ec</code> <code>X25519MLKEM768</code>、GREASE ECH <code>0xfe0d</code>、ALPS <code>0x44cd</code>、Brotli <code>0x001b</code> 与洗牌传输参数）；HMAC-SHA256 绑定级 <code>/auth</code> 鉴权，支持 <code>TunnelBbr</code> / <code>TunnelBrutal</code>、Salamander BLAKE2b 包混淆与<strong>原生 QUIC Datagram 零队头阻塞 UDP 转发</strong>'
                ],
                [
                  '<strong>Tsubasa v2</strong>',
                  'UDP (<code>1–16</code> 端口)',
                  '1-RTT <code>Argon2id + HKDF + X25519 + ML-KEM-768</code> 混合后量子抗劣化 UDP 隧道；支持 <code>quic</code>（<code>1250B</code> Initial 伪装 + DNS <code>ProbeRelay</code> <code>&lt;= 3x</code> 防放大回落）与 <code>obfs</code>（<code>plain</code>/<code>tls</code> + 1-flight Cauchy KEM 升级），内置 <code>AVX2 / SSSE3 / NEON</code> 硬件加速 <code>GF(256)</code> RREF 滑窗 FEC、多端口条带化轮转、包长黑洞自适应分片规避与<strong>原生 Datagram UDP 转发</strong>'
                ]
              ]
            }
          ]
        },
        {
          id: 'mux-and-udp-bridge',
          title: '连接池复用（Pool 1–32）与跨协议 UDP 无损桥接',
          level: 2,
          blocks: [
            {
              type: 'list',
              ordered: false,
              items: [
                '<strong>连接池与多路复用选择</strong>：TCP 路由在 <code>VLESS</code> 协议栈上可选关闭内层 Mux（使用独立连接池或低延迟热备池 <code>Pool 1–32</code>，搭配 Vision 获得最高单流/多核吞吐），也可按需开启 <code>smux</code> / <code>yamux</code> / <code>h2mux</code> 以收敛并发底层 TCP 连接数；<code>Hysteria2</code> 与 <code>Tsubasa v2</code> 原生内置多流无队头阻塞复用。',
                '<strong>跨协议 UDP 自动桥接</strong>：在多跳异构链路（例如 <code>Peer A ──REALITY──&gt; Peer B ──Hysteria2──&gt; Peer C &lt;──Tsubasa── Peer D</code>）中，中间节点会自动在流式 <code>XUDP</code> 帧与无队头阻塞的原生不可靠 <code>QUIC / Tsubasa Datagram</code> 之间完成双向无损互转，无需人工干预。',
                '<strong>深度工程矩阵参考</strong>：仓库内同时维护了 <a href="https://github.com/aurorax-neo/veilink/blob/main/backend/tests/deployment/protocol-matrix.md" target="_blank" rel="noopener noreferrer">隧道协议矩阵与多跳覆盖说明</a> 以及 <a href="https://github.com/aurorax-neo/veilink/blob/main/backend/tests/deployment/xhttp-capability-matrix.md" target="_blank" rel="noopener noreferrer">XHTTP 能力边界与字段规范</a>。'
              ]
            }
          ]
        }
      ]
    },

    cli: {
      id: 'cli',
      navTitle: 'CLI 子命令与参数参考',
      breadcrumb: '协议栈与参考 / CLI 子命令与参数参考',
      title: 'CLI 子命令与参数参考',
      lead:
        'Veilink 遵循零本地业务配置文件原则（显式拒绝 -config 与 VEILINK_CONFIG），所有隧道密钥、入站监听与转发路由均由 Master 集中签发；命令行仅保留最小引导与证书信任参数。',
      sections: [
        {
          id: 'cli-master',
          title: 'veilink master [flags]',
          level: 2,
          blocks: [
            {
              type: 'table',
              headers: ['参数 Flag', '默认值', '说明'],
              rows: [
                ['<code>-listen-addr</code>', '<code>127.0.0.1:2545</code>', 'Web 控制台、REST/SSE 管理 API 与节点控制面监听地址（首次指定后持久化至 SQLite）'],
                ['<code>-scheme</code>', '<code>http</code>', '监听协议：<code>http</code>（支持 HTTP/1.1 与 h2c）或 <code>https</code>（启用内置 TLS）'],
                ['<code>-cert-file</code> / <code>-key-file</code>', '空', '当 <code>-scheme https</code> 时必填的服务端证书链与私钥 PEM 文件路径'],
                ['<code>-database</code>', '<code>/data/veilink.db</code>', 'SQLite 主数据库文件路径'],
                ['<code>-deployment-key</code>', '<code>/data/veilink.key</code>', '主控数据库敏感凭据密封主密钥（AES-256-GCM）路径'],
                ['<code>-state-dir</code>', '<code>/data/state</code>', '同进程内置对等节点的默认运行状态目录'],
                ['<code>-control-server-name</code>', '空', '内置对等节点连接并校验 Master HTTPS 证书时使用的 SNI / SAN 域名'],
                ['<code>-control-ca</code>', '空', '内置对等节点信任的私有 Master 控制面根证书 PEM 路径'],
                ['<code>-embedded-server-enabled</code>', '<code>true</code>', '是否启用 Master 同进程内置对等节点（默认名称 <code>default</code>，首次默认入站端口 <code>8444</code>）'],
                ['<code>-embedded-server-name</code>', '<code>default</code>', '首次初始化数据库时内置对等节点的显示名称'],
                ['<code>-embedded-server-address</code>', '空', '首次初始化数据库时内置对等节点的默认对外连接地址'],
                ['<code>-embedded-server-port</code>', '<code>0</code>（自动 <code>8444</code>）', '首次初始化数据库时内置对等节点的默认隧道端口'],
                ['<code>-embedded-server-state-dir</code>', '空（继承 <code>-state-dir</code>）', '内置对等节点的独立状态存储目录']
              ]
            }
          ]
        },
        {
          id: 'cli-node',
          title: 'veilink node [flags]（兼容别名：server / client）',
          level: 2,
          blocks: [
            {
              type: 'table',
              headers: ['参数 Flag', '默认值', '说明'],
              rows: [
                ['<code>-master-addr</code>', '必填', 'Master 控制面连接地址 <code>host:port</code>（脱机独立模式固定填写 <code>offline</code>）'],
                ['<code>-node-id</code>', '必填', 'Web 控制台生成的节点唯一标识符'],
                ['<code>-enroll-token</code>', '空', '首次接入注册令牌；节点长期凭据落盘至 <code>-state-dir</code> 后即可从启动参数中安全移除'],
                ['<code>-state-dir</code>', '<code>/data/state</code>', '节点长期认证凭据与最后一次成功应用快照的本地缓存目录'],
                ['<code>-control-server-name</code>', '空', '开启控制面 HTTPS 校验：指定验证 Master TLS 证书的域名（留空则使用明文 HTTP 控制面）'],
                ['<code>-control-ca</code>', '空', 'Master 使用私有自签 CA 时指定的控制面根证书 PEM 路径（仅作用于控制面，不影响数据面业务隧道）'],
                ['<code>-offline-state</code>', '空', '脱机独立模式（或离线冷启动引导）快照 JSON 文件路径或 Base64URL 字符串（兼容别名 <code>-bootstrap-state</code>）']
              ]
            }
          ]
        },
        {
          id: 'cli-admin-and-crypto',
          title: '管理员运维与离线密码学工具子命令',
          level: 2,
          blocks: [
            {
              type: 'table',
              headers: ['命令', '用途说明'],
              rows: [
                ['<code>veilink admin show-install-secret</code>', '读取尚未完成首次安装认领实例的一次性 <code>Install Secret</code>'],
                ['<code>veilink admin reset-password [-email ...] [-password ...]</code>', '离线重置唯一管理员密码（可选同时更新登录邮箱），并立即吊销所有既有 Web 登录会话'],
                ['<code>veilink keys list | create [name] | revoke &lt;id&gt;</code>', '列出、签发或吊销供自动化运维脚本调用 <code>/api/v1/*</code> 的编程式 <code>Bearer</code> API Key'],
                ['<code>veilink x25519</code>', '离线生成 REALITY 所需的 X25519 私钥与公钥对'],
                ['<code>veilink mldsa65</code>', '离线生成 REALITY 后量子证书签名扩展所需的 ML-DSA-65 种子与验证公钥'],
                ['<code>veilink vlessenc</code>', '离线生成 VLESS 后量子内层加密（<code>mlkem768x25519plus</code>）服务端解密配置与客户端加密配置对'],
                ['<code>veilink version</code>', '打印当前二进制编译版本号与 Git Commit 摘要']
              ]
            }
          ]
        }
      ]
    },

    benchmarks: {
      id: 'benchmarks',
      navTitle: '实机性能与弱网基准',
      breadcrumb: '协议栈与参考 / 实机性能与弱网基准',
      title: '实机性能与弱网有损基准',
      lead:
        '在 24 vCPU Linux x86_64 实机上采用独立多进程（veilink master + 2–4 个独立 veilink node 进程）与逐字节校验压测器严格串行实测，全量 33 组常规拓扑与 8 组弱网有损组合均 0 字节校验错误通过。',
      sections: [
        {
          id: 'testbed-baseline',
          title: '测试环境与物理回环基线',
          level: 2,
          blocks: [
            {
              type: 'list',
              ordered: false,
              items: [
                '<strong>硬件与编译环境</strong>：<code>Linux 7.0.0-48-generic</code>，24 vCPU Intel Xeon E5-2678 v3，静态编译 <code>x86_64-unknown-linux-musl</code> <code>--release --locked</code> LTO 单文件二进制。',
                '<strong>同机裸 TCP / UDP 直连物理基线</strong>：单流 TCP <code>4,573.9 Mbps</code> · 8 并发流 TCP <code>36,691.0 Mbps</code> · <code>64B</code> 微包 RTT <code>p50 64.1 µs</code> · 无损 UDP <code>713.2 Mbps</code>。',
                '<strong>复现夹具说明</strong>：压测脚本与历史回归记录详见仓库 <a href="https://github.com/aurorax-neo/veilink/blob/main/backend/tests/perf/README.md" target="_blank" rel="noopener noreferrer">backend/tests/perf/README.md</a>。'
              ]
            }
          ]
        },
        {
          id: 'throughput-matrix',
          title: '1. 代表性单跳与多跳拓扑吞吐、延迟与内存开销',
          level: 2,
          blocks: [
            {
              type: 'table',
              headers: [
                '拓扑架构',
                '链路协议组合',
                '节点数',
                'TCP 单流',
                'TCP 8 并发流',
                '8 流每核效率',
                '64B RTT p50',
                '无损 UDP 吞吐',
                '集群稳态内存'
              ],
              rows: [
                ['<strong>单跳正向转发</strong>', '<code>VLESS + REALITY (raw)</code>', '2', '<strong>2.37 Gbps</strong>', '<strong>13.83 Gbps</strong>', '1.14 Gbps/core', '246.1 µs', '192.5 Mbps (<code>XUDP</code>)', '25.0 MiB'],
                ['<strong>单跳反向穿透</strong>', '<code>VLESS + REALITY (raw)</code>', '2', '<strong>2.28 Gbps</strong>', '<strong>13.52 Gbps</strong>', '1.13 Gbps/core', '225.1 µs', '579.7 Mbps (<code>XUDP</code>)', '25.4 MiB'],
                ['<strong>单跳正向 0-RTT 直通</strong>', '<code>VLESS + TLS 1.3 + Vision</code>', '2', '<strong>2.50 Gbps</strong>', '<strong>14.19 Gbps</strong>', '<strong>1.20 Gbps/core</strong>', '<strong>214.3 µs</strong>', '—', '25.3 MiB'],
                ['<strong>单跳正向后量子加密</strong>', '<code>VLESS PQ-Enc (mlkem768 xorpub)</code>', '2', '<strong>2.48 Gbps</strong>', '<strong>14.45 Gbps</strong>', '1.17 Gbps/core', '224.9 µs', '—', '25.5 MiB'],
                ['<strong>单跳正向 / 反向</strong>', '<code>XHTTP (H2 + REALITY stream-one)</code>', '2', '0.87–1.09 Gbps', '<strong>2.82–3.61 Gbps</strong>', '400–478 Mbps/core', '237.6 µs', '—', '38.4 MiB'],
                ['<strong>单跳正向 QUIC</strong>', '<code>Hysteria2 (Chrome 158 + Brutal 1G)</code>', '2', '773.8 Mbps', '<strong>1.00 Gbps</strong>', '273.9 Mbps/core', '295.3 µs', '<strong>199.7 Mbps</strong> (<code>Dgram</code>)', '30.1 MiB'],
                ['<strong>单跳正向抗劣化 UDP</strong>', '<code>Tsubasa v2 (quic, GF256 FEC=on)</code>', '2', '411.3 Mbps', '358.8 Mbps', '60.1 Mbps/core', '279.7 µs', '<strong>233.2 Mbps</strong> (<code>Dgram</code>)', '26.1 MiB*'],
                ['<strong>双跳无落地链式正向</strong>', '<code>A ──REALITY──&gt; B ──REALITY──&gt; C</code>', '3', '<strong>1.91 Gbps</strong>', '<strong>9.32 Gbps</strong>', '663.1 Mbps/core', '312.3 µs', '150.4 Mbps (<code>XUDP</code>)', '38.7 MiB'],
                ['<strong>双跳无落地链式正向</strong>', '<code>A ──PQ-Enc──&gt; B ──PQ-Enc──&gt; C</code>', '3', '<strong>1.93 Gbps</strong>', '<strong>9.84 Gbps</strong>', '698.9 Mbps/core', '317.6 µs', '—', '39.2 MiB'],
                ['<strong>双跳异构链式正向</strong>', '<code>A ──REALITY──&gt; B ──Hysteria2──&gt; C</code>', '3', '696.5 Mbps', '756.6 Mbps', '185.0 Mbps/core', '356.1 µs', '<strong>161.0 Mbps</strong> (<code>混合</code>)', '42.4 MiB'],
                ['<strong>双 NAT 无公网桥接</strong>', '<code>A ──REALITY──&gt; B &lt;──REALITY── C</code>', '3', '652.2 Mbps', '<strong>4.14 Gbps</strong>', '410.7 Mbps/core', '318.5 µs', '184.5 Mbps (<code>XUDP</code>)', '44.1 MiB'],
                ['<strong>三跳四节点异构中转</strong>', '<code>A ──REALITY──&gt; B ──Hy2──&gt; C &lt;──Tsubasa── D</code>', '<strong>4</strong>', '<strong>388.9 Mbps</strong>', '<strong>345.4 Mbps</strong>', '46.7 Mbps/core', '485.3 µs', '<strong>153.7 Mbps</strong> (<code>3跳混合</code>)', '<strong>58.4 MiB</strong>']
              ]
            },
            {
              type: 'callout',
              tone: 'info',
              title: '* 关于 Tsubasa v2 密钥派生瞬时内存与稳态常驻内存',
              html:
                '<code>Tsubasa v2</code> 在首次会话密钥派生阶段会按上游密码学参数申请每节点 <code>64 MiB</code> 的一次性 <code>Argon2id</code> KDF 硬化内存，派生完成后立即归还操作系统；双节点稳态常驻内存合计仅 <code>26.1 MiB</code>（单节点约 <code>13 MiB</code>）。'
            }
          ]
        },
        {
          id: 'lossy-wan-benchmarks',
          title: '2. 恶劣跨境弱网有损实测（tc netem 30ms RTT + 5% 双向随机丢包）',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                '在底层 UDP 链路上使用 <code>tc netem</code> 注入双向各 <code>15ms</code> 延迟与 <code>5%</code> 随机丢包（单跳往返复合路径丢包率约 <code>9.75%</code>，双跳 4 段有损链路复合路径丢包率约 <code>18.55%</code>），考察 <code>Hysteria2</code> 与开启 SIMD <code>GF(256)</code> 滑窗前向纠错的 <code>Tsubasa v2</code> 表现：'
            },
            {
              type: 'table',
              headers: ['拓扑与协议组合', '理论复合路径丢包', '单流 TCP 有效吞吐', '20 Mbps 实时 UDP 实到速率', '端到端 UDP 残余丢包率'],
              rows: [
                ['单跳正向 <code>Hysteria2 (TunnelBbr)</code>', '<code>9.75%</code>', '<strong>183.1 Mbps</strong>', '17.53 Mbps', '<code>12.46%</code>'],
                ['单跳反向 <code>Hysteria2 (TunnelBbr)</code>', '<code>9.75%</code>', '<strong>176.8 Mbps</strong>', '18.05 Mbps', '<code>9.85%</code>'],
                ['单跳正向 <code>Tsubasa v2 (quic, GF256 FEC=on)</code>', '<code>9.75%</code>', '<strong>159.8 Mbps</strong>', '<strong>19.66 Mbps</strong>', '<strong><code>1.84%</code>（FEC 消除 &gt;80% 丢包）</strong>'],
                ['双跳链式 <code>Hysteria2 -&gt; Hysteria2</code>', '<code>18.55%</code>', '<strong>97.4 Mbps</strong>', '16.18 Mbps', '<code>19.20%</code>'],
                ['双跳链式 <code>Tsubasa -&gt; Tsubasa (FEC=on)</code>', '<code>18.55%</code>', '<strong>113.1 Mbps</strong>', '<strong>19.27 Mbps</strong>', '<strong><code>3.76%</code>（逐跳 FEC 压降 5 倍）</strong>'],
                ['双 NAT 桥接 <code>Hysteria2 -&gt; B &lt;- Tsubasa (FEC=on)</code>', '<code>18.55%</code>', '<strong>99.0 Mbps</strong>', '<strong>17.73 Mbps</strong>', '<code>11.47%</code>']
              ]
            }
          ]
        }
      ]
    },

    operations: {
      id: 'operations',
      navTitle: '生产运维、升级与排障',
      breadcrumb: '运维与工程 / 生产运维、升级与排障',
      title: '生产运维、滚动升级、故障排查与构建',
      lead:
        '涵盖生产环境状态信号的确切语义边界、令牌桶热限速、离线成套备份与隔离恢复、从 v0.8.x 及早期版本向 v0.9.1 的平滑滚动升级、分层故障排查手册以及本地源码构建流程。',
      sections: [
        {
          id: 'status-and-ratelimit',
          title: '1. 状态信号语义与映射带宽热限速',
          level: 2,
          blocks: [
            {
              type: 'table',
              headers: ['观测信号', '代表的确切含义', '不代表的含义'],
              rows: [
                ['Master <code>/healthz</code> 返回 <code>200</code>', '管理进程存活且 SQLite 读写响应正常', '数据面隧道已连通或远端目标服务可达'],
                ['节点容器 Docker <code>healthy</code>', '容器内 <code>veilink node</code>（或 <code>server</code>/<code>client</code>）PID 1 进程存活', '节点已完成控制面认证或最新快照已应用成功'],
                ['配置状态「已同步」', '节点已向 Master 确认应用最新期望修订（<code>applied == desired</code>）', '远端目标业务端口本身无故障'],
                ['路由链路「已连通」', '该跳两端对等节点隧道握手/会话池已就绪（脱机跳为已导出最新修订）', '已完成端到端应用层业务协议探针校验']
              ]
            },
            {
              type: 'list',
              ordered: false,
              items: [
                '<strong>映射带宽限速（令牌桶双向独立限速）</strong>：Web 路由表单「带宽上限（Mbps）」支持填 <code>0</code>（不限速）或 <code>0.001–100000</code>（对应 API 字段 <code>bandwidth_limit</code> 支持 <code>1Kbps–100Gbps</code>）。同一路由下的所有并发连接与 Pool 通道共享该限额，修改后实时热生效、不断开存量长连接；仅统计内层业务净荷（不含外层 TLS/QUIC/FEC 头部开销）。',
                '<strong>TCP 空闲保活与写保护</strong>：业务 TCP 连接默认启用操作系统级 TCP Keepalive（空闲 <code>60s</code>、探测间隔 <code>60s</code>、重试 <code>3</code> 次），握手与单次阻塞写保护期限为 <code>15s</code>（不影响空闲长连接存活寿命）。'
              ]
            }
          ]
        },
        {
          id: 'backup-and-restore',
          title: '2. 离线成套备份与隔离恢复',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                '使用仓库提供的零外部依赖校验备份脚本 <a href="https://github.com/aurorax-neo/veilink/blob/main/tools/backup-master.sh" target="_blank" rel="noopener noreferrer">tools/backup-master.sh</a>（宿主机需具备 Python 3）。<strong>必须先停机执行离线备份</strong>，目标路径必须是尚不存在的新目录，且 Master 的 SQLite 数据库、<code>veilink.key</code> 与内置节点 <code>state</code> 目录必须成套保存：'
            },
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · 离线成套备份 Master 与独立节点',
              code: `# 备份 Master 控制中心
docker stop veilink-master
mkdir -p /opt/docker/veilink-master/backups
tools/backup-master.sh backup master \\
  /opt/docker/veilink-master/data \\
  /opt/docker/veilink-master/backups/$(date +%Y%m%d-%H%M%S)
docker start veilink-master

# 备份独立对等节点
docker stop veilink-node
mkdir -p /opt/docker/veilink-node/backups
tools/backup-master.sh backup node \\
  /opt/docker/veilink-node/data \\
  /opt/docker/veilink-node/backups/$(date +%Y%m%d-%H%M%S)
docker start veilink-node`
            },
            {
              type: 'p',
              html:
                '恢复时脚本会自动校验 <code>manifest.json</code> 与每个文件的 SHA-256 清单。请先恢复至<strong>全新的隔离目录</strong>验证无误后再切换容器挂载（严禁新旧两个 Master 实例同时对同一批在线节点提供写服务）：'
            },
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · 校验并恢复至隔离目录',
              code: `tools/backup-master.sh restore master \\
  /opt/docker/veilink-master/backups/20261231-010000 \\
  /opt/docker/veilink-master/recovery-data`
            }
          ]
        },
        {
          id: 'rolling-upgrade',
          title: '3. 从 v0.8.x 及历史版本平滑滚动升级至 v0.9.1',
          level: 2,
          blocks: [
            {
              type: 'callout',
              tone: 'good',
              title: '支持「先升 Master、后逐台滚动升节点」零业务中断升级',
              html:
                'Master 升级至 <code>v0.9.x</code> 后，尚未升级的 <code>v0.8.x</code> <code>server</code> / <code>client</code> 节点在拉取配置时会自动收到严格向后兼容的 <code>v0.8</code> 投影快照，既有单跳反向穿透业务零中断。'
            },
            {
              type: 'list',
              ordered: false,
              items: [
                '<strong>原地替换镜像自动提权</strong>：当旧节点原地替换镜像升级至 <code>v0.9.1</code>（即使启动脚本仍保留原有的 <code>veilink server</code> 或 <code>veilink client</code> 子命令无需修改），首次连入 Master 完成凭据认证后会自动提权为完整对等节点能力（<code>peer_capable</code>），立即解锁<strong>正向转发、多跳链式中转、双 NAT 桥接与实时主机遥测</strong>。',
                '<strong>脱机节点平滑过渡</strong>：既有 <code>v0.8</code> 脱机节点在未绑定 <code>v0.9</code> 新拓扑路由前继续导出 <code>v0.8</code> 兼容快照；一旦将其加入任何正向转发或多跳路由并重新导出，系统会自动升级为 <code>v0.9</code> <code>veilink node</code> 对等快照。',
                '<strong>从 <code>v0.7.x</code> 升级至 <code>v0.8.0+</code></strong>：<code>Hysteria2</code> 自 <code>v0.8.0</code> 起将网关密码通过 HMAC-SHA256 绑定进 <code>/auth</code> 握手头以支持即时密码轮换吊销，使用 <code>Hysteria2</code> 的两端节点需同步升至 <code>&gt;= v0.8.0</code>。',
                '<strong>从 <code>v0.4.23</code> 及更早版本升级至 <code>v0.5.0+</code></strong>：节点、映射与长期凭据 100% 无损保留；Web 登录升级为唯一管理员邮箱 + 密码，升级启动后执行 <code>docker exec veilink-master /usr/local/bin/veilink admin show-install-secret</code> 获取一次性安全令牌完成管理员认领即可。',
                '<strong>从早期 Go 版（<code>v0.4.13</code>）升级至纯 Rust 版（<code>v0.4.14+</code>）</strong>：SQLite Schema v1–v6 自动备份并事务迁移，<code>veilink.key</code>（AES-256-GCM）与节点 <code>state.json</code> 完全兼容；因控制面已由 gRPC 迁移至纯 HTTP <code>/api/control/*</code>，需将 Master 与节点二进制一并升级，Nginx 反代中旧的 <code>grpc_pass</code> 段落可直接删除。'
              ]
            }
          ]
        },
        {
          id: 'troubleshooting',
          title: '4. 分层故障排查手册',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                '遇到异常时，请严格按 <strong>「容器存活 → 控制面连通 → 快照修订同步 → 目标服务可达」</strong> 四层顺序逐层定位，切勿以删库重建或关闭 TLS 证书校验代替排障：'
            },
            {
              type: 'table',
              headers: ['常见现象', '排查要点与解决方案'],
              rows: [
                [
                  '容器启动返回 ID 后立即退出',
                  '执行 <code>docker logs veilink-master</code>（或对应节点容器）；确认角色子命令（<code>master</code> / <code>node</code>）写在所有 <code>-flag</code> 之前，并检查监听端口是否已被宿主机其他进程占用'
                ],
                [
                  '远端浏览器打不开 <code>:2545</code>',
                  'Master 默认仅绑定本机回环 <code>127.0.0.1:2545</code>；跨机访问请按 <a href="#/production">生产管理入口</a> 配置 Nginx HTTPS 反代或显式调整 <code>-listen-addr</code>'
                ],
                [
                  'Web 实时状态不更新或节点频繁重连',
                  '检查 Nginx 反代是否漏配 <code>proxy_buffering off;</code>、<code>proxy_http_version 1.1;</code> 或 <code>proxy_read_timeout 60s;</code>'
                ],
                [
                  '登录成功但保存配置报 <code>401 / 403</code>',
                  '服务端对 Cookie 写操作强制执行 CSRF 源校验；请确认 Nginx 保留了 <code>proxy_set_header Host $host:$server_port;</code> 与 <code>X-Forwarded-Proto $scheme;</code>'
                ],
                [
                  '路由提示「需升级节点（<code>upgrade_required</code>）」',
                  '该路由使用了 <code>v0.9</code> 正向转发或多跳中转特性，但路径上存在仍运行 <code>v0.8.x</code> 旧二进制的在线节点；升级该节点镜像后告警自动解除'
                ],
                [
                  '路由显示「已同步 / 已连通」但业务不通',
                  '① 检查入口节点云安全组与宿主机防火墙是否放行映射监听端口（TCP / UDP）；② 若出口节点运行在 Docker Bridge 模式，确认目标地址未误填为容器自身的 <code>127.0.0.1</code>；③ 核对目标服务协议（TCP vs UDP）与服务自身监听范围'
                ]
              ]
            }
          ]
        },
        {
          id: 'build-from-source',
          title: '5. 仓库目录结构与本地构建验证',
          level: 2,
          blocks: [
            {
              type: 'table',
              headers: ['源码路径', '模块职责说明'],
              rows: [
                ['<code>backend/src/main.rs</code>, <code>cli.rs</code>, <code>config.rs</code>', '统一可执行文件 CLI 入口、<code>master / node / server / client / admin / keys</code> 参数解析'],
                ['<code>backend/src/master.rs</code>, <code>control.rs</code>, <code>node.rs</code>', 'Master 服务生命周期、纯 HTTP 长轮询控制面、统一对等节点运行时与离线引导'],
                ['<code>backend/src/auth.rs</code>, <code>store.rs</code>, <code>httpapi.rs</code>', '防抢注安装锁、SQLite 状态机与多跳绑定拓扑生成、<code>v0.8</code> 兼容投影、REST + SSE API'],
                ['<code>backend/src/sysmetrics.rs</code>', '跨平台（Linux / macOS）轻量级主机配置采集与观察者门控实时负载/网速遥测'],
                ['<code>backend/src/tunnel/mod.rs</code>, <code>peer_route.rs</code>', '统一对等隧道引擎、<code>PeerRouteHeader</code> 多跳封装、<code>authorize_peer_route_hop</code> 白名单鉴权与 <code>UdpFlowRegistry</code>'],
                ['<code>backend/src/tunnel/reality*.rs</code>, <code>vision.rs</code>, <code>vless_enc.rs</code>', 'REALITY TLS 1.3、ML-DSA-65、无锁 Vision 直通拼接与 VLESS 后量子内层加密'],
                ['<code>backend/src/tunnel/quic_parrot.rs</code>, <code>quic_cc.rs</code>, <code>hysteria2.rs</code>', '纯 Rust Chrome 158 PQ+ECH QUIC TLS 引擎、<code>TunnelBbr / Brutal</code> 与 Hysteria2 协议栈'],
                ['<code>backend/src/tunnel/xhttp.rs</code>, <code>backend/vendor/h2</code>', 'XHTTP H1/H2/H3 传输引擎及 Chromium 伪头顺序（<code>m,a,s,p</code>）与 <code>PRIORITY</code> 定制 <code>h2</code> 补丁'],
                ['<code>backend/src/tunnel/tsubasa/</code>', '原生纯 Rust <code>Tsubasa v2</code> 协议栈（<code>crypto</code>、<code>fec</code> SIMD、<code>mimic_quic</code>、<code>obfs</code>、<code>path</code>、<code>stream</code>、<code>session</code>）'],
                ['<code>frontend/</code>', 'React 19 + TypeScript + Vite 6 单页管理控制台（构建产物同步至 <code>backend/internal/webui/dist/</code> 内嵌）'],
                ['<code>docker/</code>', '统一多架构容器镜像构建定义（<code>Dockerfile</code> / <code>Dockerfile.release</code>）与入口/健康检查脚本'],
                ['<code>tools/</code>', '离线成套备份恢复工具（<code>backup-master.sh</code>）、节点校验工具与部署引导脚本']
              ]
            },
            {
              type: 'p',
              html: '本地从源码完整构建并运行全套前端与后端质量门禁（需 <strong>Rust Stable <code>&gt;= 1.88</code></strong> 与 <strong>Node.js <code>22+</code></strong>）：'
            },
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · 本地全量构建与静态检查验证',
              code: `# 1. 前端单元测试、类型检查、生产打包并同步至后端内嵌目录
(
  cd frontend &&
  npm ci &&
  npm test &&
  npm run build
)
rm -rf backend/internal/webui/dist/*
cp -R frontend/dist/. backend/internal/webui/dist/

# 2. 后端严格 Clippy 静态检查、全套单元测试与 Release 静态二进制构建
(
  cd backend &&
  cargo clippy --locked --all-targets -- -D warnings &&
  cargo test --locked &&
  cargo build --release --locked
)

# 3. 可选：本地构建统一 Docker 镜像
docker build -f docker/Dockerfile -t veilink:local .

# 4. 格式与空白检查
git diff --check`
            },
            {
              type: 'p',
              html:
                '<strong>许可证与第三方合规声明</strong>：Veilink 原创代码与文档采用 <a href="https://github.com/aurorax-neo/veilink/blob/main/LICENSE" target="_blank" rel="noopener noreferrer">PolyForm-Noncommercial-1.0.0</a>（非商业用途许可）授权；分发源码、二进制或容器镜像时须保留完整许可文本及 <a href="https://github.com/aurorax-neo/veilink/blob/main/NOTICE" target="_blank" rel="noopener noreferrer">NOTICE</a> 中的全部 <code>Required Notice:</code> 声明。第三方依赖核查与上游 <code>AFK-in-RL/tsubasa</code> 署名归属详见 <a href="https://github.com/aurorax-neo/veilink/blob/main/THIRD_PARTY_NOTICES.md" target="_blank" rel="noopener noreferrer">THIRD_PARTY_NOTICES.md</a>。'
            }
          ]
        }
      ]
    }
  }
};
