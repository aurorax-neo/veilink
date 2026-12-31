export const CONTENT_EN = {
  lang: 'en',
  metaTitle: 'Veilink Docs — Pure-Rust Equal-Peer Transit & NAT Penetration Guide',
  ui: {
    mobileSub: 'Docs',
    docVersionLabel: 'Official Docs · v0.9.1',
    searchPlaceholder: 'Search docs, CLI, or errors…',
    searchModalPlaceholder: 'Search chapters, CLI flags, protocols, Nginx config, or symptoms…',
    searchEmpty: 'No matching sections found. Try keywords like REALITY, Tsubasa, offline, Nginx, or 403.',
    searchClose: 'Close',
    calloutTitle: '60-Second Quickstart',
    calloutSub: 'One-line Docker · Central Web UI',
    tocHeader: 'On this page',
    copyCode: 'Copy',
    copiedCode: 'Copied',
    prevChapter: 'Previous',
    nextChapter: 'Next',
    collapseSidebar: 'Collapse navigation',
    expandSidebar: 'Expand navigation',
    externalLinks: [
      { label: 'GitHub Repository', href: 'https://github.com/aurorax-neo/veilink' },
      { label: 'Releases (v0.9.1)', href: 'https://github.com/aurorax-neo/veilink/releases' },
      { label: 'Docker Image (GHCR)', href: 'https://github.com/aurorax-neo/veilink/pkgs/container/veilink' }
    ],
    footerLeft: 'Veilink original code and documentation are licensed under PolyForm-Noncommercial-1.0.0.',
    footerLinks: [
      { label: 'LICENSE', href: 'https://github.com/aurorax-neo/veilink/blob/main/LICENSE' },
      { label: 'NOTICE', href: 'https://github.com/aurorax-neo/veilink/blob/main/NOTICE' },
      { label: 'THIRD_PARTY_NOTICES', href: 'https://github.com/aurorax-neo/veilink/blob/main/THIRD_PARTY_NOTICES.md' },
      { label: 'llms.txt', href: './llms.txt' }
    ]
  },

  navGroups: [
    {
      label: 'Getting Started & Concepts',
      items: ['overview', 'quickstart', 'architecture']
    },
    {
      label: 'Deployment & Onboarding',
      items: ['production', 'nodes']
    },
    {
      label: 'Protocols & Reference',
      items: ['protocols', 'cli', 'benchmarks']
    },
    {
      label: 'Operations & Engineering',
      items: ['operations']
    }
  ],

  overview: {
    id: 'overview',
    navTitle: 'Overview',
    eyebrow: 'Veilink v0.9.1 · Pure-Rust Equal-Peer Transit & NAT Penetration',
    titleHtml: 'Decouple tunnel dialing<br />from <span class="hero-mark">application traffic flow</span>.',
    lead:
      'Veilink unifies every data-plane host into a symmetric Equal Peer (veilink node). Ship one statically linked pure-Rust binary (or multi-arch container image) and orchestrate 1-hop 0-RTT forward transit, 1–4 hop portless heterogeneous relay chains, dual-NAT bridges, and reverse NAT penetration from an embedded React 19 console.',
    primaryCta: { label: '60-Second Quickstart', target: '#/quickstart' },
    secondaryCta: { label: 'Protocols & CLI Reference', target: '#/protocols' },
    pillars: [
      {
        title: 'Symmetric Equal Peers',
        desc: 'No rigid Server/Client split. A single process can act simultaneously as ingress listener, portless in-memory relay, and egress connector.'
      },
      {
        title: '100% Pure-Rust Stack',
        desc: 'Zero CGO or external proxy binaries: native REALITY, Vision, Chrome 158 PQ+ECH QUIC, Tsubasa v2 SIMD FEC, and XHTTP.'
      },
      {
        title: 'Pinned Least-Privilege',
        desc: 'Server private keys never leave the listening peer; every hop validates route suffixes and FinalTarget against Master-signed snapshots.'
      },
      {
        title: 'Embedded & Air-Gapped',
        desc: 'Includes an embedded Web UI with viewer-gated 2s host telemetry, plus offline-state.json export for zero-control-plane operation.'
      }
    ],
    sandbox: {
      windowTitle: 'peer-topology-inspector · veilink node',
      modes: [
        {
          id: 'forward',
          tab: 'Forward',
          desc: 'Ingress Peer A listens on a local service port, actively dials remote Peer B, and carries the route header 0-RTT inside the first encrypted payload straight to the target.',
          badges: ['0-RTT First-Flight', 'Up to 14.45 Gbps 1-Hop', 'No Idle Reverse Pool'],
          kind: 'forward',
          nodes: [
            { id: 'v', label: 'Caller', sub: 'TCP / UDP client', x: 54, y: 108, w: 84, role: 'edge' },
            { id: 'a', label: 'Peer A', sub: 'Ingress (active dial)', x: 186, y: 108, w: 120, role: 'peer' },
            { id: 'b', label: 'Peer B', sub: 'Remote (inbound)', x: 356, y: 108, w: 120, role: 'peer-accent' },
            { id: 't', label: 'Target App', sub: 'Remote / LAN port', x: 510, y: 108, w: 88, role: 'edge' }
          ],
          dials: [{ from: 'a', to: 'b', label: 'A dials B' }],
          flows: [
            { from: 'v', to: 'a' },
            { from: 'a', to: 'b' },
            { from: 'b', to: 't' }
          ]
        },
        {
          id: 'multihop',
          tab: 'Multi-Hop',
          desc: 'Chain 1–4 homogeneous or heterogeneous hops (e.g. REALITY into Hysteria2 or Tsubasa). Intermediate peers splice streams in memory with zero plaintext ports and automatic XUDP <-> Datagram bridging.',
          badges: ['TTL <= 4 Whitelist Pinned', 'Heterogeneous Stacks', 'XUDP <-> Datagram Bridge'],
          kind: 'multihop',
          nodes: [
            { id: 'a', label: 'Peer A', sub: 'Ingress · REALITY', x: 70, y: 108, w: 108, role: 'peer' },
            { id: 'b', label: 'Peer B', sub: 'Relay · Zero Open Port', x: 226, y: 108, w: 122, role: 'peer-accent' },
            { id: 'c', label: 'Peer C', sub: 'Egress · Hy2 / Tsubasa', x: 392, y: 108, w: 122, role: 'peer-accent' },
            { id: 't', label: 'Target', sub: 'Destination', x: 528, y: 108, w: 76, role: 'edge' }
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
          tab: 'Dual-NAT',
          desc: 'Both ingress Peer A and egress Peer C sit behind NAT without public IPs. Each dials outbound to public relay Peer B, which bridges traffic across sessions in memory.',
          badges: ['No Public IP on Either End', 'In-Memory Rendezvous', 'Mutual Hop Whitelist'],
          kind: 'dualnat',
          nodes: [
            { id: 'a', label: 'Peer A (NAT)', sub: 'LAN Ingress · Outbound', x: 92, y: 146, w: 124, role: 'peer' },
            { id: 'b', label: 'Peer B (Public)', sub: 'Public Relay Hub', x: 298, y: 66, w: 136, role: 'peer-accent' },
            { id: 'c', label: 'Peer C (NAT)', sub: 'LAN Egress · Outbound', x: 496, y: 146, w: 124, role: 'peer' }
          ],
          dials: [
            { from: 'a', to: 'b', label: 'A dials B' },
            { from: 'c', to: 'b', label: 'C dials B' }
          ],
          flows: [
            { from: 'a', to: 'b' },
            { from: 'b', to: 'c' }
          ]
        },
        {
          id: 'reverse',
          tab: 'Reverse',
          desc: 'Classic FRP NAT penetration: private Peer B maintains an outbound encrypted session pool (Pool 1–32) to public Peer A, waking private services when callers hit A’s public port.',
          badges: ['Classic FRP Penetration', 'Pool 1–32 Standby', 'v0.8 Rolling Compatible'],
          kind: 'reverse',
          nodes: [
            { id: 'v', label: 'External User', sub: 'Hits public port', x: 58, y: 108, w: 94, role: 'edge' },
            { id: 'a', label: 'Peer A (Public)', sub: 'Public entry + inbound', x: 206, y: 108, w: 128, role: 'peer-accent' },
            { id: 'b', label: 'Peer B (NAT)', sub: 'Outbound pool to A', x: 374, y: 108, w: 124, role: 'peer' },
            { id: 't', label: 'LAN Service', sub: 'NAS / SSH / Web', x: 522, y: 108, w: 90, role: 'edge' }
          ],
          dials: [{ from: 'b', to: 'a', label: 'B dials A (session pool)' }],
          flows: [
            { from: 'v', to: 'a' },
            { from: 'a', to: 'b' },
            { from: 'b', to: 't' }
          ]
        }
      ]
    },
    boundaryCallout: {
      title: 'Scope & Security Boundary',
      html:
        'Veilink is a <strong>private, authorized Layer-4 (TCP/UDP) port transit and NAT penetration system</strong> for self-managed infrastructure. Every hop and final destination is strictly pinned by Master-signed snapshot whitelists to prevent lateral scanning. Veilink is <strong>not</strong> a Layer-3 virtual mesh VPN (it creates no TUN/TAP virtual IPs), <strong>not</strong> an open SOCKS/HTTP forward proxy, and does not guarantee direct wire interoperability with standalone third-party Xray, mihomo, Hysteria2, or Tsubasa CLI clients.'
    },
    startHeading: 'Start Here',
    startSub: 'Jump straight to the guide matching your deployment stage or operational question:',
    startCards: [
      {
        kicker: 'Quickstart',
        title: 'Launch Master & Your First Route in 60s',
        desc: 'Start veilink-master via Docker, claim the single admin account with the one-time .install_secret, and push routes live.',
        cta: 'Read Quickstart Guide',
        href: '#/quickstart'
      },
      {
        kicker: 'Architecture',
        title: 'Equal-Peer Model & Four Topologies',
        desc: 'Understand master vs. node roles, PeerRouteHeader whitelist enforcement, and viewer-gated 2s host telemetry.',
        cta: 'Explore Architecture',
        href: '#/architecture'
      },
      {
        kicker: 'Production Ingress',
        title: 'Nginx HTTPS Reverse Proxy or Built-in TLS',
        desc: 'Standard HTTP/SSE reverse proxying (no grpc_pass required), proxy_buffering off, CSRF headers, and private CAs.',
        cta: 'Configure Management Ingress',
        href: '#/production'
      },
      {
        kicker: 'Peer Onboarding',
        title: 'Host vs. Bridge Peers & Air-Gapped Mode',
        desc: 'Choose container networking, run offline peers with offline-state.json, and scrub enrollment tokens post-registration.',
        cta: 'Onboard Peer Nodes',
        href: '#/nodes'
      },
      {
        kicker: 'Protocols & CLI',
        title: '8-Stack Protocol Matrix & Full CLI Flags',
        desc: 'REALITY, Vision, VLESS PQ-Enc, Chrome 158 Hysteria2, Tsubasa v2 SIMD FEC, XHTTP, and every binary subcommand flag.',
        cta: 'View Protocols & CLI',
        href: '#/protocols'
      },
      {
        kicker: 'Benchmarks & Ops',
        title: '14.45 Gbps / Lossy WAN Benchmarks & Upgrades',
        desc: '24-vCPU throughput & 5% bidirectional loss FEC tables, offline backup/restore, v0.8 -> v0.9.1 rolling upgrade, and troubleshooting.',
        cta: 'Read Benchmarks & Ops',
        href: '#/benchmarks'
      }
    ],
    compareHeading: 'Why Unified Equal-Peer Transit',
    compareSub: 'How Veilink compares against traditional reverse-only NAT tools and hand-wired proxy cores:',
    compareTable: {
      headers: ['Capability', 'Reverse-Only Tunnels (frp / rathole)', 'Hand-Wired Proxy Cores (Xray / sing-box)', 'Veilink v0.9.1'],
      rows: [
        [
          '<strong>Dial vs. Traffic Direction</strong>',
          '<code>Client -> Server</code> reverse penetration only',
          'Forward & chaining supported, no built-in orchestrator',
          '<strong>Forward + 1–4 Hop Chain + Dual-NAT Bridge + Reverse unified</strong>'
        ],
        [
          '<strong>Transport Stack</strong>',
          'Plain TLS / Noise, easily fingerprinted',
          'Rich protocols, manual multi-node JSON editing',
          '<strong>Pure-Rust REALITY / Chrome 158 PQ QUIC / Tsubasa FEC / XHTTP</strong>'
        ],
        [
          '<strong>Key & Config Distribution</strong>',
          'Manual TOML / INI sync on both ends',
          'Manual UUIDs, keypairs, and ports per hop',
          '<strong>Central Web UI, least-privilege snapshots, private keys never leave server</strong>'
        ],
        [
          '<strong>Multi-Hop Relay Safety</strong>',
          'Requires intermediate plaintext ports',
          'Chaining without route-suffix destination pinning',
          '<strong>Zero-port memory splice + full route suffix & FinalTarget whitelist</strong>'
        ],
        [
          '<strong>Observability & Topology</strong>',
          'Basic connection counters',
          'Requires separate external monitoring agents',
          '<strong>Built-in multi-hop Peer DAG workspace + zero-idle viewer-gated host telemetry</strong>'
        ],
        [
          '<strong>Packaging & Air-Gap</strong>',
          'Split binaries, no embedded UI',
          'No central management console',
          '<strong>Single static binary with embedded UI / single image / full offline mode</strong>'
        ]
      ]
    }
  },

  chapters: {
    quickstart: {
      id: 'quickstart',
      navTitle: '60-Second Quickstart',
      breadcrumb: 'Getting Started / Quickstart',
      title: '60-Second Quickstart',
      lead:
        'Launch the Veilink Master control center from the unified multi-arch image (amd64 / arm64), claim the sole administrator account, and push your first peer route without restarts.',
      sections: [
        {
          id: 'start-master',
          title: '1. Launch the Master Control Center',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                'Pull the official GHCR image and run the <code>master</code> subcommand (<code>--network host</code> is recommended so the built-in <code>default</code> peer can bind tunnel or route ports seamlessly):'
            },
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · Start veilink-master',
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
                'On startup, <code>docker-entrypoint.sh</code> repairs <code>/data</code> ownership, drops privileges to non-root <code>UID/GID 65532</code>, and activates the <strong>anti-hijack Install Lock</strong> by writing a one-time token to <code>/data/.install_secret</code> (mode <code>0600</code>).'
            }
          ]
        },
        {
          id: 'claim-admin',
          title: '2. Read the One-Time Install Secret & Register Admin',
          level: 2,
          blocks: [
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · Retrieve the one-time Install Secret',
              code: `docker exec veilink-master /usr/local/bin/veilink admin show-install-secret
# Or inspect the startup banner via: docker logs veilink-master`
            },
            {
              type: 'p',
              html:
                'By default, Master listens only on loopback <code>http://127.0.0.1:2545</code> (for public deployments, configure <a href="#/production">Production Management Ingress</a> via Nginx HTTPS or native TLS first). Open the setup wizard in your browser and submit the <code>VLK-XXXX-XXXX-XXXX-XXXX</code> token, admin email, and strong password.'
            },
            {
              type: 'callout',
              tone: 'good',
              title: 'Automatic Lockout After Claim',
              html:
                'Immediately after the single administrator is created, <code>.install_secret</code> is shredded from disk and the public registration endpoint is permanently locked (returning <code>403 Forbidden</code>).'
            }
          ]
        },
        {
          id: 'orchestrate-routes',
          title: '3. Orchestrate Peers & Transit Routes in the Web Console',
          level: 2,
          blocks: [
            {
              type: 'list',
              ordered: true,
              items: [
                '<strong>Create Equal Peers (<code>/nodes</code>)</strong>: Click "New Node" (defaults to a random <code>UUIDv4</code> name, customizable). Leave "Enable Inbound Tunnel Listeners" unchecked for <strong>outbound-only peers</strong> (local forward entry hosts or NAT clients); check it for <strong>relays, public gateways, or remote exit peers</strong> to configure <code>1–8</code> protocol stacks (with one-click X25519 / ML-DSA-65 / VLESS PQ-Enc / Tsubasa keygen or self-signed TLS) and external <code>Connect Endpoints</code>.',
                '<strong>Copy Quick-Join Command</strong>: Click "Quick Access" on any peer row, enter your external Master URL, and run the generated Docker or single-binary command on the target host.',
                '<strong>Create a Forward or Penetration Route (<code>/proxies</code>)</strong>: Click "New Route", choose <strong>Forward Transit</strong>, <strong>Reverse Penetration</strong>, or <strong>Multi-Hop Chain / Dual-NAT Bridge</strong>, pick entry, optional intermediate hops, exit peer, listen port, target address, and session pool size (<code>Pool 1–32</code>). Changes push live in seconds with zero process restarts.'
              ]
            }
          ]
        }
      ]
    },

    architecture: {
      id: 'architecture',
      navTitle: 'Peer Architecture & Topologies',
      breadcrumb: 'Getting Started / Architecture & Topologies',
      title: 'Equal-Peer Architecture & Four Transit Topologies',
      lead:
        'Veilink replaces the fixed Server/Client split with a unified PeerRuntime, decoupling underlying tunnel dial direction from application traffic direction while pinning every hop to a Master-signed whitelist.',
      sections: [
        {
          id: 'control-roles',
          title: 'Control Plane & Subcommand Roles',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                'One static executable (and one container image) switches operating roles via subcommands. Only <code>master</code> serves the Web UI and authoritative SQLite store; data-plane peers run with zero local YAML/TOML config files:'
            },
            {
              type: 'table',
              headers: ['Subcommand', 'Role Responsibilities', 'Recommended Container Network'],
              rows: [
                [
                  '<code>veilink master</code>',
                  'Serves the embedded React 19 Web UI, REST/SSE management API (<code>/api/v1/*</code>), and node control plane (<code>/api/control/*</code>); optionally runs the co-located <code>default</code> peer',
                  '<code>--network host</code>'
                ],
                [
                  '<code>veilink node</code>',
                  '<strong>Unified Equal Peer (recommended)</strong>: dynamically activates <code>0–8</code> inbound tunnel stacks, local service ingress ports, in-memory multi-hop splicing, or outbound session pools per snapshot',
                  '<code>--network host</code> when listening on tunnel/service ports; default Bridge for outbound-only peers'
                ],
                [
                  '<code>veilink server</code> / <code>client</code>',
                  'Backward-compatible CLI aliases running the exact same <code>PeerRuntime</code> engine for 100% seamless <code>v0.8</code> script compatibility and rolling upgrades',
                  'Same as above'
                ]
              ]
            }
          ]
        },
        {
          id: 'four-topologies',
          title: 'Four Traffic Topologies Explained',
          level: 2,
          blocks: [
            {
              type: 'table',
              headers: ['Topology Mode', 'Tunnel Dial Direction', 'Traffic Flow Direction', 'Primary Use Case'],
              rows: [
                [
                  '<strong>1. 1-Hop 0-RTT Forward Transit</strong>',
                  '<code>Peer A ===&gt; Peer B</code><br/>Ingress A dials remote B',
                  '<code>Caller -&gt; A -&gt; B -&gt; Target</code>',
                  'Dedicated ingress host actively dials a remote exit host with 0-RTT first-flight route headers and no idle reverse pool'
                ],
                [
                  '<strong>2. Portless Multi-Hop Chain (1–4 Hops)</strong>',
                  '<code>A ===&gt; B ===&gt; C</code><br/>Homogeneous or mixed stacks',
                  '<code>Caller -&gt; A -&gt; B -&gt; C -&gt; Target</code>',
                  'Enter via TCP REALITY, transit lossy international links over Hysteria2 or Tsubasa v2 FEC, with zero plaintext ports on relays'
                ],
                [
                  '<strong>3. Dual-NAT Relay Bridge</strong>',
                  '<code>A ===&gt; B &lt;=== C</code><br/>Both NAT peers dial public B',
                  '<code>Caller -&gt; A -&gt; B -&gt; C -&gt; Target</code>',
                  'Neither ingress A nor target C has a public IP; lightweight public peer B splices both outbound sessions in memory'
                ],
                [
                  '<strong>4. Classic Reverse Penetration</strong>',
                  '<code>Peer B ===&gt; Peer A</code><br/>Private B pools into public A',
                  '<code>Caller -&gt; A -&gt; B -&gt; LAN App</code>',
                  'Classic FRP workflow exposing private NAS, SSH, or Web apps through public gateway A mapped ports'
                ]
              ]
            }
          ]
        },
        {
          id: 'security-invariants',
          title: 'Multi-Hop Whitelist Enforcement & Key Isolation',
          level: 2,
          blocks: [
            {
              type: 'list',
              ordered: false,
              items: [
                '<strong><code>authorize_peer_route_hop</code> Per-Hop Pinning</strong>: Every single- or multi-hop stream or <code>UdpFlowRegistry</code> datagram carrying an inner <code>PeerRouteHeader</code> (<code>"VP\\x01"</code>) validates <code>ttl &lt;= 4</code>, <code>route_id</code>, transport channel (TCP/UDP), inbound and outbound <code>binding_id</code>, remaining hop suffix, and <code>final_target</code> against the peer’s Master-issued <code>Snapshot.mappings</code> whitelist—eliminating open-proxy abuse or lateral LAN port scanning.',
                '<strong>Zero Outer Wire Leakage</strong>: <code>PeerRouteHeader</code> travels strictly inside authenticated, encrypted tunnel streams, emitting zero custom plaintext bytes onto outer TCP/UDP packets.',
                '<strong>Private Keys Never Leave Listeners</strong>: Derived public dial templates strip TLS private keys, REALITY private keys, ML-DSA-65 seeds, and VLESS decryption keys before distribution.'
              ]
            }
          ]
        },
        {
          id: 'viewer-gated-telemetry',
          title: 'Viewer-Gated Real-Time Host Telemetry',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                'To provide live operational visibility without background waste, peers run a viewer-gated collector (Linux & macOS): whenever an admin opens the Web console (<code>/api/v1/stream</code>), online peers wake up and stream CPU model/cores, RAM/Swap, root disk usage, and physical NIC rx/tx throughput every <code>2s</code>. When all console tabs close, telemetry hibernates to zero idle traffic.'
            }
          ]
        }
      ]
    },

    production: {
      id: 'production',
      navTitle: 'Production Ingress & Proxy',
      breadcrumb: 'Deployment & Onboarding / Production Ingress',
      title: 'Configure Production Management Ingress',
      lead:
        'Both the node control plane (/api/control/*) and browser management API (/api/v1/*) run over pure HTTP JSON and SSE—no gRPC proxying required. Choose one of three patterns.',
      sections: [
        {
          id: 'nginx-https',
          title: 'Option 1: Nginx HTTPS Termination (Recommended for Public WAN)',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                'Add this <code>server</code> block inside Nginx <code>http {}</code> (replace domain and certificate paths, and ensure firewall rules are ready before exposing publicly):'
            },
            {
              type: 'code',
              lang: 'nginx',
              label: 'Nginx · Unified HTTPS reverse proxy for Web UI & Control Plane',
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
              label: 'Shell · Validate and reload Nginx',
              code: `nginx -t && nginx -s reload
curl -fsS https://panel.example.com:8843/api/version`
            },
            {
              type: 'list',
              ordered: false,
              items: [
                '<strong>No <code>grpc_pass</code> needed</strong>: standard HTTP <code>proxy_pass</code> handles both browser and peer traffic.',
                '<strong>Keep <code>proxy_buffering off;</code> and <code>Host: $host:$server_port</code></strong>: required for instant <code>/api/v1/stream</code> SSE delivery, <code>/api/control/events</code> long-polling, and cookie-write CSRF verification (<code>Sec-Fetch-Site</code> + <code>Origin/Host</code>).',
                '<strong>Non-loopback proxy trust</strong>: if Nginx runs inside a separate Docker Bridge container rather than <code>127.0.0.1</code>, set <code>VEILINK_TRUSTED_PROXIES=&lt;nginx-container-ip&gt;</code> on the Master container.',
                '<strong>Port separation</strong>: this vhost proxies only the Web UI and control plane; data-plane tunnel ports and mapped service ports must pass through directly over TCP/UDP.'
              ]
            }
          ]
        },
        {
          id: 'native-https',
          title: 'Option 2: Built-In Native Master HTTPS',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                'Mount your certificate and private key into read-only <code>/config</code> (readable by <code>UID 65532</code>) and pass TLS flags to <code>master</code> (persisted in SQLite):'
            },
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · Master with built-in native HTTPS',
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
              title: 'Private Self-Signed CAs & Reverting to HTTP',
              html:
                'When using a private CA, mount the root PEM on both Master and external peers and pass <code>-control-ca /config/master-ca.pem</code>. To revert an existing HTTPS Master back to plain HTTP, pass <code>-scheme http -control-server-name= -control-ca=</code>.'
            }
          ]
        },
        {
          id: 'private-lan-http',
          title: 'Option 3: Trusted Private LAN HTTP',
          level: 2,
          blocks: [
            {
              type: 'callout',
              tone: 'warn',
              title: 'Never Expose Plain HTTP Control Plane to the Public Internet',
              html:
                'Inside an isolated LAN or encrypted management overlay (WireGuard / Tailscale), bind <code>-listen-addr</code> to a private IP (e.g. <code>192.168.10.2:2545</code>) and point peers to <code>-master-addr 192.168.10.2:2545</code>. Plain HTTP transmits control credentials unencrypted and must never face untrusted networks.'
            }
          ]
        }
      ]
    },

    nodes: {
      id: 'nodes',
      navTitle: 'Peer Onboarding & Air-Gap',
      breadcrumb: 'Deployment & Onboarding / Peer Onboarding',
      title: 'Peer Onboarding (veilink node)',
      lead:
        'Use the console’s Quick Access modal to copy ready-to-run commands, or choose between Host networking, default Bridge networking, and Air-Gapped standalone mode below.',
      sections: [
        {
          id: 'host-network-peer',
          title: '1. Peers Hosting Inbound Tunnels or Local Service Ports (Host Network)',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                'Recommended for <strong>public exit hosts, multi-hop relays, local forward-transit entry hosts, and public reverse-penetration gateways</strong> so dynamic ports bind cleanly without static <code>-p</code> mappings:'
            },
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · Start peer with --network host',
              code: `docker run -itd \\
  --name veilink-node --restart unless-stopped --network host \\
  -e TZ=Asia/Shanghai \\
  -v /opt/docker/veilink-node/config:/config:ro \\
  -v /opt/docker/veilink-node/data:/data \\
  ghcr.io/aurorax-neo/veilink:latest node \\
  -master-addr panel.example.com:8843 \\
  -control-server-name panel.example.com \\
  -node-id '<NODE_ID>' \\
  -enroll-token '<ENROLL_TOKEN>' \\
  -state-dir /data/state`
            }
          ]
        },
        {
          id: 'bridge-network-peer',
          title: '2. Outbound-Only Private LAN Peers (Default Bridge Network)',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                'Recommended for <strong>private reverse-penetration or dual-NAT exit peers</strong> that listen on zero inbound ports (note: inside Bridge containers <code>127.0.0.1</code> refers to the container itself—target the host or LAN service by its LAN IP):'
            },
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · Start outbound-only peer on Bridge network',
              code: `docker run -itd \\
  --name veilink-edge --restart unless-stopped \\
  -e TZ=Asia/Shanghai \\
  -v /opt/docker/veilink-edge/config:/config:ro \\
  -v /opt/docker/veilink-edge/data:/data \\
  ghcr.io/aurorax-neo/veilink:latest node \\
  -master-addr panel.example.com:8843 \\
  -control-server-name panel.example.com \\
  -node-id '<NODE_ID>' \\
  -enroll-token '<ENROLL_TOKEN>' \\
  -state-dir /data/state`
            }
          ]
        },
        {
          id: 'airgapped-offline',
          title: '3. Air-Gapped Standalone Mode (Zero Control Plane)',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                'For environments that cannot reach Master—or data-plane hosts intentionally isolated from any control plane—set the peer to "Offline Standalone" in the console, configure its routes, export <code>offline-state.json</code>, and launch:'
            },
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · Standalone offline peer execution',
              code: `veilink node \\
  -master-addr 'offline' \\
  -node-id '<NODE_ID>' \\
  -state-dir '/var/lib/veilink' \\
  -offline-state '/etc/veilink/offline-state.json'`
            }
          ]
        },
        {
          id: 'enroll-token-cleanup',
          title: '4. Post-Enrollment Token Hygiene',
          level: 2,
          blocks: [
            {
              type: 'callout',
              tone: 'info',
              title: 'Best Practice: Remove -enroll-token After First Registration',
              html:
                'Once a peer authenticates with <code>-enroll-token</code>, it persists a dedicated long-lived credential under <code>/data/state</code>. Because CLI flags remain visible in shell history and <code>docker inspect</code>, keep <code>/opt/docker/.../data</code> intact, recreate the container without <code>-enroll-token</code> once online, and revoke the enrollment token in the Web UI.'
            }
          ]
        }
      ]
    },

    protocols: {
      id: 'protocols',
      navTitle: 'Protocol Stack & Matrix',
      breadcrumb: 'Protocols & Reference / Protocol Stack',
      title: 'Pure-Rust Protocol Stack & Multi-Hop Matrix',
      lead:
        'Each equal peer can run up to 8 concurrent inbound protocol stacks, including sharing the same port number across TCP and UDP (e.g. REALITY TCP :443 alongside Hysteria2 UDP :443 or Tsubasa UDP :443–446).',
      sections: [
        {
          id: 'protocol-matrix',
          title: 'Transport & Security Matrix',
          level: 2,
          blocks: [
            {
              type: 'table',
              headers: ['Protocol Stack', 'Carrier', 'Capabilities, Wire Fingerprint Alignment & Boundaries'],
              rows: [
                [
                  '<strong>VLESS + REALITY</strong>',
                  'TCP',
                  'X25519 + ShortID implicit auth with live target fallback; optional lock-free <strong>Vision</strong> TLS 1.3 splicing (<code>RustlsSpliceStream::into_split</code>), <strong>ML-DSA-65</strong> post-quantum cert extension signatures, <strong>VLESS PQ-Encryption</strong>, and SpiderX/Y fallback'
                ],
                [
                  '<strong>VLESS + TLS 1.3</strong>',
                  'TCP',
                  'Standard X.509 SAN validation (dialer uses pure-Rust browser-fingerprint TLS with pure-Rust Brotli <code>0x001b</code> certificate compression); optional <strong>Vision</strong> and <strong>VLESS PQ-Encryption</strong>'
                ],
                [
                  '<strong>VLESS + Plain</strong>',
                  'TCP',
                  'No outer TLS; <strong>mandates VLESS Encryption</strong> (hybrid post-quantum <code>mlkem768x25519plus</code> with <code>native</code> / <code>xorpub</code> / <code>random</code> + 0-RTT tickets recommended); Vision disabled'
                ],
                [
                  '<strong>XHTTP</strong>',
                  'TCP / QUIC',
                  'Supports <code>packet-up</code>, <code>stream-up</code>, <code>stream-one</code>, <code>auto</code>, and split uplink/downlink endpoints across <code>HTTP/1.1</code>, <code>HTTP/2</code> (patched <code>h2</code> matching Chromium <code>:method, :authority, :scheme, :path</code> pseudo-header order, <code>WINDOW_UPDATE 15663105</code> & <code>PRIORITY</code>), and <code>HTTP/3</code> (Chrome 158 PQ+ECH QUIC)'
                ],
                [
                  '<strong>Hysteria2</strong>',
                  'UDP (QUIC)',
                  'Pure-Rust <code>quinn::crypto::Session</code> aligned with Chrome 158 QUIC v1 Initial (<code>0x11ec</code> <code>X25519MLKEM768</code>, GREASE ECH <code>0xfe0d</code>, ALPS <code>0x44cd</code>, Brotli <code>0x001b</code>, shuffled transport params); HMAC-SHA256 bound <code>/auth</code>, <code>TunnelBbr</code> / <code>TunnelBrutal</code>, Salamander BLAKE2b obfuscation, and <strong>zero-HOL-blocking native QUIC Datagram UDP</strong>'
                ],
                [
                  '<strong>Tsubasa v2</strong>',
                  'UDP (<code>1–16</code> ports)',
                  '1-RTT <code>Argon2id + HKDF + X25519 + ML-KEM-768</code> hybrid PQ tunnel; supports <code>quic</code> (<code>1250B</code> Initial mimic + DNS <code>ProbeRelay</code> <code>&lt;= 3x</code> anti-amplification fallback) and <code>obfs</code> (<code>plain</code>/<code>tls</code> + 1-flight Cauchy KEM), hardware-accelerated <code>AVX2 / SSSE3 / NEON</code> <code>GF(256)</code> sliding-window FEC, multi-port striping, blackhole MTU slicing, and <strong>native Datagram UDP</strong>'
                ]
              ]
            }
          ]
        },
        {
          id: 'mux-and-udp-bridge',
          title: 'Session Pooling (Pool 1–32) & Cross-Protocol UDP Bridging',
          level: 2,
          blocks: [
            {
              type: 'list',
              ordered: false,
              items: [
                '<strong>Pool & Multiplexing</strong>: TCP routes over <code>VLESS</code> can run without inner mux (dedicated connection/standby pool <code>Pool 1–32</code>, ideal with Vision for peak throughput) or enable <code>smux</code> / <code>yamux</code> / <code>h2mux</code>; <code>Hysteria2</code> and <code>Tsubasa v2</code> provide native stream multiplexing.',
                '<strong>Automatic XUDP &lt;-&gt; Datagram Translation</strong>: Across heterogeneous multi-hop routes (e.g. <code>Peer A ──REALITY──&gt; Peer B ──Hysteria2──&gt; Peer C &lt;──Tsubasa── Peer D</code>), intermediate peers transparently translate between framed <code>XUDP</code> streams and unreliable native <code>QUIC / Tsubasa Datagrams</code>.',
                '<strong>Engineering Matrices</strong>: See <a href="https://github.com/aurorax-neo/veilink/blob/main/backend/tests/deployment/protocol-matrix.md" target="_blank" rel="noopener noreferrer">protocol-matrix.md</a> and <a href="https://github.com/aurorax-neo/veilink/blob/main/backend/tests/deployment/xhttp-capability-matrix.md" target="_blank" rel="noopener noreferrer">xhttp-capability-matrix.md</a> in the repository.'
              ]
            }
          ]
        }
      ]
    },

    cli: {
      id: 'cli',
      navTitle: 'CLI Reference',
      breadcrumb: 'Protocols & Reference / CLI Reference',
      title: 'CLI Subcommands & Flags Reference',
      lead:
        'Veilink intentionally uses zero local YAML/TOML tunnel config files (-config and VEILINK_CONFIG are rejected). All tunnel keys and routing rules are centrally issued by Master.',
      sections: [
        {
          id: 'cli-master',
          title: 'veilink master [flags]',
          level: 2,
          blocks: [
            {
              type: 'table',
              headers: ['Flag', 'Default', 'Description'],
              rows: [
                ['<code>-listen-addr</code>', '<code>127.0.0.1:2545</code>', 'Listen address for Web UI, REST/SSE API, and peer control plane (persisted to SQLite)'],
                ['<code>-scheme</code>', '<code>http</code>', 'Listener scheme: <code>http</code> (HTTP/1.1 + h2c) or <code>https</code> (native TLS)'],
                ['<code>-cert-file</code> / <code>-key-file</code>', 'empty', 'Server certificate chain and private key PEM paths when <code>-scheme https</code>'],
                ['<code>-database</code>', '<code>/data/veilink.db</code>', 'Authoritative SQLite database path'],
                ['<code>-deployment-key</code>', '<code>/data/veilink.key</code>', 'AES-256-GCM master key sealing sensitive credentials in SQLite'],
                ['<code>-state-dir</code>', '<code>/data/state</code>', 'Default state directory for the built-in co-located peer'],
                ['<code>-control-server-name</code>', 'empty', 'SNI / SAN hostname verified by the built-in peer when Master uses HTTPS'],
                ['<code>-control-ca</code>', 'empty', 'Private CA root PEM trusted by the built-in peer for control-plane TLS'],
                ['<code>-embedded-server-enabled</code>', '<code>true</code>', 'Enable co-located built-in peer inside Master (named <code>default</code>, initial port <code>8444</code>)'],
                ['<code>-embedded-server-name</code>', '<code>default</code>', 'Initial display name of the built-in peer on fresh database creation'],
                ['<code>-embedded-server-address</code>', 'empty', 'Initial external connect address of the built-in peer'],
                ['<code>-embedded-server-port</code>', '<code>0</code> (auto <code>8444</code>)', 'Initial tunnel port of the built-in peer'],
                ['<code>-embedded-server-state-dir</code>', 'empty (inherits <code>-state-dir</code>)', 'Dedicated state directory override for the built-in peer']
              ]
            }
          ]
        },
        {
          id: 'cli-node',
          title: 'veilink node [flags] (aliases: server / client)',
          level: 2,
          blocks: [
            {
              type: 'table',
              headers: ['Flag', 'Default', 'Description'],
              rows: [
                ['<code>-master-addr</code>', 'required', 'Master control-plane <code>host:port</code> (set to <code>offline</code> for air-gapped standalone mode)'],
                ['<code>-node-id</code>', 'required', 'Unique peer identifier generated in the Web console'],
                ['<code>-enroll-token</code>', 'empty', 'One-time or time-bounded enrollment token (remove once credentials persist in <code>-state-dir</code>)'],
                ['<code>-state-dir</code>', '<code>/data/state</code>', 'Directory caching long-lived peer credentials and last verified snapshot'],
                ['<code>-control-server-name</code>', 'empty', 'Enable HTTPS control plane and verify Master certificate against this SAN/SNI'],
                ['<code>-control-ca</code>', 'empty', 'Private CA PEM for verifying Master control-plane TLS only'],
                ['<code>-offline-state</code>', 'empty', 'Path or Base64URL string of exported <code>offline-state.json</code> (alias: <code>-bootstrap-state</code>)']
              ]
            }
          ]
        },
        {
          id: 'cli-admin-and-crypto',
          title: 'Admin Maintenance & Offline Keygen Subcommands',
          level: 2,
          blocks: [
            {
              type: 'table',
              headers: ['Command', 'Description'],
              rows: [
                ['<code>veilink admin show-install-secret</code>', 'Print the one-time <code>Install Secret</code> on an unclaimed Master instance'],
                ['<code>veilink admin reset-password [-email ...] [-password ...]</code>', 'Reset the sole administrator password (and optional email) and revoke all active sessions'],
                ['<code>veilink keys list | create [name] | revoke &lt;id&gt;</code>', 'Manage programmatic <code>Bearer</code> API keys for <code>/api/v1/*</code> automation'],
                ['<code>veilink x25519</code>', 'Generate REALITY X25519 private/public keypair offline'],
                ['<code>veilink mldsa65</code>', 'Generate REALITY ML-DSA-65 post-quantum seed and public key offline'],
                ['<code>veilink vlessenc</code>', 'Generate VLESS post-quantum encryption/decryption config pair (<code>mlkem768x25519plus</code>) offline'],
                ['<code>veilink version</code>', 'Print binary release version and Git commit digest']
              ]
            }
          ]
        }
      ]
    },

    benchmarks: {
      id: 'benchmarks',
      navTitle: 'Benchmarks & Lossy WAN',
      breadcrumb: 'Protocols & Reference / Benchmarks',
      title: 'Bare-Metal & Lossy WAN Benchmarks',
      lead:
        'Measured serially across isolated OS processes (veilink master + 2–4 veilink node processes) with byte-verifying C load generators on a 24-vCPU Linux x86_64 host. All 33 baseline topologies and 8 lossy WAN suites passed with 0 byte errors.',
      sections: [
        {
          id: 'testbed-baseline',
          title: 'Testbed & Direct Loopback Baseline',
          level: 2,
          blocks: [
            {
              type: 'list',
              ordered: false,
              items: [
                '<strong>Host & Binary</strong>: <code>Linux 7.0.0-48-generic</code>, 24 vCPU Intel Xeon E5-2678 v3, static <code>x86_64-unknown-linux-musl</code> <code>--release --locked</code> LTO binary.',
                '<strong>Raw Direct TCP / UDP Baseline</strong>: 1-stream TCP <code>4,573.9 Mbps</code> · 8-stream TCP <code>36,691.0 Mbps</code> · <code>64B</code> RTT <code>p50 64.1 µs</code> · lossless UDP <code>713.2 Mbps</code>.'
              ]
            }
          ]
        },
        {
          id: 'throughput-matrix',
          title: '1. 1-Hop & Multi-Hop Throughput, Latency & Resident Memory',
          level: 2,
          blocks: [
            {
              type: 'table',
              headers: [
                'Topology',
                'Protocol Stack(s)',
                'Peers',
                'TCP 1-Stream',
                'TCP 8-Stream',
                '8-Stream / Core',
                '64B RTT p50',
                'Lossless UDP',
                'Cluster RSS'
              ],
              rows: [
                ['<strong>1-Hop Forward</strong>', '<code>VLESS + REALITY (raw)</code>', '2', '<strong>2.37 Gbps</strong>', '<strong>13.83 Gbps</strong>', '1.14 Gbps/core', '246.1 µs', '192.5 Mbps (<code>XUDP</code>)', '25.0 MiB'],
                ['<strong>1-Hop Reverse</strong>', '<code>VLESS + REALITY (raw)</code>', '2', '<strong>2.28 Gbps</strong>', '<strong>13.52 Gbps</strong>', '1.13 Gbps/core', '225.1 µs', '579.7 Mbps (<code>XUDP</code>)', '25.4 MiB'],
                ['<strong>1-Hop Forward 0-RTT</strong>', '<code>VLESS + TLS 1.3 + Vision</code>', '2', '<strong>2.50 Gbps</strong>', '<strong>14.19 Gbps</strong>', '<strong>1.20 Gbps/core</strong>', '<strong>214.3 µs</strong>', '—', '25.3 MiB'],
                ['<strong>1-Hop Forward PQ</strong>', '<code>VLESS PQ-Enc (mlkem768 xorpub)</code>', '2', '<strong>2.48 Gbps</strong>', '<strong>14.45 Gbps</strong>', '1.17 Gbps/core', '224.9 µs', '—', '25.5 MiB'],
                ['<strong>1-Hop Forward / Rev</strong>', '<code>XHTTP (H2 + REALITY stream-one)</code>', '2', '0.87–1.09 Gbps', '<strong>2.82–3.61 Gbps</strong>', '400–478 Mbps/core', '237.6 µs', '—', '38.4 MiB'],
                ['<strong>1-Hop Forward QUIC</strong>', '<code>Hysteria2 (Chrome 158 + Brutal 1G)</code>', '2', '773.8 Mbps', '<strong>1.00 Gbps</strong>', '273.9 Mbps/core', '295.3 µs', '<strong>199.7 Mbps</strong> (<code>Dgram</code>)', '30.1 MiB'],
                ['<strong>1-Hop Forward FEC</strong>', '<code>Tsubasa v2 (quic, GF256 FEC=on)</code>', '2', '411.3 Mbps', '358.8 Mbps', '60.1 Mbps/core', '279.7 µs', '<strong>233.2 Mbps</strong> (<code>Dgram</code>)', '26.1 MiB*'],
                ['<strong>2-Hop Chain Forward</strong>', '<code>A ──REALITY──&gt; B ──REALITY──&gt; C</code>', '3', '<strong>1.91 Gbps</strong>', '<strong>9.32 Gbps</strong>', '663.1 Mbps/core', '312.3 µs', '150.4 Mbps (<code>XUDP</code>)', '38.7 MiB'],
                ['<strong>2-Hop Chain PQ</strong>', '<code>A ──PQ-Enc──&gt; B ──PQ-Enc──&gt; C</code>', '3', '<strong>1.93 Gbps</strong>', '<strong>9.84 Gbps</strong>', '698.9 Mbps/core', '317.6 µs', '—', '39.2 MiB'],
                ['<strong>2-Hop Mixed Chain</strong>', '<code>A ──REALITY──&gt; B ──Hysteria2──&gt; C</code>', '3', '696.5 Mbps', '756.6 Mbps', '185.0 Mbps/core', '356.1 µs', '<strong>161.0 Mbps</strong> (<code>Mixed</code>)', '42.4 MiB'],
                ['<strong>Dual-NAT Bridge</strong>', '<code>A ──REALITY──&gt; B &lt;──REALITY── C</code>', '3', '652.2 Mbps', '<strong>4.14 Gbps</strong>', '410.7 Mbps/core', '318.5 µs', '184.5 Mbps (<code>XUDP</code>)', '44.1 MiB'],
                ['<strong>3-Hop 4-Peer Mixed</strong>', '<code>A ──REALITY──&gt; B ──Hy2──&gt; C &lt;──Tsubasa── D</code>', '<strong>4</strong>', '<strong>388.9 Mbps</strong>', '<strong>345.4 Mbps</strong>', '46.7 Mbps/core', '485.3 µs', '<strong>153.7 Mbps</strong> (<code>3-Hop</code>)', '<strong>58.4 MiB</strong>']
              ]
            },
            {
              type: 'callout',
              tone: 'info',
              title: '* Tsubasa v2 Argon2id KDF Peak vs. Steady-State RSS',
              html:
                'During initial key derivation, <code>Tsubasa v2</code> allocates a one-time <code>64 MiB</code> hardened <code>Argon2id</code> buffer per peer and immediately releases it afterward; steady-state resident memory across both peers totals <code>26.1 MiB</code> (~<code>13 MiB</code>/peer).'
            }
          ]
        },
        {
          id: 'lossy-wan-benchmarks',
          title: '2. Impaired WAN Benchmarks (tc netem 30ms RTT + 5% Bidirectional Loss)',
          level: 2,
          blocks: [
            {
              type: 'table',
              headers: ['Topology & Protocol', 'Compound Path Loss', '1-Stream TCP Goodput', '20 Mbps Real-Time UDP Delivered', 'Residual End-to-End UDP Loss'],
              rows: [
                ['1-Hop Forward <code>Hysteria2 (TunnelBbr)</code>', '<code>9.75%</code>', '<strong>183.1 Mbps</strong>', '17.53 Mbps', '<code>12.46%</code>'],
                ['1-Hop Reverse <code>Hysteria2 (TunnelBbr)</code>', '<code>9.75%</code>', '<strong>176.8 Mbps</strong>', '18.05 Mbps', '<code>9.85%</code>'],
                ['1-Hop Forward <code>Tsubasa v2 (quic, GF256 FEC=on)</code>', '<code>9.75%</code>', '<strong>159.8 Mbps</strong>', '<strong>19.66 Mbps</strong>', '<strong><code>1.84%</code> (&gt;80% loss recovered)</strong>'],
                ['2-Hop Chain <code>Hysteria2 -&gt; Hysteria2</code>', '<code>18.55%</code>', '<strong>97.4 Mbps</strong>', '16.18 Mbps', '<code>19.20%</code>'],
                ['2-Hop Chain <code>Tsubasa -&gt; Tsubasa (FEC=on)</code>', '<code>18.55%</code>', '<strong>113.1 Mbps</strong>', '<strong>19.27 Mbps</strong>', '<strong><code>3.76%</code> (5x reduction via per-hop FEC)</strong>'],
                ['Dual-NAT Bridge <code>Hysteria2 -&gt; B &lt;- Tsubasa (FEC=on)</code>', '<code>18.55%</code>', '<strong>99.0 Mbps</strong>', '<strong>17.73 Mbps</strong>', '<code>11.47%</code>']
              ]
            }
          ]
        }
      ]
    },

    operations: {
      id: 'operations',
      navTitle: 'Operations, Upgrades & Build',
      breadcrumb: 'Operations & Engineering / Operations & Upgrades',
      title: 'Operations, Rolling Upgrades, Troubleshooting & Build',
      lead:
        'Exact health signal semantics, live token-bucket bandwidth limiting, offline atomic backup/restore, zero-downtime rolling upgrades from v0.8.x to v0.9.1, layered troubleshooting, and building from source.',
      sections: [
        {
          id: 'status-and-ratelimit',
          title: '1. Health Signal Semantics & Live Bandwidth Limiting',
          level: 2,
          blocks: [
            {
              type: 'table',
              headers: ['Observed Signal', 'What It Guarantees', 'What It Does NOT Guarantee'],
              rows: [
                ['Master <code>/healthz</code> returns <code>200</code>', 'Master process and SQLite store are responsive', 'Data-plane tunnels or remote target apps are reachable'],
                ['Peer container Docker <code>healthy</code>', '<code>veilink node</code> PID 1 is alive inside container', 'Control-plane auth succeeded or latest snapshot applied'],
                ['Config status "Synced"', 'Peer confirmed <code>applied == desired</code> revision', 'Destination application port itself is healthy'],
                ['Route link "Connected"', 'Peer-to-peer tunnel handshake / session pool is ready', 'End-to-end L7 application probe has been performed']
              ]
            },
            {
              type: 'list',
              ordered: false,
              items: [
                '<strong>Live Route Bandwidth Limiting</strong>: Set "Bandwidth Limit (Mbps)" to <code>0</code> (unlimited) or <code>0.001–100000</code> (API <code>bandwidth_limit</code> accepts <code>1Kbps–100Gbps</code>). Shared across all concurrent streams/pools of that route, hot-updated without dropping active connections, counting inner application payload bytes only.',
                '<strong>TCP Keepalive</strong>: Application TCP sockets enable OS keepalive (<code>60s</code> idle, <code>60s</code> interval, <code>3</code> retries) with a <code>15s</code> handshake and stalled-write guard.'
              ]
            }
          ]
        },
        {
          id: 'backup-and-restore',
          title: '2. Offline Atomic Backup & Isolated Restore',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                'Use <a href="https://github.com/aurorax-neo/veilink/blob/main/tools/backup-master.sh" target="_blank" rel="noopener noreferrer">tools/backup-master.sh</a> (requires Python 3 on host). <strong>Always stop the container before backing up</strong>; keep <code>veilink.db</code>, <code>veilink.key</code>, and built-in <code>state/</code> together as an atomic set:'
            },
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · Offline backup for Master and standalone peers',
              code: `# Backup Master
docker stop veilink-master
mkdir -p /opt/docker/veilink-master/backups
tools/backup-master.sh backup master \\
  /opt/docker/veilink-master/data \\
  /opt/docker/veilink-master/backups/$(date +%Y%m%d-%H%M%S)
docker start veilink-master

# Backup standalone peer
docker stop veilink-node
mkdir -p /opt/docker/veilink-node/backups
tools/backup-master.sh backup node \\
  /opt/docker/veilink-node/data \\
  /opt/docker/veilink-node/backups/$(date +%Y%m%d-%H%M%S)
docker start veilink-node`
            },
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · Verify SHA-256 manifest and restore into a clean directory',
              code: `tools/backup-master.sh restore master \\
  /opt/docker/veilink-master/backups/20261231-010000 \\
  /opt/docker/veilink-master/recovery-data`
            }
          ]
        },
        {
          id: 'rolling-upgrade',
          title: '3. Zero-Downtime Rolling Upgrade from v0.8.x to v0.9.1',
          level: 2,
          blocks: [
            {
              type: 'callout',
              tone: 'good',
              title: 'Upgrade Master First, Then Roll Peers One by One',
              html:
                'After upgrading Master to <code>v0.9.1</code>, un-upgraded <code>v0.8.x</code> <code>server</code> / <code>client</code> nodes automatically receive backward-compatible <code>v0.8</code> projected snapshots so existing reverse routes stay online without interruption.'
            },
            {
              type: 'list',
              ordered: false,
              items: [
                '<strong>Automatic Peer Promotion</strong>: Replacing a node’s image with <code>v0.9.1</code>—even while keeping existing <code>veilink server</code> or <code>veilink client</code> scripts unchanged—automatically promotes it to <code>peer_capable</code> upon reconnect, unlocking forward transit, multi-hop chains, dual-NAT bridging, and live host telemetry.',
                '<strong>Historical Upgrades</strong>: From <code>v0.7.x</code> to <code>v0.8.0+</code>, upgrade both ends of <code>Hysteria2</code> links together (HMAC-SHA256 bound <code>/auth</code>). From <code>v0.4.23</code> or earlier, claim the sole admin account via <code>veilink admin show-install-secret</code>. From legacy Go <code>v0.4.13</code>, upgrade Master and peers together and remove obsolete Nginx <code>grpc_pass</code> stanzas.'
              ]
            }
          ]
        },
        {
          id: 'troubleshooting',
          title: '4. Layered Troubleshooting Checklist',
          level: 2,
          blocks: [
            {
              type: 'p',
              html:
                'Diagnose strictly in layer order: <strong>Container Alive → Control Plane Reachable → Snapshot Revision Synced → Target App Reachable</strong>:'
            },
            {
              type: 'table',
              headers: ['Symptom', 'Root Cause & Resolution'],
              rows: [
                ['Container exits immediately after start', 'Run <code>docker logs</code>; ensure the role subcommand (<code>master</code> / <code>node</code>) precedes all <code>-flags</code> and check for host port conflicts'],
                ['Cannot reach <code>:2545</code> remotely', 'Master binds <code>127.0.0.1:2545</code> by default; configure <a href="#/production">Nginx HTTPS</a> or adjust <code>-listen-addr</code>'],
                ['Live UI status stalls or peers reconnect repeatedly', 'Verify Nginx includes <code>proxy_buffering off;</code>, <code>proxy_http_version 1.1;</code>, and <code>proxy_read_timeout 60s;</code>'],
                ['Login succeeds but saving returns <code>401 / 403</code>', 'Cookie writes enforce CSRF origin checks; ensure Nginx forwards <code>Host $host:$server_port</code> and <code>X-Forwarded-Proto $scheme</code>'],
                ['Route warns <code>upgrade_required</code>', 'A <code>v0.9</code> forward or multi-hop route includes a peer still running a <code>v0.8.x</code> binary; upgrade that peer image'],
                ['Route shows "Synced / Connected" but traffic fails', '1) Check firewall/security-group rules on the entry listen port (TCP/UDP); 2) In Docker Bridge mode, do not use <code>127.0.0.1</code> for host/LAN targets; 3) Verify TCP vs. UDP protocol match']
              ]
            }
          ]
        },
        {
          id: 'build-from-source',
          title: '5. Repository Layout & Building from Source',
          level: 2,
          blocks: [
            {
              type: 'p',
              html: 'Requires <strong>Rust Stable <code>&gt;= 1.88</code></strong> and <strong>Node.js <code>22+</code></strong>:'
            },
            {
              type: 'code',
              lang: 'sh',
              label: 'Shell · Full frontend + pure-Rust backend build & verification',
              code: `# 1. Frontend unit tests, typecheck, production bundle & embed sync
(
  cd frontend &&
  npm ci &&
  npm test &&
  npm run build
)
rm -rf backend/internal/webui/dist/*
cp -R frontend/dist/. backend/internal/webui/dist/

# 2. Backend strict Clippy lint, unit/integration tests & locked release binary
(
  cd backend &&
  cargo clippy --locked --all-targets -- -D warnings &&
  cargo test --locked &&
  cargo build --release --locked
)

# 3. Optional: build unified Docker image locally
docker build -f docker/Dockerfile -t veilink:local .

# 4. Whitespace & patch hygiene
git diff --check`
            },
            {
              type: 'p',
              html:
                '<strong>License & Attribution</strong>: Veilink original code and docs are licensed under <a href="https://github.com/aurorax-neo/veilink/blob/main/LICENSE" target="_blank" rel="noopener noreferrer">PolyForm-Noncommercial-1.0.0</a>. Redistributions must preserve the license text and all <code>Required Notice:</code> entries in <a href="https://github.com/aurorax-neo/veilink/blob/main/NOTICE" target="_blank" rel="noopener noreferrer">NOTICE</a>. See <a href="https://github.com/aurorax-neo/veilink/blob/main/THIRD_PARTY_NOTICES.md" target="_blank" rel="noopener noreferrer">THIRD_PARTY_NOTICES.md</a> for third-party dependency audits and upstream <code>AFK-in-RL/tsubasa</code> attribution.'
            }
          ]
        }
      ]
    }
  }
};
