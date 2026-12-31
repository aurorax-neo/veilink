import { CONTENT_ZH } from './content-zh.js';
import { CONTENT_EN } from './content-en.js';

const ORDERED_ROUTES = [
  'overview',
  'quickstart',
  'architecture',
  'production',
  'nodes',
  'protocols',
  'cli',
  'benchmarks',
  'operations'
];

const state = {
  lang: readInitialLang(),
  theme: readInitialTheme(),
  routeId: 'overview',
  sectionId: null,
  sandboxMode: 'forward',
  sidebarCollapsed: false,
  mobileMenuOpen: false,
  searchOpen: false,
  searchQuery: '',
  searchActiveIdx: 0,
  searchResults: [],
  lastFocusBeforeModal: null,
  tocObserver: null,
  codeStore: new Map()
};

function readInitialLang() {
  try {
    const saved = localStorage.getItem('veilink_docs_lang');
    if (saved === 'en' || saved === 'zh') return saved;
  } catch (_) {}
  return 'zh';
}

function readInitialTheme() {
  try {
    const saved = localStorage.getItem('veilink_docs_theme');
    if (saved === 'dark' || saved === 'light') return saved;
  } catch (_) {}
  return document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
}

function getDict() {
  return state.lang === 'en' ? CONTENT_EN : CONTENT_ZH;
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function stripHtml(html) {
  return String(html)
    .replace(/<[^>]+>/g, ' ')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/\s+/g, ' ')
    .trim();
}

/* ==========================================================================
   Hash Routing (#/<chapterId> or #/<chapterId>--<sectionId>)
   ========================================================================== */

function parseHash() {
  const raw = (window.location.hash || '').replace(/^#\/?/, '').trim();
  if (!raw) return { routeId: 'overview', sectionId: null };
  const [candidateRoute, candidateSection] = raw.split('--');
  const dict = getDict();
  if (candidateRoute === 'overview') {
    return { routeId: 'overview', sectionId: candidateSection || null };
  }
  if (dict.chapters[candidateRoute]) {
    return { routeId: candidateRoute, sectionId: candidateSection || null };
  }
  return { routeId: 'overview', sectionId: null };
}

function applyRouteFromHash(scrollBehavior = 'auto') {
  const { routeId, sectionId } = parseHash();
  const routeChanged = routeId !== state.routeId;
  state.routeId = routeId;
  state.sectionId = sectionId;

  closeMobileMenu();

  if (routeChanged || !document.getElementById('main-content').children.length) {
    renderAll();
  } else {
    updateActiveNavLinks();
  }

  if (sectionId) {
    requestAnimationFrame(() => {
      const target = document.getElementById(sectionId);
      if (target) {
        target.scrollIntoView({ behavior: scrollBehavior, block: 'start' });
      }
    });
  } else if (routeChanged) {
    window.scrollTo({ top: 0, behavior: 'auto' });
  }
}

/* ==========================================================================
   Theme & Language Management
   ========================================================================== */

function setTheme(nextTheme) {
  state.theme = nextTheme === 'dark' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', state.theme);
  document.documentElement.style.colorScheme = state.theme;
  const meta = document.getElementById('meta-theme-color');
  if (meta) {
    meta.setAttribute('content', state.theme === 'dark' ? '#0B0E13' : '#F6F5F0');
  }
  try {
    localStorage.setItem('veilink_docs_theme', state.theme);
  } catch (_) {}
  syncThemeButtons();
}

function syncThemeButtons() {
  document.querySelectorAll('.theme-pill-btn').forEach((btn) => {
    const isMatch = btn.getAttribute('data-set-theme') === state.theme;
    btn.classList.toggle('is-active', isMatch);
    btn.setAttribute('aria-pressed', String(isMatch));
  });
}

function setLang(nextLang) {
  state.lang = nextLang === 'en' ? 'en' : 'zh';
  const dict = getDict();
  document.documentElement.lang = dict.lang;
  try {
    localStorage.setItem('veilink_docs_lang', state.lang);
  } catch (_) {}
  renderAll();
  if (state.searchOpen) {
    runSearch(state.searchQuery);
  }
}

/* ==========================================================================
   Shell Chrome & Left Navigation Rendering
   ========================================================================== */

function syncStaticChrome() {
  const dict = getDict();
  const ui = dict.ui;

  document.title =
    state.routeId === 'overview'
      ? dict.metaTitle
      : `${dict.chapters[state.routeId]?.title || 'Veilink'} — Veilink`;

  const setText = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  };

  setText('mobile-brand-sub', ui.mobileSub);
  setText('sidebar-doc-label', ui.docVersionLabel);
  setText('sidebar-search-placeholder', ui.searchPlaceholder);
  setText('callout-card-title', ui.calloutTitle);
  setText('callout-card-sub', ui.calloutSub);
  setText('toc-header', ui.tocHeader);
  setText('search-close-btn', ui.searchClose);

  const searchInput = document.getElementById('search-modal-input');
  if (searchInput) searchInput.setAttribute('placeholder', ui.searchModalPlaceholder);

  const collapseBtn = document.getElementById('sidebar-collapse-btn');
  if (collapseBtn) {
    collapseBtn.setAttribute('aria-label', ui.collapseSidebar);
    collapseBtn.setAttribute('title', ui.collapseSidebar);
  }
  const expandBtn = document.getElementById('sidebar-expand-btn');
  if (expandBtn) {
    expandBtn.setAttribute('aria-label', ui.expandSidebar);
    expandBtn.setAttribute('title', ui.expandSidebar);
  }

  const langSelect = document.getElementById('lang-select');
  if (langSelect && langSelect.value !== state.lang) {
    langSelect.value = state.lang;
  }

  syncThemeButtons();
}

function renderSidebarNav() {
  const dict = getDict();
  const container = document.getElementById('sidebar-nav-container');
  if (!container) return;

  const extHtml = `
    <div class="sidebar-ext-links">
      ${dict.ui.externalLinks
        .map(
          (item) => `
        <a href="${escapeHtml(item.href)}" target="_blank" rel="noopener noreferrer" class="sidebar-link">
          <span class="sidebar-link-start">${escapeHtml(item.label)}</span>
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M7 17L17 7"></path>
            <polyline points="8 7 17 7 17 16"></polyline>
          </svg>
        </a>`
        )
        .join('')}
    </div>
  `;

  const groupsHtml = dict.navGroups
    .map((group) => {
      const links = group.items
        .map((id) => {
          const navTitle =
            id === 'overview' ? dict.overview.navTitle : dict.chapters[id]?.navTitle || id;
          const isActive = state.routeId === id;
          return `
            <a href="#/${escapeHtml(id)}" class="sidebar-link${isActive ? ' is-active' : ''}" data-route-link="${escapeHtml(id)}">
              <span class="sidebar-link-start">${escapeHtml(navTitle)}</span>
            </a>
          `;
        })
        .join('');
      return `
        <div class="nav-group">
          <div class="nav-group-label">${escapeHtml(group.label)}</div>
          <div class="nav-group-list">${links}</div>
        </div>
      `;
    })
    .join('');

  container.innerHTML = extHtml + groupsHtml;
}

function updateActiveNavLinks() {
  document.querySelectorAll('[data-route-link]').forEach((link) => {
    const isMatch = link.getAttribute('data-route-link') === state.routeId;
    link.classList.toggle('is-active', isMatch);
    if (isMatch) {
      link.setAttribute('aria-current', 'page');
    } else {
      link.removeAttribute('aria-current');
    }
  });
}

/* ==========================================================================
   Overview Portal + Interactive 4-Topology Peer SVG Sandbox
   ========================================================================== */

function buildSandboxSvg(mode) {
  const nodeMap = new Map(mode.nodes.map((n) => [n.id, n]));
  const nodeH = 48;

  const defs = `
    <defs>
      <marker id="arrow-dial" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
        <path d="M1 1.5 L8.5 5 L1 8.5 Z" fill="#F59E0B" />
      </marker>
      <marker id="arrow-flow" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
        <path d="M1 1.5 L8.5 5 L1 8.5 Z" fill="#38DBE8" />
      </marker>
    </defs>
  `;

  // Subtle background grid inside stage SVG
  const bgGrid = `
    <g stroke="rgba(255,255,255,0.035)" stroke-width="1">
      <line x1="0" y1="53" x2="604" y2="53" />
      <line x1="0" y1="106" x2="604" y2="106" />
      <line x1="0" y1="159" x2="604" y2="159" />
      <line x1="151" y1="0" x2="151" y2="212" />
      <line x1="302" y1="0" x2="302" y2="212" />
      <line x1="453" y1="0" x2="453" y2="212" />
    </g>
  `;

  // Solid dial arcs (tunnel initiation direction)
  const dialPaths = mode.dials
    .map((dial) => {
      const from = nodeMap.get(dial.from);
      const to = nodeMap.get(dial.to);
      if (!from || !to) return '';

      if (mode.kind === 'dualnat') {
        const goingRight = to.x >= from.x;
        const sx = from.x + (goingRight ? 20 : -20);
        const sy = from.y - nodeH / 2 - 2;
        const tx = to.x + (goingRight ? -from.w * 0.28 : from.w * 0.28);
        const ty = to.y + nodeH / 2 + 3;
        const cx = (sx + tx) / 2 + (goingRight ? -26 : 26);
        const cy = (sy + ty) / 2 - 22;
        const lx = (sx + tx) / 2 + (goingRight ? -38 : 38);
        const ly = (sy + ty) / 2 - 14;
        return `
          <g>
            <path d="M ${sx} ${sy} Q ${cx} ${cy} ${tx} ${ty}" fill="none" stroke="#F59E0B" stroke-width="1.9" marker-end="url(#arrow-dial)" />
            <rect x="${lx - 48}" y="${ly - 10}" width="96" height="19" rx="5" fill="#181F2C" stroke="rgba(245,158,11,0.45)" stroke-width="1" />
            <text x="${lx}" y="${ly + 3}" text-anchor="middle" fill="#FCD34D" font-family="JetBrains Mono, monospace" font-size="10">${escapeHtml(dial.label)}</text>
          </g>
        `;
      }

      // Horizontal peers: arch above the row so dial direction never collides with traffic flow
      const sy = from.y - nodeH / 2 - 2;
      const ty = to.y - nodeH / 2 - 2;
      const sx = from.x + (to.x > from.x ? 16 : -16);
      const tx = to.x + (to.x > from.x ? -16 : 16);
      const midX = (sx + tx) / 2;
      const peakY = Math.min(sy, ty) - 42;
      const apexY = 0.25 * sy + 0.5 * peakY + 0.25 * ty;
      const labelW = Math.max(88, dial.label.length * 7.4 + 20);
      return `
        <g>
          <path d="M ${sx} ${sy} Q ${midX} ${peakY} ${tx} ${ty}" fill="none" stroke="#F59E0B" stroke-width="1.9" marker-end="url(#arrow-dial)" />
          <rect x="${midX - labelW / 2}" y="${apexY - 10}" width="${labelW}" height="19" rx="5" fill="#181F2C" stroke="rgba(245,158,11,0.45)" stroke-width="1" />
          <text x="${midX}" y="${apexY + 3}" text-anchor="middle" fill="#FCD34D" font-family="JetBrains Mono, monospace" font-size="10">${escapeHtml(dial.label)}</text>
        </g>
      `;
    })
    .join('');

  // Animated cyan dashed lines (application traffic direction)
  const flowPaths = mode.flows
    .map((flow) => {
      const from = nodeMap.get(flow.from);
      const to = nodeMap.get(flow.to);
      if (!from || !to) return '';

      if (mode.kind === 'dualnat') {
        const goingRight = to.x >= from.x;
        const sx = goingRight ? from.x + from.w / 2 + 2 : from.x - from.w / 2 - 2;
        const sy = from.y;
        const tx = to.y < from.y ? to.x - 16 : to.x - to.w / 2 - 4;
        const ty = to.y < from.y ? to.y + nodeH / 2 + 4 : to.y;

        if (from.id === 'a' && to.id === 'b') {
          return `<path d="M ${from.x + from.w / 2 - 6} ${from.y + 4} Q 226 142 ${to.x - 18} ${to.y + nodeH / 2 + 4}" fill="none" stroke="#38DBE8" stroke-width="2.2" class="topo-flow-line" marker-end="url(#arrow-flow)" />`;
        }
        if (from.id === 'b' && to.id === 'c') {
          return `<path d="M ${from.x + 18} ${from.y + nodeH / 2 + 4} Q 374 142 ${to.x - to.w / 2 + 4} ${to.y + 4}" fill="none" stroke="#38DBE8" stroke-width="2.2" class="topo-flow-line" marker-end="url(#arrow-flow)" />`;
        }
        return `<line x1="${sx}" y1="${sy}" x2="${tx}" y2="${ty}" stroke="#38DBE8" stroke-width="2.2" class="topo-flow-line" marker-end="url(#arrow-flow)" />`;
      }

      const goingRight = to.x >= from.x;
      const sx = goingRight ? from.x + from.w / 2 + 2 : from.x - from.w / 2 - 2;
      const tx = goingRight ? to.x - to.w / 2 - 5 : to.x + to.w / 2 + 5;
      const y = from.y + 6;
      return `<line x1="${sx}" y1="${y}" x2="${tx}" y2="${y}" stroke="#38DBE8" stroke-width="2.2" class="topo-flow-line" marker-end="url(#arrow-flow)" />`;
    })
    .join('');

  // Node cards
  const nodesSvg = mode.nodes
    .map((node) => {
      const rx = node.x - node.w / 2;
      const ry = node.y - nodeH / 2;
      const isAccent = node.role === 'peer-accent';
      const isPeer = node.role === 'peer' || isAccent;
      const fill = isAccent ? '#152530' : isPeer ? '#161D29' : '#121620';
      const stroke = isAccent
        ? 'rgba(56, 219, 232, 0.58)'
        : isPeer
          ? 'rgba(255, 255, 255, 0.20)'
          : 'rgba(255, 255, 255, 0.11)';
      const titleColor = isAccent ? '#7CEBF5' : '#F1F5F9';
      return `
        <g>
          <rect x="${rx}" y="${ry}" width="${node.w}" height="${nodeH}" rx="9" fill="${fill}" stroke="${stroke}" stroke-width="1.3" />
          <text x="${node.x}" y="${node.y - 4}" text-anchor="middle" fill="${titleColor}" font-family="-apple-system, BlinkMacSystemFont, sans-serif" font-size="12" font-weight="600">${escapeHtml(node.label)}</text>
          <text x="${node.x}" y="${node.y + 13}" text-anchor="middle" fill="#93A1B5" font-family="JetBrains Mono, monospace" font-size="9.7">${escapeHtml(node.sub)}</text>
        </g>
      `;
    })
    .join('');

  const legendLabelDial = state.lang === 'en' ? 'Tunnel Dial (Outbound)' : '底层隧道主动拨号';
  const legendLabelFlow = state.lang === 'en' ? 'Application Traffic Flow' : '上层业务流量走向';

  const legendSvg = `
    <g transform="translate(16, 196)">
      <line x1="0" y1="-4" x2="18" y2="-4" stroke="#F59E0B" stroke-width="2" />
      <text x="24" y="0" fill="#9AA7B8" font-family="JetBrains Mono, monospace" font-size="10">${escapeHtml(legendLabelDial)}</text>
      <line x1="188" y1="-4" x2="210" y2="-4" stroke="#38DBE8" stroke-width="2.2" stroke-dasharray="4 4" />
      <text x="216" y="0" fill="#9AA7B8" font-family="JetBrains Mono, monospace" font-size="10">${escapeHtml(legendLabelFlow)}</text>
    </g>
  `;

  return `
    <svg class="stage-svg" viewBox="0 0 604 212" role="img" aria-label="${escapeHtml(mode.tab)}">
      ${defs}
      ${bgGrid}
      ${dialPaths}
      ${flowPaths}
      ${nodesSvg}
      ${legendSvg}
    </svg>
  `;
}

function renderSandboxCard(sandbox) {
  const activeMode =
    sandbox.modes.find((m) => m.id === state.sandboxMode) || sandbox.modes[0];

  const tabsHtml = sandbox.modes
    .map(
      (m) => `
      <button
        type="button"
        class="stage-tab${m.id === activeMode.id ? ' is-active' : ''}"
        data-sandbox-mode="${escapeHtml(m.id)}"
        aria-pressed="${String(m.id === activeMode.id)}"
      >
        ${escapeHtml(m.tab)}
      </button>
    `
    )
    .join('');

  const badgesHtml = activeMode.badges
    .map(
      (b, idx) =>
        `<span class="stage-badge${idx === 0 ? ' is-teal' : ''}">${escapeHtml(b)}</span>`
    )
    .join('');

  return `
    <div class="stage-card" id="topology-sandbox-card">
      <div class="stage-topbar">
        <span class="stage-dots" aria-hidden="true"><i></i><i></i><i></i></span>
        <span>${escapeHtml(sandbox.windowTitle)}</span>
      </div>
      <div class="stage-tabs" role="tablist">
        ${tabsHtml}
      </div>
      <div class="stage-canvas-wrap" id="sandbox-canvas-wrap">
        ${buildSandboxSvg(activeMode)}
      </div>
      <div class="stage-meta" id="sandbox-meta-wrap">
        <p class="stage-desc">${escapeHtml(activeMode.desc)}</p>
        <div class="stage-badges">${badgesHtml}</div>
      </div>
    </div>
  `;
}

function updateSandboxModeInPlace(nextModeId) {
  const dict = getDict();
  const sandbox = dict.overview.sandbox;
  const activeMode = sandbox.modes.find((m) => m.id === nextModeId);
  if (!activeMode) return;
  state.sandboxMode = activeMode.id;

  document.querySelectorAll('[data-sandbox-mode]').forEach((btn) => {
    const isMatch = btn.getAttribute('data-sandbox-mode') === activeMode.id;
    btn.classList.toggle('is-active', isMatch);
    btn.setAttribute('aria-pressed', String(isMatch));
  });

  const canvasWrap = document.getElementById('sandbox-canvas-wrap');
  if (canvasWrap) canvasWrap.innerHTML = buildSandboxSvg(activeMode);

  const metaWrap = document.getElementById('sandbox-meta-wrap');
  if (metaWrap) {
    const badgesHtml = activeMode.badges
      .map(
        (b, idx) =>
          `<span class="stage-badge${idx === 0 ? ' is-teal' : ''}">${escapeHtml(b)}</span>`
      )
      .join('');
    metaWrap.innerHTML = `
      <p class="stage-desc">${escapeHtml(activeMode.desc)}</p>
      <div class="stage-badges">${badgesHtml}</div>
    `;
  }
}

function renderTableBlock(table) {
  const headersHtml = table.headers.map((h) => `<th>${h}</th>`).join('');
  const rowsHtml = table.rows
    .map((row) => `<tr>${row.map((cell) => `<td>${cell}</td>`).join('')}</tr>`)
    .join('');
  return `
    <div class="table-wrap">
      <table class="doc-table">
        <thead><tr>${headersHtml}</tr></thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    </div>
  `;
}

function renderDocFooter() {
  const ui = getDict().ui;
  const links = ui.footerLinks
    .map((item) => {
      const external = item.href.startsWith('http');
      return `<a href="${escapeHtml(item.href)}"${external ? ' target="_blank" rel="noopener noreferrer"' : ''}>${escapeHtml(item.label)}</a>`;
    })
    .join(' · ');
  return `
    <footer class="doc-footer">
      <span>${escapeHtml(ui.footerLeft)}</span>
      <span>${links}</span>
    </footer>
  `;
}

function renderOverviewPage() {
  const dict = getDict();
  const ov = dict.overview;

  const pillarsHtml = ov.pillars
    .map(
      (p) => `
      <div class="hero-pillar-row">
        <strong>${escapeHtml(p.title)}</strong>
        <span>${escapeHtml(p.desc)}</span>
      </div>
    `
    )
    .join('');

  const startCardsHtml = ov.startCards
    .map(
      (card) => `
      <a href="${escapeHtml(card.href)}" class="start-card">
        <div>
          <span class="start-card-kicker">${escapeHtml(card.kicker)}</span>
          <h3>${escapeHtml(card.title)}</h3>
          <p>${escapeHtml(card.desc)}</p>
        </div>
        <span class="start-card-foot">${escapeHtml(card.cta)}</span>
      </a>
    `
    )
    .join('');

  return `
    <div class="overview-container">
      <section class="hero-grid">
        <div class="hero-copy">
          <div class="hero-eyebrow">
            <span class="hero-eyebrow-dot" aria-hidden="true"></span>
            <span>${escapeHtml(ov.eyebrow)}</span>
          </div>
          <h1 class="hero-title">${ov.titleHtml}</h1>
          <p class="hero-lead">${escapeHtml(ov.lead)}</p>
          <div class="hero-cta-row">
            <a href="${escapeHtml(ov.primaryCta.target)}" class="btn-pill-primary">
              <span>${escapeHtml(ov.primaryCta.label)}</span>
            </a>
            <a href="${escapeHtml(ov.secondaryCta.target)}" class="btn-underline-secondary">
              <span>${escapeHtml(ov.secondaryCta.label)}</span>
            </a>
          </div>
          <div class="hero-pillars">
            ${pillarsHtml}
          </div>
        </div>
        <div class="hero-stage">
          ${renderSandboxCard(ov.sandbox)}
        </div>
      </section>

      <section class="overview-section">
        <div class="callout is-info">
          <span class="callout-title">${escapeHtml(ov.boundaryCallout.title)}</span>
          <p>${ov.boundaryCallout.html}</p>
        </div>
      </section>

      <section class="overview-section">
        <h2 class="section-heading">${escapeHtml(ov.startHeading)}</h2>
        <p class="section-sub">${escapeHtml(ov.startSub)}</p>
        <div class="start-grid">
          ${startCardsHtml}
        </div>
      </section>

      <section class="overview-section">
        <h2 class="section-heading">${escapeHtml(ov.compareHeading)}</h2>
        <p class="section-sub">${escapeHtml(ov.compareSub)}</p>
        ${renderTableBlock(ov.compareTable)}
      </section>

      ${renderDocFooter()}
    </div>
  `;
}

/* ==========================================================================
   Chapter Page Renderer + Right Scroll-Spy TOC
   ========================================================================== */

let codeSeq = 0;

function renderBlock(block, ui) {
  switch (block.type) {
    case 'p':
      return `<p>${block.html}</p>`;
    case 'callout':
      return `
        <div class="callout is-${escapeHtml(block.tone || 'info')}">
          <span class="callout-title">${escapeHtml(block.title)}</span>
          <p>${block.html}</p>
        </div>
      `;
    case 'list': {
      const tag = block.ordered ? 'ol' : 'ul';
      const items = block.items.map((item) => `<li>${item}</li>`).join('');
      return `<${tag}>${items}</${tag}>`;
    }
    case 'table':
      return renderTableBlock(block);
    case 'code': {
      const codeId = `code-snippet-${++codeSeq}`;
      state.codeStore.set(codeId, block.code);
      const label = block.label || block.lang || 'code';
      return `
        <div class="code-card">
          <div class="code-card-head">
            <span>${escapeHtml(label)}</span>
            <button type="button" class="copy-code-btn" data-copy-id="${codeId}">
              <span>${escapeHtml(ui.copyCode)}</span>
            </button>
          </div>
          <pre><code>${escapeHtml(block.code)}</code></pre>
        </div>
      `;
    }
    default:
      return '';
  }
}

function renderPager(currentId) {
  const dict = getDict();
  const idx = ORDERED_ROUTES.indexOf(currentId);
  const prevId = idx > 0 ? ORDERED_ROUTES[idx - 1] : null;
  const nextId = idx >= 0 && idx < ORDERED_ROUTES.length - 1 ? ORDERED_ROUTES[idx + 1] : null;

  const titleOf = (id) =>
    id === 'overview' ? dict.overview.navTitle : dict.chapters[id]?.navTitle || id;

  const prevHtml = prevId
    ? `
      <a href="#/${escapeHtml(prevId)}" class="pager-card">
        <span class="pager-label">${escapeHtml(dict.ui.prevChapter)}</span>
        <span class="pager-title">${escapeHtml(titleOf(prevId))}</span>
      </a>
    `
    : '<div></div>';

  const nextHtml = nextId
    ? `
      <a href="#/${escapeHtml(nextId)}" class="pager-card is-next">
        <span class="pager-label">${escapeHtml(dict.ui.nextChapter)}</span>
        <span class="pager-title">${escapeHtml(titleOf(nextId))}</span>
      </a>
    `
    : '<div></div>';

  return `<nav class="doc-pager" aria-label="Pagination">${prevHtml}${nextHtml}</nav>`;
}

function renderChapterPage(chapterId) {
  const dict = getDict();
  const chapter = dict.chapters[chapterId];
  if (!chapter) return renderOverviewPage();

  const sectionsHtml = chapter.sections
    .map((sec) => {
      const headingTag = sec.level === 3 ? 'h3' : 'h2';
      const blocksHtml = sec.blocks.map((b) => renderBlock(b, dict.ui)).join('');
      return `
        <section class="doc-section">
          <${headingTag} id="${escapeHtml(sec.id)}">${escapeHtml(sec.title)}</${headingTag}>
          ${blocksHtml}
        </section>
      `;
    })
    .join('');

  return `
    <article class="doc-article">
      <div class="doc-breadcrumb">${escapeHtml(chapter.breadcrumb)}</div>
      <h1 class="doc-title">${escapeHtml(chapter.title)}</h1>
      <p class="doc-lead">${escapeHtml(chapter.lead)}</p>
      <div class="doc-prose">
        ${sectionsHtml}
      </div>
      ${renderPager(chapter.id)}
      ${renderDocFooter()}
    </article>
  `;
}

function setupChapterToc(chapterId) {
  if (state.tocObserver) {
    state.tocObserver.disconnect();
    state.tocObserver = null;
  }

  const tocAside = document.getElementById('docs-toc');
  const tocList = document.getElementById('toc-list');
  if (!tocAside || !tocList) return;

  if (chapterId === 'overview') {
    tocAside.hidden = true;
    tocList.innerHTML = '';
    return;
  }

  const chapter = getDict().chapters[chapterId];
  if (!chapter || !chapter.sections?.length) {
    tocAside.hidden = true;
    tocList.innerHTML = '';
    return;
  }

  tocAside.hidden = false;
  tocList.innerHTML = chapter.sections
    .map(
      (sec) => `
      <a
        href="#/${escapeHtml(chapterId)}--${escapeHtml(sec.id)}"
        class="toc-link${sec.level === 3 ? ' is-sub' : ''}"
        data-toc-target="${escapeHtml(sec.id)}"
      >
        ${escapeHtml(sec.title)}
      </a>
    `
    )
    .join('');

  const headings = chapter.sections
    .map((sec) => document.getElementById(sec.id))
    .filter(Boolean);

  if (!headings.length) return;

  const setActiveToc = (activeId) => {
    tocList.querySelectorAll('.toc-link').forEach((link) => {
      link.classList.toggle('is-active', link.getAttribute('data-toc-target') === activeId);
    });
  };

  setActiveToc(state.sectionId || headings[0].id);

  state.tocObserver = new IntersectionObserver(
    (entries) => {
      const visible = entries
        .filter((e) => e.isIntersecting)
        .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
      if (visible.length > 0) {
        setActiveToc(visible[0].target.id);
      }
    },
    {
      rootMargin: '-18px 0px -72% 0px',
      threshold: [0, 1]
    }
  );

  headings.forEach((h) => state.tocObserver.observe(h));
}

function renderAll() {
  state.codeStore.clear();
  codeSeq = 0;

  syncStaticChrome();
  renderSidebarNav();

  const main = document.getElementById('main-content');
  if (!main) return;

  main.innerHTML =
    state.routeId === 'overview'
      ? renderOverviewPage()
      : renderChapterPage(state.routeId);

  setupChapterToc(state.routeId);
}

/* ==========================================================================
   Centered Full-Text Search Modal (⌘K / Ctrl+K)
   ========================================================================== */

function buildSearchCorpus() {
  const dict = getDict();
  const entries = [];

  // Overview entry
  const ov = dict.overview;
  entries.push({
    href: '#/overview',
    title: ov.navTitle,
    badge: 'Overview',
    text: [
      stripHtml(ov.titleHtml),
      ov.lead,
      ...ov.pillars.map((p) => `${p.title} ${p.desc}`),
      ...ov.sandbox.modes.map((m) => `${m.tab} ${m.desc} ${m.badges.join(' ')}`),
      stripHtml(ov.boundaryCallout.html)
    ].join(' ')
  });

  // Chapter & section entries
  Object.values(dict.chapters).forEach((ch) => {
    ch.sections.forEach((sec) => {
      const blockTexts = sec.blocks.map((b) => {
        if (b.type === 'p' || b.type === 'callout') {
          return `${b.title || ''} ${stripHtml(b.html)}`;
        }
        if (b.type === 'list') {
          return b.items.map(stripHtml).join(' ');
        }
        if (b.type === 'table') {
          return [
            ...b.headers.map(stripHtml),
            ...b.rows.flatMap((r) => r.map(stripHtml))
          ].join(' ');
        }
        if (b.type === 'code') {
          return `${b.label || ''} ${b.code}`;
        }
        return '';
      });

      entries.push({
        href: `#/${ch.id}--${sec.id}`,
        title: sec.title,
        badge: ch.navTitle,
        text: `${ch.title} ${ch.lead} ${sec.title} ${blockTexts.join(' ')}`
      });
    });
  });

  return entries;
}

function buildSnippet(text, query) {
  if (!query) return text.slice(0, 130);
  const lower = text.toLowerCase();
  const idx = lower.indexOf(query.toLowerCase());
  if (idx === -1) return text.slice(0, 130);
  const start = Math.max(0, idx - 36);
  const end = Math.min(text.length, idx + query.length + 88);
  const prefix = start > 0 ? '…' : '';
  const suffix = end < text.length ? '…' : '';
  return `${prefix}${text.slice(start, end)}${suffix}`;
}

function runSearch(query) {
  state.searchQuery = query;
  const clearBtn = document.getElementById('search-clear-btn');
  if (clearBtn) clearBtn.hidden = !query.trim();

  const corpus = buildSearchCorpus();
  const trimmed = query.trim().toLowerCase();

  let matched;
  if (!trimmed) {
    matched = corpus.slice(0, 9).map((item) => ({
      ...item,
      snippet: item.text.slice(0, 128)
    }));
  } else {
    const terms = trimmed.split(/\s+/).filter(Boolean);
    matched = corpus
      .map((item) => {
        const hayTitle = item.title.toLowerCase();
        const hayBadge = item.badge.toLowerCase();
        const hayText = item.text.toLowerCase();
        let score = 0;
        for (const t of terms) {
          const inTitle = hayTitle.includes(t);
          const inBadge = hayBadge.includes(t);
          const inBody = hayText.includes(t);
          if (!inTitle && !inBadge && !inBody) return null;
          if (inTitle) score += 10;
          if (inBadge) score += 4;
          if (inBody) score += 2;
        }
        return {
          ...item,
          score,
          snippet: buildSnippet(item.text, terms[0])
        };
      })
      .filter(Boolean)
      .sort((a, b) => b.score - a.score)
      .slice(0, 14);
  }

  state.searchResults = matched;
  state.searchActiveIdx = 0;
  renderSearchResults();
}

function renderSearchResults() {
  const container = document.getElementById('search-results');
  if (!container) return;

  if (!state.searchResults.length) {
    container.innerHTML = `<div class="search-empty">${escapeHtml(getDict().ui.searchEmpty)}</div>`;
    return;
  }

  container.innerHTML = state.searchResults
    .map(
      (item, idx) => `
      <button
        type="button"
        role="option"
        aria-selected="${String(idx === state.searchActiveIdx)}"
        class="search-item${idx === state.searchActiveIdx ? ' is-active' : ''}"
        data-search-idx="${idx}"
        data-search-href="${escapeHtml(item.href)}"
      >
        <span class="search-item-top">
          <span class="search-item-title">${escapeHtml(item.title)}</span>
          <span class="search-item-badge">${escapeHtml(item.badge)}</span>
        </span>
        <span class="search-item-snippet">${escapeHtml(item.snippet)}</span>
      </button>
    `
    )
    .join('');

  const activeEl = container.querySelector('.search-item.is-active');
  if (activeEl) {
    activeEl.scrollIntoView({ block: 'nearest' });
  }
}

function openSearchModal(triggerEl = document.activeElement) {
  state.lastFocusBeforeModal = triggerEl;
  state.searchOpen = true;
  const modal = document.getElementById('search-modal');
  const input = document.getElementById('search-modal-input');
  if (!modal || !input) return;
  modal.hidden = false;
  runSearch(input.value || '');
  requestAnimationFrame(() => input.focus());
}

function closeSearchModal() {
  if (!state.searchOpen) return;
  state.searchOpen = false;
  const modal = document.getElementById('search-modal');
  if (modal) modal.hidden = true;
  if (state.lastFocusBeforeModal && typeof state.lastFocusBeforeModal.focus === 'function') {
    state.lastFocusBeforeModal.focus();
  }
}

function navigateToSearchResult(idx) {
  const item = state.searchResults[idx];
  if (!item) return;
  closeSearchModal();
  if (window.location.hash === item.href) {
    applyRouteFromHash('smooth');
  } else {
    window.location.hash = item.href;
  }
}

/* ==========================================================================
   Sidebar Collapse & Mobile Menu Controls
   ========================================================================== */

function toggleDesktopSidebar(collapsed) {
  state.sidebarCollapsed = collapsed;
  const shell = document.getElementById('docs-shell');
  const expandFab = document.getElementById('sidebar-expand-btn');
  if (shell) shell.classList.toggle('is-sidebar-collapsed', collapsed);
  if (expandFab) expandFab.hidden = !collapsed;
}

function openMobileMenu() {
  state.mobileMenuOpen = true;
  const sidebar = document.getElementById('docs-sidebar');
  const backdrop = document.getElementById('mobile-backdrop');
  const btn = document.getElementById('mobile-menu-btn');
  if (sidebar) sidebar.classList.add('is-mobile-open');
  if (backdrop) backdrop.hidden = false;
  if (btn) btn.setAttribute('aria-expanded', 'true');
}

function closeMobileMenu() {
  state.mobileMenuOpen = false;
  const sidebar = document.getElementById('docs-sidebar');
  const backdrop = document.getElementById('mobile-backdrop');
  const btn = document.getElementById('mobile-menu-btn');
  if (sidebar) sidebar.classList.remove('is-mobile-open');
  if (backdrop) backdrop.hidden = true;
  if (btn) btn.setAttribute('aria-expanded', 'false');
}

/* ==========================================================================
   Clipboard Copy Helper
   ========================================================================== */

async function handleCopyButton(btn) {
  const id = btn.getAttribute('data-copy-id');
  const raw = state.codeStore.get(id);
  if (!raw) return;

  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(raw);
    } else {
      const ta = document.createElement('textarea');
      ta.value = raw;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    const ui = getDict().ui;
    const span = btn.querySelector('span');
    btn.classList.add('is-copied');
    if (span) span.textContent = ui.copiedCode;
    window.setTimeout(() => {
      btn.classList.remove('is-copied');
      if (span) span.textContent = getDict().ui.copyCode;
    }, 1600);
  } catch (_) {}
}

/* ==========================================================================
   Event Wiring & Bootstrap
   ========================================================================== */

function bindEvents() {
  window.addEventListener('hashchange', () => applyRouteFromHash('smooth'));

  // Delegated clicks inside main content (sandbox tabs & copy buttons)
  document.getElementById('main-content')?.addEventListener('click', (e) => {
    const sandboxBtn = e.target.closest('[data-sandbox-mode]');
    if (sandboxBtn) {
      updateSandboxModeInPlace(sandboxBtn.getAttribute('data-sandbox-mode'));
      return;
    }
    const copyBtn = e.target.closest('[data-copy-id]');
    if (copyBtn) {
      handleCopyButton(copyBtn);
    }
  });

  // Theme controls
  document.querySelectorAll('.theme-pill-btn').forEach((btn) => {
    btn.addEventListener('click', () => setTheme(btn.getAttribute('data-set-theme')));
  });
  document.getElementById('mobile-theme-btn')?.addEventListener('click', () => {
    setTheme(state.theme === 'dark' ? 'light' : 'dark');
  });

  // Language switch
  document.getElementById('lang-select')?.addEventListener('change', (e) => {
    setLang(e.target.value);
  });

  // Desktop sidebar collapse / expand
  document.getElementById('sidebar-collapse-btn')?.addEventListener('click', () => {
    toggleDesktopSidebar(true);
  });
  document.getElementById('sidebar-expand-btn')?.addEventListener('click', () => {
    toggleDesktopSidebar(false);
  });

  // Mobile navigation
  document.getElementById('mobile-menu-btn')?.addEventListener('click', () => {
    if (state.mobileMenuOpen) closeMobileMenu();
    else openMobileMenu();
  });
  document.getElementById('mobile-backdrop')?.addEventListener('click', closeMobileMenu);

  // Search modal triggers
  document.getElementById('sidebar-search-btn')?.addEventListener('click', (e) => {
    openSearchModal(e.currentTarget);
  });
  document.getElementById('mobile-search-btn')?.addEventListener('click', (e) => {
    openSearchModal(e.currentTarget);
  });
  document.getElementById('search-close-btn')?.addEventListener('click', closeSearchModal);
  document.getElementById('search-modal')?.addEventListener('click', (e) => {
    if (e.target.id === 'search-modal') closeSearchModal();
  });

  const searchInput = document.getElementById('search-modal-input');
  searchInput?.addEventListener('input', (e) => runSearch(e.target.value));

  document.getElementById('search-clear-btn')?.addEventListener('click', () => {
    if (!searchInput) return;
    searchInput.value = '';
    runSearch('');
    searchInput.focus();
  });

  document.getElementById('search-results')?.addEventListener('click', (e) => {
    const item = e.target.closest('[data-search-idx]');
    if (!item) return;
    navigateToSearchResult(Number(item.getAttribute('data-search-idx')));
  });

  // Global keyboard shortcuts & modal focus/navigation handling
  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (state.searchOpen) closeSearchModal();
      else openSearchModal();
      return;
    }

    if (state.searchOpen) {
      if (e.key === 'Escape') {
        e.preventDefault();
        if (searchInput && searchInput.value) {
          searchInput.value = '';
          runSearch('');
        } else {
          closeSearchModal();
        }
        return;
      }
      if (e.key === 'ArrowDown' && state.searchResults.length > 0) {
        e.preventDefault();
        state.searchActiveIdx = (state.searchActiveIdx + 1) % state.searchResults.length;
        renderSearchResults();
        return;
      }
      if (e.key === 'ArrowUp' && state.searchResults.length > 0) {
        e.preventDefault();
        state.searchActiveIdx =
          (state.searchActiveIdx - 1 + state.searchResults.length) % state.searchResults.length;
        renderSearchResults();
        return;
      }
      if (e.key === 'Enter' && state.searchResults.length > 0) {
        e.preventDefault();
        navigateToSearchResult(state.searchActiveIdx);
        return;
      }
      if (e.key === 'Tab') {
        const modal = document.getElementById('search-modal');
        if (!modal) return;
        const focusables = Array.from(
          modal.querySelectorAll('input, button:not([hidden]):not([disabled])')
        );
        if (!focusables.length) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
      return;
    }

    if (e.key === 'Escape' && state.mobileMenuOpen) {
      closeMobileMenu();
    }
  });
}

bindEvents();
applyRouteFromHash('auto');
