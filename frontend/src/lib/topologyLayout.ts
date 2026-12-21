export interface LayoutNodeInput {
  id: string
  name: string
  abnormal: boolean
}

export interface LayoutPairInput {
  key: string
  serverId: string
  clientId: string
  count: number
  enabled: number
  linked: number
  abnormal: boolean
}

export interface NodeCoord {
  id: string
  x: number
  y: number
  width: number
  height: number
  portX: number
  portY: number
  connected: boolean
}

export interface PlacedEdgeLayout {
  key: string
  serverId: string
  clientId: string
  x1: number
  y1: number
  x2: number
  y2: number
  path: string
  pillX: number
  pillY: number
  pillW: number
  pillH: number
  label: string
  abnormal: boolean
}

export interface TopologyLayoutResult {
  orderedServers: LayoutNodeInput[]
  orderedClients: LayoutNodeInput[]
  serverCoords: Map<string, NodeCoord>
  clientCoords: Map<string, NodeCoord>
  edges: PlacedEdgeLayout[]
  connectedServerCount: number
  connectedClientCount: number
  isolatedSectionY: number | null
  leftX: number
  rightX: number
  nodeWidth: number
  nodeHeight: number
  boundsWidth: number
  boundsHeight: number
}

export interface FitTransform {
  scale: number
  x: number
  y: number
}

function cubicPoint(
  p0x: number,
  p0y: number,
  p1x: number,
  p1y: number,
  p2x: number,
  p2y: number,
  p3x: number,
  p3y: number,
  t: number,
): { x: number; y: number } {
  const u = 1 - t
  const tt = t * t
  const uu = u * u
  const uuu = uu * u
  const ttt = tt * t
  return {
    x: uuu * p0x + 3 * uu * t * p1x + 3 * u * tt * p2x + ttt * p3x,
    y: uuu * p0y + 3 * uu * t * p1y + 3 * u * tt * p2y + ttt * p3y,
  }
}

export function countEdgeCrossings(
  serverOrder: string[],
  clientOrder: string[],
  pairs: LayoutPairInput[],
): number {
  const sIdx = new Map(serverOrder.map((id, i) => [id, i]))
  const cIdx = new Map(clientOrder.map((id, i) => [id, i]))
  const coords: Array<[number, number]> = []
  for (const p of pairs) {
    const si = sIdx.get(p.serverId)
    const ci = cIdx.get(p.clientId)
    if (si !== undefined && ci !== undefined) {
      coords.push([si, ci])
    }
  }
  let crossings = 0
  for (let i = 0; i < coords.length; i++) {
    for (let j = i + 1; j < coords.length; j++) {
      const [s1, c1] = coords[i]
      const [s2, c2] = coords[j]
      if ((s1 < s2 && c1 > c2) || (s1 > s2 && c1 < c2)) {
        crossings += 1
      }
    }
  }
  return crossings
}

function byNameTieBreak(a: LayoutNodeInput, b: LayoutNodeInput): number {
  return a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' }) || a.id.localeCompare(b.id)
}

function orderBipartiteBarycenter(
  connectedServers: LayoutNodeInput[],
  connectedClients: LayoutNodeInput[],
  pairs: LayoutPairInput[],
): { servers: LayoutNodeInput[]; clients: LayoutNodeInput[] } {
  if (connectedServers.length <= 1 && connectedClients.length <= 1) {
    return { servers: [...connectedServers], clients: [...connectedClients] }
  }

  const serverToClients = new Map<string, string[]>()
  const clientToServers = new Map<string, string[]>()
  for (const p of pairs) {
    if (!serverToClients.has(p.serverId)) serverToClients.set(p.serverId, [])
    serverToClients.get(p.serverId)!.push(p.clientId)
    if (!clientToServers.has(p.clientId)) clientToServers.set(p.clientId, [])
    clientToServers.get(p.clientId)!.push(p.serverId)
  }

  // Initial deterministic sort: abnormal / higher-degree anchors first, then name
  let sList = [...connectedServers].sort((a, b) => {
    const degDiff = (serverToClients.get(b.id)?.length || 0) - (serverToClients.get(a.id)?.length || 0)
    if (degDiff !== 0) return degDiff
    return Number(b.abnormal) - Number(a.abnormal) || byNameTieBreak(a, b)
  })
  let cList = [...connectedClients].sort(byNameTieBreak)

  let bestS = [...sList]
  let bestC = [...cList]
  let bestCrossings = countEdgeCrossings(
    bestS.map((s) => s.id),
    bestC.map((c) => c.id),
    pairs,
  )

  // 4 alternating barycenter sweeps (left->right then right->left)
  for (let sweep = 0; sweep < 4; sweep++) {
    const sPos = new Map(sList.map((s, idx) => [s.id, idx]))
    cList = [...cList].sort((a, b) => {
      const aNeighbors = clientToServers.get(a.id) || []
      const bNeighbors = clientToServers.get(b.id) || []
      const aAvg = aNeighbors.length
        ? aNeighbors.reduce((sum, id) => sum + (sPos.get(id) ?? 0), 0) / aNeighbors.length
        : Number.POSITIVE_INFINITY
      const bAvg = bNeighbors.length
        ? bNeighbors.reduce((sum, id) => sum + (sPos.get(id) ?? 0), 0) / bNeighbors.length
        : Number.POSITIVE_INFINITY
      if (Math.abs(aAvg - bAvg) > 1e-6) return aAvg - bAvg
      return byNameTieBreak(a, b)
    })

    const cPos = new Map(cList.map((c, idx) => [c.id, idx]))
    sList = [...sList].sort((a, b) => {
      const aNeighbors = serverToClients.get(a.id) || []
      const bNeighbors = serverToClients.get(b.id) || []
      const aAvg = aNeighbors.length
        ? aNeighbors.reduce((sum, id) => sum + (cPos.get(id) ?? 0), 0) / aNeighbors.length
        : Number.POSITIVE_INFINITY
      const bAvg = bNeighbors.length
        ? bNeighbors.reduce((sum, id) => sum + (cPos.get(id) ?? 0), 0) / bNeighbors.length
        : Number.POSITIVE_INFINITY
      if (Math.abs(aAvg - bAvg) > 1e-6) return aAvg - bAvg
      return byNameTieBreak(a, b)
    })

    const cur = countEdgeCrossings(
      sList.map((s) => s.id),
      cList.map((c) => c.id),
      pairs,
    )
    if (cur < bestCrossings) {
      bestCrossings = cur
      bestS = [...sList]
      bestC = [...cList]
    }
    if (bestCrossings === 0) break
  }

  return { servers: bestS, clients: bestC }
}

export function buildTopologyLayout({
  servers,
  clients,
  pairs,
  nodeWidth = 264,
  nodeHeight = 56,
  rowGap = 10,
  columnGap = 400,
  paddingX = 44,
  paddingY = 48,
}: {
  servers: LayoutNodeInput[]
  clients: LayoutNodeInput[]
  pairs: LayoutPairInput[]
  nodeWidth?: number
  nodeHeight?: number
  rowGap?: number
  columnGap?: number
  paddingX?: number
  paddingY?: number
}): TopologyLayoutResult {
  const connectedServerIds = new Set<string>()
  const connectedClientIds = new Set<string>()
  const serverSet = new Set(servers.map((s) => s.id))
  const clientSet = new Set(clients.map((c) => c.id))
  const validPairs = pairs.filter((p) => serverSet.has(p.serverId) && clientSet.has(p.clientId))

  for (const p of validPairs) {
    connectedServerIds.add(p.serverId)
    connectedClientIds.add(p.clientId)
  }

  const rawConnectedServers = servers.filter((s) => connectedServerIds.has(s.id))
  const rawConnectedClients = clients.filter((c) => connectedClientIds.has(c.id))
  const isolatedServers = servers
    .filter((s) => !connectedServerIds.has(s.id))
    .sort((a, b) => Number(b.abnormal) - Number(a.abnormal) || byNameTieBreak(a, b))
  const isolatedClients = clients
    .filter((c) => !connectedClientIds.has(c.id))
    .sort((a, b) => Number(b.abnormal) - Number(a.abnormal) || byNameTieBreak(a, b))

  const orderedConnected = orderBipartiteBarycenter(rawConnectedServers, rawConnectedClients, validPairs)
  const orderedServers = [...orderedConnected.servers, ...isolatedServers]
  const orderedClients = [...orderedConnected.clients, ...isolatedClients]

  const leftX = paddingX
  const rightX = paddingX + nodeWidth + columnGap
  const boundsWidth = rightX + nodeWidth + paddingX

  const stepY = nodeHeight + rowGap
  const connectedRows = Math.max(orderedConnected.servers.length, orderedConnected.clients.length)
  const isolatedAllCount = isolatedServers.length + isolatedClients.length
  const hasBothSections = connectedRows > 0 && isolatedAllCount > 0
  const sectionGap = hasBothSections ? 44 : 0
  const connectedBlockH = connectedRows > 0 ? connectedRows * stepY - rowGap : 0
  const isolatedTopY = paddingY + connectedBlockH + sectionGap
  const isolatedSectionY = hasBothSections ? paddingY + connectedBlockH + Math.round(sectionGap / 2) : null

  // Lay out isolated/unconnected nodes in a compact 4-column horizontal grid to keep the full graph widescreen & readable!
  const isoCols = 4
  const isoGapX = 12
  const isoGapY = 10
  const isoH = 52
  const innerW = boundsWidth - paddingX * 2
  const isoW = Math.floor((innerW - isoGapX * (isoCols - 1)) / isoCols)
  const isoRows = isolatedAllCount > 0 ? Math.ceil(isolatedAllCount / isoCols) : 0
  const isolatedBlockH = isoRows > 0 ? isoRows * (isoH + isoGapY) - isoGapY : 0
  const boundsHeight = Math.max(320, paddingY + connectedBlockH + sectionGap + isolatedBlockH + 32)

  const serverCoords = new Map<string, NodeCoord>()
  const clientCoords = new Map<string, NodeCoord>()

  const placeConnectedColumn = (
    connItems: LayoutNodeInput[],
    x: number,
    isLeft: boolean,
    target: Map<string, NodeCoord>,
  ) => {
    const connOwnH = connItems.length > 0 ? connItems.length * stepY - rowGap : 0
    const connOffset = connectedBlockH > connOwnH ? Math.round((connectedBlockH - connOwnH) / 2) : 0
    connItems.forEach((item, idx) => {
      const top = paddingY + connOffset + idx * stepY
      target.set(item.id, {
        id: item.id,
        x,
        y: top,
        width: nodeWidth,
        height: nodeHeight,
        portX: isLeft ? x + nodeWidth : x,
        portY: top + nodeHeight / 2,
        connected: true,
      })
    })
  }

  placeConnectedColumn(orderedConnected.servers, leftX, true, serverCoords)
  placeConnectedColumn(orderedConnected.clients, rightX, false, clientCoords)

  // Place isolated gateways followed by isolated clients cleanly in the compact horizontal grid below
  const combinedIsolated: Array<{ item: LayoutNodeInput; isServer: boolean }> = [
    ...isolatedServers.map((item) => ({ item, isServer: true })),
    ...isolatedClients.map((item) => ({ item, isServer: false })),
  ]
  combinedIsolated.forEach(({ item, isServer }, idx) => {
    const col = idx % isoCols
    const row = Math.floor(idx / isoCols)
    const x = paddingX + col * (isoW + isoGapX)
    const y = isolatedTopY + row * (isoH + isoGapY)
    const coord: NodeCoord = {
      id: item.id,
      x,
      y,
      width: isoW,
      height: isoH,
      portX: isServer ? x + isoW : x,
      portY: y + isoH / 2,
      connected: false,
    }
    if (isServer) serverCoords.set(item.id, coord)
    else clientCoords.set(item.id, coord)
  })

  // Slight vertical port fanning for nodes with multiple edges so strokes separate cleanly at the card boundary
  const serverEdgeGroups = new Map<string, LayoutPairInput[]>()
  const clientEdgeGroups = new Map<string, LayoutPairInput[]>()
  for (const p of validPairs) {
    if (!serverEdgeGroups.has(p.serverId)) serverEdgeGroups.set(p.serverId, [])
    serverEdgeGroups.get(p.serverId)!.push(p)
    if (!clientEdgeGroups.has(p.clientId)) clientEdgeGroups.set(p.clientId, [])
    clientEdgeGroups.get(p.clientId)!.push(p)
  }
  for (const list of serverEdgeGroups.values()) {
    list.sort((a, b) => (clientCoords.get(a.clientId)?.portY ?? 0) - (clientCoords.get(b.clientId)?.portY ?? 0))
  }
  for (const list of clientEdgeGroups.values()) {
    list.sort((a, b) => (serverCoords.get(a.serverId)?.portY ?? 0) - (serverCoords.get(b.serverId)?.portY ?? 0))
  }

  const fanOffset = (index: number, total: number): number => {
    if (total <= 1) return 0
    const span = Math.min(26, (total - 1) * 7)
    return -span / 2 + (span * index) / (total - 1)
  }

  const placedBoxes: Array<{ x: number; y: number; w: number; h: number }> = []
  const edges: PlacedEdgeLayout[] = []

  const sortedPairs = [...validPairs].sort((a, b) => {
    const ay = ((serverCoords.get(a.serverId)?.portY ?? 0) + (clientCoords.get(a.clientId)?.portY ?? 0)) / 2
    const by = ((serverCoords.get(b.serverId)?.portY ?? 0) + (clientCoords.get(b.clientId)?.portY ?? 0)) / 2
    return ay - by || a.key.localeCompare(b.key)
  })

  for (const p of sortedPairs) {
    const s = serverCoords.get(p.serverId)
    const c = clientCoords.get(p.clientId)
    if (!s || !c) continue
    const sGroup = serverEdgeGroups.get(p.serverId) || [p]
    const cGroup = clientEdgeGroups.get(p.clientId) || [p]
    const y1 = s.portY + fanOffset(sGroup.indexOf(p), sGroup.length)
    const y2 = c.portY + fanOffset(cGroup.indexOf(p), cGroup.length)
    const x1 = s.portX
    const x2 = c.portX
    const dx = Math.max(80, Math.round((x2 - x1) * 0.44))
    const p1x = x1 + dx
    const p2x = x2 - dx
    const path = `M ${x1} ${y1} C ${p1x} ${y1}, ${p2x} ${y2}, ${x2} ${y2}`

    const label = `${p.linked}/${p.enabled || p.count}`
    const pillW = Math.max(36, label.length * 7 + 14)
    const pillH = 20

    const candidates = [0.5, 0.42, 0.58, 0.34, 0.66, 0.27, 0.73]
    let chosen = cubicPoint(x1, y1, p1x, y1, p2x, y2, x2, y2, 0.5)
    for (const t of candidates) {
      const pt = cubicPoint(x1, y1, p1x, y1, p2x, y2, x2, y2, t)
      const collides = placedBoxes.some(
        (box) =>
          Math.abs(pt.x - box.x) < (pillW + box.w) / 2 + 6 &&
          Math.abs(pt.y - box.y) < (pillH + box.h) / 2 + 4,
      )
      if (!collides) {
        chosen = pt
        break
      }
    }
    placedBoxes.push({ x: chosen.x, y: chosen.y, w: pillW, h: pillH })

    edges.push({
      key: p.key,
      serverId: p.serverId,
      clientId: p.clientId,
      x1,
      y1,
      x2,
      y2,
      path,
      pillX: Math.round(chosen.x),
      pillY: Math.round(chosen.y),
      pillW,
      pillH,
      label,
      abnormal: p.abnormal,
    })
  }

  return {
    orderedServers,
    orderedClients,
    serverCoords,
    clientCoords,
    edges,
    connectedServerCount: orderedConnected.servers.length,
    connectedClientCount: orderedConnected.clients.length,
    isolatedSectionY,
    leftX,
    rightX,
    nodeWidth,
    nodeHeight,
    boundsWidth,
    boundsHeight,
  }
}

export function computeFitTransform(
  boundsWidth: number,
  boundsHeight: number,
  viewportWidth: number,
  viewportHeight: number,
  padding = 24,
): FitTransform {
  const safeBW = Math.max(1, boundsWidth)
  const safeBH = Math.max(1, boundsHeight)
  const availW = Math.max(120, viewportWidth - padding * 2)
  const availH = Math.max(120, viewportHeight - padding * 2)
  const rawScale = Math.min(availW / safeBW, availH / safeBH, 1)
  const scale = Math.max(0.35, Math.min(1, Number(rawScale.toFixed(3))))
  const x = Math.round((viewportWidth - safeBW * scale) / 2)
  const y = Math.round(Math.max(padding / 2, (viewportHeight - safeBH * scale) / 2))
  return { scale, x, y }
}

/**
 * Compute a smooth, proportional exponential zoom multiplier for a single wheel event.
 * - Normalizes DOM_DELTA_LINE (1) and DOM_DELTA_PAGE (2) to pixel units.
 * - Clamps per-event delta to prevent sudden jumps on coarse mouse wheels or fast trackpad flings.
 * - Keeps macOS trackpad micro-deltas silky smooth (< 1% per micro-event) while giving crisp ~5.4% steps per mouse wheel notch.
 */
export function computeWheelZoomFactor(
  deltaY: number,
  deltaMode = 0,
  ctrlKey = false,
): number {
  if (!Number.isFinite(deltaY) || deltaY === 0) return 1
  let dy = deltaY
  if (deltaMode === 1) dy *= 16
  else if (deltaMode === 2) dy *= 120
  const clamped = Math.max(-48, Math.min(48, dy))
  const sensitivity = ctrlKey ? 0.0032 : 0.0011
  return Math.exp(-clamped * sensitivity)
}
