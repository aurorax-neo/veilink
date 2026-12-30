export interface LayoutNodeInput {
  id: string
  name: string
  abnormal: boolean
  hasInbound?: boolean
}

export interface LayoutPairInput {
  key: string
  serverId: string
  clientId: string
  count: number
  enabled: number
  linked: number
  abnormal: boolean
  direction?: 'forward' | 'reverse' | 'mixed' | ''
}

export interface PeerLinkInput {
  key?: string
  fromId?: string
  toId?: string
  serverId?: string
  clientId?: string
  count?: number
  enabled?: number
  linked?: number
  abnormal?: boolean
  direction?: 'forward' | 'reverse' | 'mixed' | ''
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

export interface PositionedNode extends NodeCoord {
  name: string
  abnormal: boolean
  hasInbound: boolean
  columnIndex: number
  inPortX: number
  outPortX: number
}

export interface TopologyColumn {
  index: number
  kind: 'ingress' | 'relay' | 'egress'
  x: number
  width: number
  nodes: LayoutNodeInput[]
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

export interface PositionedEdge extends PlacedEdgeLayout {
  fromId: string
  toId: string
  fromColumn: number
  toColumn: number
  direction?: 'forward' | 'reverse' | 'mixed' | ''
  backEdge?: boolean
}

export interface TopologyLayoutResult {
  columns: TopologyColumn[]
  nodes: PositionedNode[]
  nodeCoords: Map<string, PositionedNode>
  orderedServers: LayoutNodeInput[]
  orderedClients: LayoutNodeInput[]
  serverCoords: Map<string, NodeCoord>
  clientCoords: Map<string, NodeCoord>
  edges: PositionedEdge[]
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

interface NormalizedDirectedLink {
  key: string
  fromId: string
  toId: string
  count: number
  enabled: number
  linked: number
  abnormal: boolean
  direction: 'forward' | 'reverse' | 'mixed' | ''
}

function computeAcyclicTopologicalOrder(
  peers: LayoutNodeInput[],
  links: NormalizedDirectedLink[],
): { order: string[]; dagLinks: NormalizedDirectedLink[] } {
  const peerMap = new Map(peers.map((p) => [p.id, p]))
  const active = new Set(peers.map((p) => p.id))
  const outMap = new Map<string, Set<string>>()
  const inMap = new Map<string, Set<string>>()
  for (const p of peers) {
    outMap.set(p.id, new Set())
    inMap.set(p.id, new Set())
  }
  for (const l of links) {
    if (active.has(l.fromId) && active.has(l.toId) && l.fromId !== l.toId) {
      outMap.get(l.fromId)!.add(l.toId)
      inMap.get(l.toId)!.add(l.fromId)
    }
  }

  const leftSeq: string[] = []
  const rightSeq: string[] = []

  const removePeer = (id: string) => {
    active.delete(id)
    for (const v of outMap.get(id) || []) inMap.get(v)?.delete(id)
    for (const u of inMap.get(id) || []) outMap.get(u)?.delete(id)
  }

  while (active.size > 0) {
    let progressed = true
    while (progressed && active.size > 0) {
      progressed = false
      const sinks = [...active]
        .filter((id) => (outMap.get(id)?.size || 0) === 0)
        .sort((a, b) => byNameTieBreak(peerMap.get(a)!, peerMap.get(b)!))
      for (const s of sinks) {
        rightSeq.unshift(s)
        removePeer(s)
        progressed = true
      }
      const sources = [...active]
        .filter((id) => (inMap.get(id)?.size || 0) === 0)
        .sort((a, b) => byNameTieBreak(peerMap.get(a)!, peerMap.get(b)!))
      for (const s of sources) {
        leftSeq.push(s)
        removePeer(s)
        progressed = true
      }
    }
    if (active.size > 0) {
      const pick = [...active].sort((a, b) => {
        const scoreA = (outMap.get(a)?.size || 0) - (inMap.get(a)?.size || 0)
        const scoreB = (outMap.get(b)?.size || 0) - (inMap.get(b)?.size || 0)
        if (scoreB !== scoreA) return scoreB - scoreA
        const pa = peerMap.get(a)!
        const pb = peerMap.get(b)!
        const inbDiff = Number(Boolean(pb.hasInbound)) - Number(Boolean(pa.hasInbound))
        if (inbDiff !== 0) return inbDiff
        return byNameTieBreak(pa, pb)
      })[0]
      leftSeq.push(pick)
      removePeer(pick)
    }
  }

  const order = [...leftSeq, ...rightSeq]
  const pos = new Map(order.map((id, idx) => [id, idx]))
  const dagLinks = links.filter((l) => (pos.get(l.fromId) ?? 0) < (pos.get(l.toId) ?? 0))
  return { order, dagLinks }
}

function countMultiColumnCrossings(
  colLists: LayoutNodeInput[][],
  colOf: Map<string, number>,
  links: NormalizedDirectedLink[],
): number {
  const rowNorm = new Map<string, number>()
  for (const list of colLists) {
    const denom = Math.max(1, list.length - 1)
    list.forEach((n, idx) => {
      rowNorm.set(n.id, list.length === 1 ? 0.5 : idx / denom)
    })
  }
  const forwardLinks = links.filter((l) => (colOf.get(l.fromId) ?? 0) < (colOf.get(l.toId) ?? 0))
  let crossings = 0
  for (let i = 0; i < forwardLinks.length; i++) {
    const a = forwardLinks[i]
    const ac1 = colOf.get(a.fromId) ?? 0
    const ac2 = colOf.get(a.toId) ?? 0
    const ay1 = rowNorm.get(a.fromId) ?? 0
    const ay2 = rowNorm.get(a.toId) ?? 0
    for (let j = i + 1; j < forwardLinks.length; j++) {
      const b = forwardLinks[j]
      const bc1 = colOf.get(b.fromId) ?? 0
      const bc2 = colOf.get(b.toId) ?? 0
      if (ac2 <= bc1 || bc2 <= ac1) continue
      const by1 = rowNorm.get(b.fromId) ?? 0
      const by2 = rowNorm.get(b.toId) ?? 0
      if ((ay1 < by1 && ay2 > by2) || (ay1 > by1 && ay2 < by2)) {
        crossings += 1
      }
    }
  }
  return crossings
}

function orderMultiColumnBarycenter(
  initialCols: LayoutNodeInput[][],
  colOf: Map<string, number>,
  links: NormalizedDirectedLink[],
): LayoutNodeInput[][] {
  const numCols = initialCols.length
  const leftNeighbors = new Map<string, string[]>()
  const rightNeighbors = new Map<string, string[]>()
  const degree = new Map<string, number>()

  for (const l of links) {
    degree.set(l.fromId, (degree.get(l.fromId) || 0) + 1)
    degree.set(l.toId, (degree.get(l.toId) || 0) + 1)
    const cf = colOf.get(l.fromId) ?? -1
    const ct = colOf.get(l.toId) ?? -1
    if (cf < 0 || ct < 0 || cf === ct) continue
    const [leftId, rightId] = cf < ct ? [l.fromId, l.toId] : [l.toId, l.fromId]
    if (!rightNeighbors.has(leftId)) rightNeighbors.set(leftId, [])
    rightNeighbors.get(leftId)!.push(rightId)
    if (!leftNeighbors.has(rightId)) leftNeighbors.set(rightId, [])
    leftNeighbors.get(rightId)!.push(leftId)
  }

  let cols = initialCols.map((list) =>
    [...list].sort((a, b) => {
      const degDiff = (degree.get(b.id) || 0) - (degree.get(a.id) || 0)
      if (degDiff !== 0) return degDiff
      return Number(b.abnormal) - Number(a.abnormal) || byNameTieBreak(a, b)
    }),
  )

  let bestCols = cols.map((list) => [...list])
  let bestCrossings = countMultiColumnCrossings(bestCols, colOf, links)
  if (bestCrossings === 0) return bestCols

  const normPositions = (current: LayoutNodeInput[][]): Map<string, number> => {
    const pos = new Map<string, number>()
    for (const list of current) {
      const denom = Math.max(1, list.length - 1)
      list.forEach((item, idx) => {
        pos.set(item.id, list.length === 1 ? 0.5 : idx / denom)
      })
    }
    return pos
  }

  for (let sweep = 0; sweep < 4; sweep++) {
    for (let c = 1; c < numCols; c++) {
      const pos = normPositions(cols)
      cols[c] = [...cols[c]].sort((a, b) => {
        const an = leftNeighbors.get(a.id) || []
        const bn = leftNeighbors.get(b.id) || []
        const aAvg = an.length ? an.reduce((s, id) => s + (pos.get(id) ?? 0.5), 0) / an.length : Number.POSITIVE_INFINITY
        const bAvg = bn.length ? bn.reduce((s, id) => s + (pos.get(id) ?? 0.5), 0) / bn.length : Number.POSITIVE_INFINITY
        if (Math.abs(aAvg - bAvg) > 1e-6) return aAvg - bAvg
        return byNameTieBreak(a, b)
      })
    }

    for (let c = numCols - 2; c >= 0; c--) {
      const pos = normPositions(cols)
      cols[c] = [...cols[c]].sort((a, b) => {
        const an = rightNeighbors.get(a.id) || []
        const bn = rightNeighbors.get(b.id) || []
        const aAvg = an.length ? an.reduce((s, id) => s + (pos.get(id) ?? 0.5), 0) / an.length : Number.POSITIVE_INFINITY
        const bAvg = bn.length ? bn.reduce((s, id) => s + (pos.get(id) ?? 0.5), 0) / bn.length : Number.POSITIVE_INFINITY
        if (Math.abs(aAvg - bAvg) > 1e-6) return aAvg - bAvg
        return byNameTieBreak(a, b)
      })
    }

    const cur = countMultiColumnCrossings(cols, colOf, links)
    if (cur < bestCrossings) {
      bestCrossings = cur
      bestCols = cols.map((list) => [...list])
    }
    if (bestCrossings === 0) break
  }

  return bestCols
}

function buildLayeredPeerDagLayout({
  peers,
  links,
  nodeWidth,
  nodeHeight,
  rowGap,
  columnGap,
  paddingX,
  paddingY,
}: {
  peers: LayoutNodeInput[]
  links: NormalizedDirectedLink[]
  nodeWidth: number
  nodeHeight: number
  rowGap: number
  columnGap: number
  paddingX: number
  paddingY: number
}): TopologyLayoutResult {
  const peerMap = new Map<string, LayoutNodeInput>()
  for (const p of peers) {
    if (!peerMap.has(p.id)) peerMap.set(p.id, p)
  }
  const uniquePeers = [...peerMap.values()]

  const linkMap = new Map<string, NormalizedDirectedLink>()
  for (const raw of links) {
    if (!raw.fromId || !raw.toId || raw.fromId === raw.toId) continue
    if (!peerMap.has(raw.fromId) || !peerMap.has(raw.toId)) continue
    const key = raw.key || `${raw.fromId}->${raw.toId}`
    const existing = linkMap.get(key)
    if (existing) {
      existing.count += raw.count
      existing.enabled += raw.enabled
      existing.linked += raw.linked
      existing.abnormal = existing.abnormal || raw.abnormal
      if (raw.direction && existing.direction && existing.direction !== raw.direction) {
        existing.direction = 'mixed'
      } else if (raw.direction && !existing.direction) {
        existing.direction = raw.direction
      }
    } else {
      linkMap.set(key, { ...raw, key })
    }
  }
  const validLinks = [...linkMap.values()]

  const connectedIds = new Set<string>()
  for (const l of validLinks) {
    connectedIds.add(l.fromId)
    connectedIds.add(l.toId)
  }

  const connectedPeers = uniquePeers.filter((p) => connectedIds.has(p.id))
  const isolatedPeers = uniquePeers
    .filter((p) => !connectedIds.has(p.id))
    .sort((a, b) => Number(b.abnormal) - Number(a.abnormal) || byNameTieBreak(a, b))

  let numCols = 2
  const colOf = new Map<string, number>()

  if (connectedPeers.length > 0) {
    const { order, dagLinks } = computeAcyclicTopologicalOrder(connectedPeers, validLinks)
    const dagOut = new Map<string, string[]>()
    const dagIn = new Map<string, string[]>()
    for (const id of order) {
      dagOut.set(id, [])
      dagIn.set(id, [])
    }
    for (const l of dagLinks) {
      dagOut.get(l.fromId)!.push(l.toId)
      dagIn.get(l.toId)!.push(l.fromId)
    }

    const dist = new Map<string, number>()
    for (const id of order) dist.set(id, 0)
    for (const u of order) {
      const du = dist.get(u) ?? 0
      for (const v of dagOut.get(u) || []) {
        if (du + 1 > (dist.get(v) ?? 0)) dist.set(v, du + 1)
      }
    }

    const maxDist = Math.max(1, ...dist.values())
    numCols = Math.max(2, Math.min(5, maxDist + 1))

    for (const id of order) {
      const inDeg = dagIn.get(id)?.length || 0
      const outDeg = dagOut.get(id)?.length || 0
      const d = dist.get(id) ?? 0
      if (inDeg === 0) {
        colOf.set(id, 0)
      } else if (outDeg === 0) {
        colOf.set(id, numCols - 1)
      } else if (maxDist <= 4) {
        colOf.set(id, Math.min(numCols - 2, Math.max(1, d)))
      } else {
        colOf.set(id, Math.min(numCols - 2, Math.max(1, Math.round((d / maxDist) * (numCols - 1)))))
      }
    }
  }

  const rawCols: LayoutNodeInput[][] = Array.from({ length: numCols }, () => [])
  for (const p of connectedPeers) {
    const c = colOf.get(p.id) ?? 0
    rawCols[c].push(p)
  }

  const orderedCols = orderMultiColumnBarycenter(rawCols, colOf, validLinks)
  const effectiveColGap = numCols <= 2 ? columnGap : Math.max(200, Math.round((columnGap * 2) / numCols + 56))

  const columns: TopologyColumn[] = orderedCols.map((nodesInCol, index) => ({
    index,
    kind: index === 0 ? 'ingress' : index === numCols - 1 ? 'egress' : 'relay',
    x: paddingX + index * (nodeWidth + effectiveColGap),
    width: nodeWidth,
    nodes: nodesInCol,
  }))

  const leftX = columns[0].x
  const rightX = columns[columns.length - 1].x
  const boundsWidth = rightX + nodeWidth + paddingX

  const stepY = nodeHeight + rowGap
  const connectedRows = Math.max(0, ...columns.map((c) => c.nodes.length))
  const isolatedAllCount = isolatedPeers.length
  const hasBothSections = connectedRows > 0 && isolatedAllCount > 0
  const sectionGap = hasBothSections ? 44 : 0
  const connectedBlockH = connectedRows > 0 ? connectedRows * stepY - rowGap : 0
  const isolatedTopY = paddingY + connectedBlockH + sectionGap
  const isolatedSectionY = hasBothSections ? paddingY + connectedBlockH + Math.round(sectionGap / 2) : null

  const isoCols = 4
  const isoGapX = 12
  const isoGapY = 10
  const isoH = 52
  const innerW = boundsWidth - paddingX * 2
  const isoW = Math.max(180, Math.floor((innerW - isoGapX * (isoCols - 1)) / isoCols))
  const isoRows = isolatedAllCount > 0 ? Math.ceil(isolatedAllCount / isoCols) : 0
  const isolatedBlockH = isoRows > 0 ? isoRows * (isoH + isoGapY) - isoGapY : 0
  const boundsHeight = Math.max(320, paddingY + connectedBlockH + sectionGap + isolatedBlockH + 32)

  const nodeCoords = new Map<string, PositionedNode>()
  const positionedNodes: PositionedNode[] = []
  const serverCoords = new Map<string, NodeCoord>()
  const clientCoords = new Map<string, NodeCoord>()

  for (const col of columns) {
    const colOwnH = col.nodes.length > 0 ? col.nodes.length * stepY - rowGap : 0
    const colOffset = connectedBlockH > colOwnH ? Math.round((connectedBlockH - colOwnH) / 2) : 0
    col.nodes.forEach((item, idx) => {
      const top = paddingY + colOffset + idx * stepY
      const pos: PositionedNode = {
        id: item.id,
        name: item.name,
        abnormal: item.abnormal,
        hasInbound: Boolean(item.hasInbound),
        columnIndex: col.index,
        x: col.x,
        y: top,
        width: nodeWidth,
        height: nodeHeight,
        inPortX: col.x,
        outPortX: col.x + nodeWidth,
        portX: col.index === numCols - 1 ? col.x : col.x + nodeWidth,
        portY: top + nodeHeight / 2,
        connected: true,
      }
      nodeCoords.set(item.id, pos)
      positionedNodes.push(pos)
      if (col.index === 0) serverCoords.set(item.id, pos)
      else if (col.index === numCols - 1) clientCoords.set(item.id, pos)
    })
  }

  isolatedPeers.forEach((item, idx) => {
    const col = idx % isoCols
    const row = Math.floor(idx / isoCols)
    const x = paddingX + col * (isoW + isoGapX)
    const y = isolatedTopY + row * (isoH + isoGapY)
    const pos: PositionedNode = {
      id: item.id,
      name: item.name,
      abnormal: item.abnormal,
      hasInbound: Boolean(item.hasInbound),
      columnIndex: -1,
      x,
      y,
      width: isoW,
      height: isoH,
      inPortX: x,
      outPortX: x + isoW,
      portX: item.hasInbound ? x + isoW : x,
      portY: y + isoH / 2,
      connected: false,
    }
    nodeCoords.set(item.id, pos)
    positionedNodes.push(pos)
    if (item.hasInbound) serverCoords.set(item.id, pos)
    else clientCoords.set(item.id, pos)
  })

  const rightSlotGroups = new Map<string, NormalizedDirectedLink[]>()
  const leftSlotGroups = new Map<string, NormalizedDirectedLink[]>()
  const pushGroup = (map: Map<string, NormalizedDirectedLink[]>, nodeId: string, link: NormalizedDirectedLink) => {
    if (!map.has(nodeId)) map.set(nodeId, [])
    map.get(nodeId)!.push(link)
  }

  for (const l of validLinks) {
    const fc = colOf.get(l.fromId) ?? 0
    const tc = colOf.get(l.toId) ?? 0
    if (fc <= tc) {
      pushGroup(rightSlotGroups, l.fromId, l)
      pushGroup(leftSlotGroups, l.toId, l)
    } else {
      pushGroup(leftSlotGroups, l.fromId, l)
      pushGroup(rightSlotGroups, l.toId, l)
    }
  }

  for (const [nodeId, list] of rightSlotGroups.entries()) {
    list.sort((a, b) => {
      const aOther = a.fromId === nodeId ? a.toId : a.fromId
      const bOther = b.fromId === nodeId ? b.toId : b.fromId
      return (nodeCoords.get(aOther)?.portY ?? 0) - (nodeCoords.get(bOther)?.portY ?? 0)
    })
  }
  for (const [nodeId, list] of leftSlotGroups.entries()) {
    list.sort((a, b) => {
      const aOther = a.fromId === nodeId ? a.toId : a.fromId
      const bOther = b.fromId === nodeId ? b.toId : b.fromId
      return (nodeCoords.get(aOther)?.portY ?? 0) - (nodeCoords.get(bOther)?.portY ?? 0)
    })
  }

  const fanOffset = (index: number, total: number): number => {
    if (total <= 1) return 0
    const span = Math.min(26, (total - 1) * 7)
    return -span / 2 + (span * index) / (total - 1)
  }

  const obstacleBoxes: Array<{ x: number; y: number; w: number; h: number }> = positionedNodes
    .filter((n) => n.connected)
    .map((n) => ({ x: n.x + n.width / 2, y: n.y + n.height / 2, w: n.width, h: n.height }))
  const placedBoxes: Array<{ x: number; y: number; w: number; h: number }> = []
  const edges: PositionedEdge[] = []

  const sortedLinks = [...validLinks].sort((a, b) => {
    const ay = ((nodeCoords.get(a.fromId)?.portY ?? 0) + (nodeCoords.get(a.toId)?.portY ?? 0)) / 2
    const by = ((nodeCoords.get(b.fromId)?.portY ?? 0) + (nodeCoords.get(b.toId)?.portY ?? 0)) / 2
    return ay - by || a.key.localeCompare(b.key)
  })

  for (const l of sortedLinks) {
    const u = nodeCoords.get(l.fromId)
    const v = nodeCoords.get(l.toId)
    if (!u || !v) continue
    const fc = u.columnIndex
    const tc = v.columnIndex
    const isForward = fc <= tc

    const uGroup = (isForward ? rightSlotGroups : leftSlotGroups).get(l.fromId) || [l]
    const vGroup = (isForward ? leftSlotGroups : rightSlotGroups).get(l.toId) || [l]
    const x1 = isForward ? u.outPortX : u.inPortX
    const x2 = isForward ? v.inPortX : v.outPortX
    const y1 = u.portY + fanOffset(uGroup.indexOf(l), uGroup.length)
    const y2 = v.portY + fanOffset(vGroup.indexOf(l), vGroup.length)

    const dx = Math.max(72, Math.round(Math.abs(x2 - x1) * 0.42))
    const p1x = isForward ? x1 + dx : x1 - dx
    const p2x = isForward ? x2 - dx : x2 + dx
    let c1y = y1
    let c2y = y2

    if (!isForward) {
      c1y = y1 + 36
      c2y = y2 + 36
    } else if (tc - fc > 1) {
      const minY = Math.min(y1, y2) - 22
      const maxY = Math.max(y1, y2) + 22
      const midBlocked = positionedNodes.some(
        (n) => n.connected && n.columnIndex > fc && n.columnIndex < tc && n.y + n.height >= minY && n.y <= maxY,
      )
      if (midBlocked) {
        const arcOffset = (y1 + y2) / 2 > paddingY + connectedBlockH / 2 ? 46 : -46
        c1y = y1 + arcOffset
        c2y = y2 + arcOffset
      }
    }

    const path = `M ${x1} ${y1} C ${p1x} ${c1y}, ${p2x} ${c2y}, ${x2} ${y2}`
    const label = `${l.linked}/${l.enabled || l.count}`
    const pillW = Math.max(36, label.length * 7 + 14)
    const pillH = 20

    const candidates = [0.5, 0.38, 0.62, 0.3, 0.7, 0.24, 0.76]
    let chosen = cubicPoint(x1, y1, p1x, c1y, p2x, c2y, x2, y2, 0.5)
    for (const t of candidates) {
      const pt = cubicPoint(x1, y1, p1x, c1y, p2x, c2y, x2, y2, t)
      const hitsPill = placedBoxes.some(
        (box) =>
          Math.abs(pt.x - box.x) < (pillW + box.w) / 2 + 6 &&
          Math.abs(pt.y - box.y) < (pillH + box.h) / 2 + 4,
      )
      const hitsCard = obstacleBoxes.some(
        (box) =>
          Math.abs(pt.x - box.x) < (pillW + box.w) / 2 + 4 &&
          Math.abs(pt.y - box.y) < (pillH + box.h) / 2 + 4,
      )
      if (!hitsPill && !hitsCard) {
        chosen = pt
        break
      }
    }
    placedBoxes.push({ x: chosen.x, y: chosen.y, w: pillW, h: pillH })

    edges.push({
      key: l.key,
      fromId: l.fromId,
      toId: l.toId,
      serverId: l.fromId,
      clientId: l.toId,
      fromColumn: fc,
      toColumn: tc,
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
      abnormal: l.abnormal,
      direction: l.direction,
      backEdge: !isForward,
    })
  }

  const orderedServers = [
    ...columns[0].nodes,
    ...isolatedPeers.filter((p) => p.hasInbound),
  ]
  const orderedClients = [
    ...columns[numCols - 1].nodes,
    ...isolatedPeers.filter((p) => !p.hasInbound),
  ]

  return {
    columns,
    nodes: positionedNodes,
    nodeCoords,
    orderedServers,
    orderedClients,
    serverCoords,
    clientCoords,
    edges,
    connectedServerCount: columns[0].nodes.length,
    connectedClientCount: columns[numCols - 1].nodes.length,
    isolatedSectionY,
    leftX,
    rightX,
    nodeWidth,
    nodeHeight,
    boundsWidth,
    boundsHeight,
  }
}

export function buildTopologyLayout({
  servers,
  clients,
  pairs,
  peers,
  nodes,
  links,
  edges: inputEdges,
  nodeWidth = 264,
  nodeHeight = 56,
  rowGap = 10,
  columnGap = 400,
  paddingX = 44,
  paddingY = 48,
}: {
  servers?: LayoutNodeInput[]
  clients?: LayoutNodeInput[]
  pairs?: LayoutPairInput[]
  peers?: LayoutNodeInput[]
  nodes?: LayoutNodeInput[]
  links?: PeerLinkInput[]
  edges?: PeerLinkInput[]
  nodeWidth?: number
  nodeHeight?: number
  rowGap?: number
  columnGap?: number
  paddingX?: number
  paddingY?: number
}): TopologyLayoutResult {
  const peerInput = peers ?? nodes
  const rawLinks = links ?? inputEdges

  if (peerInput || rawLinks) {
    const mergedPeers =
      peerInput ?? [
        ...(servers || []).map((s) => ({ ...s, hasInbound: s.hasInbound ?? true })),
        ...(clients || []).map((c) => ({ ...c, hasInbound: c.hasInbound ?? false })),
      ]
    const normalizedLinks: NormalizedDirectedLink[] = ((rawLinks || pairs || []) as PeerLinkInput[]).map((item) => {
      const fromId = (item.fromId ?? item.serverId ?? '').trim()
      const toId = (item.toId ?? item.clientId ?? '').trim()
      return {
        key: item.key || `${fromId}->${toId}`,
        fromId,
        toId,
        count: item.count ?? 1,
        enabled: item.enabled ?? item.count ?? 1,
        linked: item.linked ?? 0,
        abnormal: Boolean(item.abnormal),
        direction: item.direction ?? '',
      }
    })
    return buildLayeredPeerDagLayout({
      peers: mergedPeers,
      links: normalizedLinks,
      nodeWidth,
      nodeHeight,
      rowGap,
      columnGap,
      paddingX,
      paddingY,
    })
  }

  const safeServers = servers || []
  const safeClients = clients || []
  const safePairs = pairs || []

  // Check if pairs contain multi-hop / non-bipartite edges (e.g. server->server or client->server)
  const serverSet = new Set(safeServers.map((s) => s.id))
  const clientSet = new Set(safeClients.map((c) => c.id))
  const hasOverlap = safeServers.some((s) => clientSet.has(s.id))
  const hasNonBipartiteEdge = safePairs.some(
    (p) =>
      (!serverSet.has(p.serverId) && clientSet.has(p.serverId)) ||
      (serverSet.has(p.serverId) && serverSet.has(p.clientId)),
  )

  if (hasOverlap || hasNonBipartiteEdge) {
    return buildLayeredPeerDagLayout({
      peers: [
        ...safeServers.map((s) => ({ ...s, hasInbound: s.hasInbound ?? true })),
        ...safeClients.map((c) => ({ ...c, hasInbound: c.hasInbound ?? false })),
      ],
      links: safePairs.map((p) => ({
        key: p.key || `${p.serverId}->${p.clientId}`,
        fromId: p.serverId,
        toId: p.clientId,
        count: p.count,
        enabled: p.enabled,
        linked: p.linked,
        abnormal: p.abnormal,
        direction: p.direction ?? '',
      })),
      nodeWidth,
      nodeHeight,
      rowGap,
      columnGap,
      paddingX,
      paddingY,
    })
  }

  // Pure legacy 2-column bipartite mode (100% backward compatible)
  const connectedServerIds = new Set<string>()
  const connectedClientIds = new Set<string>()
  const validPairs = safePairs.filter((p) => serverSet.has(p.serverId) && clientSet.has(p.clientId))

  for (const p of validPairs) {
    connectedServerIds.add(p.serverId)
    connectedClientIds.add(p.clientId)
  }

  const rawConnectedServers = safeServers.filter((s) => connectedServerIds.has(s.id))
  const rawConnectedClients = safeClients.filter((c) => connectedClientIds.has(c.id))
  const isolatedServers = safeServers
    .filter((s) => !connectedServerIds.has(s.id))
    .sort((a, b) => Number(b.abnormal) - Number(a.abnormal) || byNameTieBreak(a, b))
  const isolatedClients = safeClients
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
  const nodeCoords = new Map<string, PositionedNode>()
  const positionedNodes: PositionedNode[] = []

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
      const pos: PositionedNode = {
        id: item.id,
        name: item.name,
        abnormal: item.abnormal,
        hasInbound: isLeft,
        columnIndex: isLeft ? 0 : 1,
        x,
        y: top,
        width: nodeWidth,
        height: nodeHeight,
        inPortX: x,
        outPortX: x + nodeWidth,
        portX: isLeft ? x + nodeWidth : x,
        portY: top + nodeHeight / 2,
        connected: true,
      }
      target.set(item.id, pos)
      nodeCoords.set(item.id, pos)
      positionedNodes.push(pos)
    })
  }

  placeConnectedColumn(orderedConnected.servers, leftX, true, serverCoords)
  placeConnectedColumn(orderedConnected.clients, rightX, false, clientCoords)

  const combinedIsolated: Array<{ item: LayoutNodeInput; isServer: boolean }> = [
    ...isolatedServers.map((item) => ({ item, isServer: true })),
    ...isolatedClients.map((item) => ({ item, isServer: false })),
  ]
  combinedIsolated.forEach(({ item, isServer }, idx) => {
    const col = idx % isoCols
    const row = Math.floor(idx / isoCols)
    const x = paddingX + col * (isoW + isoGapX)
    const y = isolatedTopY + row * (isoH + isoGapY)
    const pos: PositionedNode = {
      id: item.id,
      name: item.name,
      abnormal: item.abnormal,
      hasInbound: isServer,
      columnIndex: -1,
      x,
      y,
      width: isoW,
      height: isoH,
      inPortX: x,
      outPortX: x + isoW,
      portX: isServer ? x + isoW : x,
      portY: y + isoH / 2,
      connected: false,
    }
    if (isServer) serverCoords.set(item.id, pos)
    else clientCoords.set(item.id, pos)
    nodeCoords.set(item.id, pos)
    positionedNodes.push(pos)
  })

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
  const edges: PositionedEdge[] = []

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
      fromId: p.serverId,
      toId: p.clientId,
      serverId: p.serverId,
      clientId: p.clientId,
      fromColumn: 0,
      toColumn: 1,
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
      direction: p.direction ?? '',
    })
  }

  const columns: TopologyColumn[] = [
    { index: 0, kind: 'ingress', x: leftX, width: nodeWidth, nodes: orderedConnected.servers },
    { index: 1, kind: 'egress', x: rightX, width: nodeWidth, nodes: orderedConnected.clients },
  ]

  return {
    columns,
    nodes: positionedNodes,
    nodeCoords,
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
