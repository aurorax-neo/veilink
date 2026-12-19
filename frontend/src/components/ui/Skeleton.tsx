export function SkeletonKpiGrid({ count = 4 }: { count?: number }) {
  return (
    <div className="kpi-grid" aria-busy="true" aria-label="Loading metrics">
      {Array.from({ length: count }).map((_, idx) => (
        <div key={idx} className="kpi-card" style={{ cursor: 'default' }}>
          <div className="kpi-top">
            <span className="skeleton-box skeleton-shimmer" style={{ width: '46%', height: 14 }} />
            <span className="skeleton-box skeleton-shimmer" style={{ width: 16, height: 16 }} />
          </div>
          <span className="skeleton-box skeleton-shimmer" style={{ width: '58%', height: 28 }} />
          <span className="skeleton-box skeleton-shimmer" style={{ width: '72%', height: 14 }} />
        </div>
      ))}
    </div>
  )
}

export function SkeletonTable({ rows = 6, cols = 5 }: { rows?: number; cols?: number }) {
  return (
    <div style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: 12 }} aria-busy="true" aria-label="Loading table">
      <div style={{ display: 'grid', gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))`, gap: 12 }}>
        {Array.from({ length: cols }).map((_, c) => (
          <span key={c} className="skeleton-box skeleton-shimmer" style={{ height: 14, width: c === 0 ? '60%' : '45%' }} />
        ))}
      </div>
      {Array.from({ length: rows }).map((_, r) => (
        <div
          key={r}
          style={{
            display: 'grid',
            gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))`,
            gap: 12,
            paddingBlock: 8,
            borderBlockStart: 'var(--hairline-width) solid var(--line-hairline)',
          }}
        >
          {Array.from({ length: cols }).map((_, c) => (
            <span
              key={c}
              className="skeleton-box skeleton-shimmer"
              style={{ height: 16, width: c === 0 ? '78%' : c === cols - 1 ? '40%' : '62%' }}
            />
          ))}
        </div>
      ))}
    </div>
  )
}

export function SkeletonTopology() {
  return (
    <div className="panel" aria-busy="true" aria-label="Loading topology">
      <div className="panel-head">
        <span className="skeleton-box skeleton-shimmer" style={{ width: 140, height: 16 }} />
        <span className="skeleton-box skeleton-shimmer" style={{ width: 180, height: 14 }} />
      </div>
      <div className="panel-body" style={{ display: 'grid', gridTemplateColumns: '1fr 1.2fr 1fr', gap: 20, minHeight: 168, alignItems: 'center' }}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <span className="skeleton-box skeleton-shimmer" style={{ height: 38, width: '100%' }} />
          <span className="skeleton-box skeleton-shimmer" style={{ height: 38, width: '100%' }} />
        </div>
        <span className="skeleton-box skeleton-shimmer" style={{ height: 4, width: '100%' }} />
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <span className="skeleton-box skeleton-shimmer" style={{ height: 38, width: '100%' }} />
          <span className="skeleton-box skeleton-shimmer" style={{ height: 38, width: '100%' }} />
        </div>
      </div>
    </div>
  )
}

export function SkeletonCards({ count = 3 }: { count?: number }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }} aria-busy="true" aria-label="Loading cards">
      {Array.from({ length: count }).map((_, idx) => (
        <div key={idx} className="panel" style={{ padding: 16, display: 'flex', flexDirection: 'column', gap: 10 }}>
          <span className="skeleton-box skeleton-shimmer" style={{ width: '38%', height: 18 }} />
          <span className="skeleton-box skeleton-shimmer" style={{ width: '84%', height: 14 }} />
          <span className="skeleton-box skeleton-shimmer" style={{ width: '64%', height: 14 }} />
        </div>
      ))}
    </div>
  )
}
