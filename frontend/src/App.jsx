import React, { useEffect, useState, useCallback } from 'react'

const API_BASE = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8787'

export default function App() {
  const [health, setHealth] = useState(null)
  const [incidents, setIncidents] = useState([])
  const [events, setEvents] = useState([])
  const [decisions, setDecisions] = useState([])
  const [quarantine, setQuarantine] = useState([])
  const [explanations, setExplanations] = useState({})
  const [explainingId, setExplainingId] = useState(null)
  const [autoQuarantine, setAutoQuarantine] = useState(false)
  const [activeTab, setActiveTab] = useState('incidents')
  const [autoRefresh, setAutoRefresh] = useState(true)
  const [error, setError] = useState(null)

  const fetchAll = useCallback(async () => {
    try {
      const [hRes, iRes, eRes, dRes, qRes, sRes] = await Promise.all([
        fetch(`${API_BASE}/health`),
        fetch(`${API_BASE}/incidents?limit=50`),
        fetch(`${API_BASE}/events?limit=50`),
        fetch(`${API_BASE}/decisions?limit=50`),
        fetch(`${API_BASE}/quarantine?limit=50`),
        fetch(`${API_BASE}/decision/settings`),
      ])
      if (!hRes.ok) throw new Error(`Agent returned HTTP ${hRes.status}`)
      setHealth(await hRes.json())
      setIncidents(await iRes.json())
      setEvents(await eRes.json())
      setDecisions(await dRes.json())
      setQuarantine(await qRes.json())
      if (sRes.ok) {
        const settings = await sRes.json()
        setAutoQuarantine(Boolean(settings.enable_auto_quarantine))
      }
      setError(null)
    } catch (err) {
      setError(`Unable to reach LifeShield Agent at ${API_BASE}: ${err.message}`)
    }
  }, [])

  useEffect(() => {
    fetchAll()
    if (!autoRefresh) return
    const id = setInterval(fetchAll, 5000)
    return () => clearInterval(id)
  }, [fetchAll, autoRefresh])

  const handleExplain = async (correlationId) => {
    setExplainingId(correlationId)
    try {
      const res = await fetch(`${API_BASE}/incidents/${correlationId}/explain?refresh=true`, {
        method: 'POST',
      })
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const data = await res.json()
      setExplanations((prev) => ({ ...prev, [correlationId]: data }))
    } catch (err) {
      setError(`Failed to generate explanation: ${err.message}`)
    } finally {
      setExplainingId(null)
    }
  }

  const handleToggleAutoQuarantine = async () => {
    try {
      const res = await fetch(`${API_BASE}/decision/auto-quarantine`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !autoQuarantine }),
      })
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const data = await res.json()
      setAutoQuarantine(Boolean(data.enable_auto_quarantine))
    } catch (err) {
      setError(`Failed to toggle auto-quarantine: ${err.message}`)
    }
  }

  const handleRestore = async (quarantineId) => {
    try {
      const res = await fetch(`${API_BASE}/quarantine/${quarantineId}/restore`, {
        method: 'POST',
      })
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      fetchAll()
    } catch (err) {
      setError(`Failed to restore file: ${err.message}`)
    }
  }

  const handleManualQuarantine = async (filePath, reason, correlationId) => {
    try {
      const res = await fetch(`${API_BASE}/quarantine`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          file_path: filePath,
          reason: reason || 'User-requested quarantine from console',
          correlation_id: correlationId || null,
        }),
      })
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      fetchAll()
    } catch (err) {
      setError(`Failed to quarantine file: ${err.message}`)
    }
  }

  return (
    <div className="container">
      <header className="header">
        <div className="title">
          <h1>LifeShield Security Console</h1>
          <p>Local-first, privacy-preserving AI endpoint telemetry &amp; attack chain monitor</p>
        </div>
        <div className="controls">
          <label style={{ fontSize: '0.85rem', color: 'var(--muted)' }}>
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
            />{' '}
            Auto-refresh (5s)
          </label>
          <button className="primary" onClick={fetchAll}>Refresh Now</button>
        </div>
      </header>

      {error && <div className="error-banner">{error}</div>}

      <section className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Agent Status</div>
          <div className="kpi-value" style={{ color: health ? 'var(--low)' : 'var(--critical)' }}>
            {health ? health.status.toUpperCase() : 'OFFLINE'}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Stored Events</div>
          <div className="kpi-value">{health?.stored_events ?? 0}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Threats Detected</div>
          <div className="kpi-value" style={{ color: 'var(--high)' }}>
            {health?.total_threats ?? 0}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Correlated Incidents</div>
          <div className="kpi-value" style={{ color: 'var(--accent)' }}>
            {health?.total_incidents ?? incidents.length}
          </div>
        </div>
      </section>

      <nav className="tabs">
        <button
          className={`tab ${activeTab === 'incidents' ? 'active' : ''}`}
          onClick={() => setActiveTab('incidents')}
        >
          Attack Chains ({incidents.length})
        </button>
        <button
          className={`tab ${activeTab === 'events' ? 'active' : ''}`}
          onClick={() => setActiveTab('events')}
        >
          Event Stream ({events.length})
        </button>
        <button
          className={`tab ${activeTab === 'decisions' ? 'active' : ''}`}
          onClick={() => setActiveTab('decisions')}
        >
          Decisions &amp; Quarantine ({quarantine.length})
        </button>
      </nav>

      <main className="panel">
        {activeTab === 'incidents' && (
          <div>
            {incidents.length === 0 ? (
              <p style={{ color: 'var(--muted)' }}>No correlated attack chains recorded yet.</p>
            ) : (
              incidents.map((inc) => {
                const exp = explanations[inc.correlation_id]
                return (
                  <div className="incident-card" key={inc.correlation_id}>
                    <div className="incident-header">
                      <div>
                        <strong>{inc.title}</strong>
                        <div style={{ marginTop: 6 }}>
                          {(inc.stages || []).map((st) => (
                            <span className="stage-pill" key={st}>{st}</span>
                          ))}
                        </div>
                      </div>
                      <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
                        <span className={`badge ${inc.severity}`}>
                          {inc.severity} ({Number(inc.max_risk_score).toFixed(2)})
                        </span>
                        <button
                          onClick={() => handleExplain(inc.correlation_id)}
                          disabled={explainingId === inc.correlation_id}
                        >
                          {explainingId === inc.correlation_id ? 'Explaining...' : 'Explain with AI'}
                        </button>
                      </div>
                    </div>
                    {exp && (
                      <div className="explanation-box">
                        <div>{exp.explanation}</div>
                        <div style={{ marginTop: 6, fontSize: '0.75rem', color: 'var(--muted)' }}>
                          Source: {exp.provider} ({exp.model})
                        </div>
                      </div>
                    )}
                  </div>
                )
              })
            )}
          </div>
        )}

        {activeTab === 'events' && (
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Type</th>
                <th>Source</th>
                <th>User</th>
                <th>Process</th>
                <th>Correlation ID</th>
              </tr>
            </thead>
            <tbody>
              {events.map((ev) => (
                <tr key={ev.event_id}>
                  <td>{new Date(ev.timestamp).toLocaleTimeString()}</td>
                  <td><code>{ev.event_type}</code></td>
                  <td>{ev.source}</td>
                  <td>{ev.user || '-'}</td>
                  <td>{ev.process || '-'}</td>
                  <td><code>{ev.correlation_id ? ev.correlation_id.slice(0, 8) : '-'}</code></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        {activeTab === 'decisions' && (
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
              <h3 style={{ margin: 0 }}>Quarantined Files</h3>
              <button
                className={autoQuarantine ? 'primary' : ''}
                onClick={handleToggleAutoQuarantine}
              >
                Auto-Quarantine: {autoQuarantine ? 'ENABLED' : 'DISABLED (Manual Only)'}
              </button>
            </div>
            {quarantine.length === 0 ? (
              <p style={{ color: 'var(--muted)' }}>No files currently quarantined.</p>
            ) : (
              <table style={{ marginBottom: 24 }}>
                <thead>
                  <tr>
                    <th>Original Path</th>
                    <th>Status</th>
                    <th>Reason</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {quarantine.map((q) => (
                    <tr key={q.quarantine_id}>
                      <td><code>{q.original_path}</code></td>
                      <td>{q.status}</td>
                      <td>{q.reason}</td>
                      <td>
                        {q.status === 'QUARANTINED' && (
                          <button onClick={() => handleRestore(q.quarantine_id)}>Restore</button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            <h3>Recent Policy Decisions</h3>
            <table>
              <thead>
                <tr>
                  <th>Action</th>
                  <th>Severity</th>
                  <th>Risk Score</th>
                  <th>Reason</th>
                  <th>Notified</th>
                  <th>Quarantined</th>
                  <th>Manual Action</th>
                </tr>
              </thead>
              <tbody>
                {decisions.map((d) => {
                  const filePath = d.details?.file_path
                  return (
                    <tr key={d.decision_id}>
                      <td><strong>{d.action}</strong></td>
                      <td><span className={`badge ${d.severity}`}>{d.severity}</span></td>
                      <td>{Number(d.risk_score).toFixed(2)}</td>
                      <td>{d.reason}</td>
                      <td>{d.notified ? 'Yes' : 'No'}</td>
                      <td>{d.quarantined ? 'Yes' : 'No'}</td>
                      <td>
                        {filePath && !d.quarantined && (
                          <button onClick={() => handleManualQuarantine(filePath, d.reason, d.correlation_id)}>
                            Quarantine File
                          </button>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </main>
    </div>
  )
}
