import { useState, useEffect, useCallback, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { apiFetch } from '../../utils/api'
import { EVENTS } from '../../utils/events'

type DeployMode = 'mirror' | 'mta'

const initialMtaSettings = {
  mta_downstream_host: '',
  mta_downstream_port: '25',
  mta_outbound_host: '',
  mta_outbound_port: '25',
  mta_outbound_starttls: true,
  mta_inline_timeout_secs: '8',
  mta_local_domains: '',
  mta_trusted_upstream_cidrs: '',
  mta_starttls: true,
  mta_hostname: 'vigilyx-mta',
  mta_max_connections: '100',
  mta_max_recipients: '50',
  mta_dlp_enabled: true,
}

type MtaSettings = typeof initialMtaSettings
type MtaField = keyof MtaSettings
type MtaDraft = Partial<MtaSettings>
type MtaPatch = Partial<Record<MtaField, string | number | boolean>>
type SaveState = { status: 'dirty' | 'saving' | 'saved' | 'invalid' | 'error' | 'loadError'; message?: string }

const mtaFields = Object.keys(initialMtaSettings) as MtaField[]
const numericBounds: Partial<Record<MtaField, readonly [number, number]>> = {
  mta_downstream_port: [1, 65535],
  mta_outbound_port: [1, 65535],
  mta_inline_timeout_secs: [1, 60],
  mta_max_connections: [1, 1000],
  mta_max_recipients: [1, 10000],
}

function makeMtaPatch(draft: MtaDraft): MtaPatch | null {
  const patch: MtaPatch = {}
  for (const field of mtaFields) {
    const value = draft[field]
    if (value === undefined) continue
    const bounds = numericBounds[field]
    if (bounds) {
      const parsed = value === '' ? NaN : Number(value)
      if (!Number.isInteger(parsed) || parsed < bounds[0] || parsed > bounds[1]) return null
      patch[field] = parsed
    } else {
      patch[field] = typeof value === 'string' ? value.trim() : value
    }
  }
  return patch
}

function readMtaFields(
  previous: MtaSettings,
  config: Record<string, unknown>,
  fields: MtaField[],
): MtaSettings {
  let settings = previous
  for (const field of fields) {
    const value = config[field]
    if (typeof previous[field] === 'boolean') {
      if (typeof value === 'boolean') settings = { ...settings, [field]: value }
    } else if (typeof value === 'string' || typeof value === 'number') {
      settings = { ...settings, [field]: String(value) }
    }
  }
  return settings
}

export default function DeploymentSettings() {
  const { t } = useTranslation()
  const [deployMode, setDeployMode] = useState<DeployMode>(
    () => (localStorage.getItem('vigilyx-deploy-mode') as DeployMode) || 'mirror'
  )
  const [deploySaving, setDeploySaving] = useState(false)
  const [deployModeLocked, setDeployModeLocked] = useState(false)
  const [mtaSettings, setMtaSettings] = useState(initialMtaSettings)
  const [configLoaded, setConfigLoaded] = useState(false)
  const [mtaSaveState, setMtaSaveState] = useState<SaveState | null>(null)

  // Detected services status
  const [detectedServices, setDetectedServices] = useState<{ sniffer_online: boolean; mta_online: boolean }>({ sniffer_online: false, mta_online: false })
  // MTA inline verdict distribution (from /api/system/status)
  const [mtaMetrics, setMtaMetrics] = useState<{ accepted: number; quarantined: number; rejected: number } | null>(null)
  const deployModeInitDone = useRef(false)

  // Mode-switch notice
  const [switchMsg, setSwitchMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null)
  const deployAutoSaveTimer = useRef<ReturnType<typeof setTimeout> | null>(null)
  const mtaPending = useRef<MtaDraft>({})
  const mtaSaving = useRef(false)

  const saveMtaConfig = useCallback(async function savePendingConfig() {
    if (mtaSaving.current || Object.keys(mtaPending.current).length === 0) return
    const submitted = mtaPending.current
    const patch = makeMtaPatch(submitted)
    if (!patch) {
      setMtaSaveState({ status: 'invalid' })
      return
    }

    mtaPending.current = {}
    mtaSaving.current = true
    setMtaSaveState({ status: 'saving' })
    let saved = false
    try {
      const res = await apiFetch('/api/config/deployment-mode', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
        keepalive: true,
      })
      const data = await res.json()
      if (!data.success) throw new Error(data.error || '')
      const updatedFields = mtaFields.filter(field => field in submitted && !(field in mtaPending.current))
      if (data.data?.mta_config) {
        setMtaSettings(previous => readMtaFields(previous, data.data.mta_config, updatedFields))
      }
      saved = true
      setMtaSaveState({ status: Object.keys(mtaPending.current).length ? 'dirty' : 'saved' })
    } catch (error) {
      mtaPending.current = { ...submitted, ...mtaPending.current }
      setMtaSaveState({ status: 'error', message: error instanceof Error ? error.message : undefined })
    } finally {
      mtaSaving.current = false
      if (saved && deployAutoSaveTimer.current === null) void savePendingConfig()
    }
  }, [])

  const flushMtaConfig = useCallback(() => {
    if (deployAutoSaveTimer.current !== null) clearTimeout(deployAutoSaveTimer.current)
    deployAutoSaveTimer.current = null
    void saveMtaConfig()
  }, [saveMtaConfig])

  useEffect(() => {
    window.addEventListener('pagehide', flushMtaConfig)
    return () => {
      window.removeEventListener('pagehide', flushMtaConfig)
      if (deployAutoSaveTimer.current !== null) flushMtaConfig()
    }
  }, [flushMtaConfig])

  const updateMtaField = <K extends MtaField,>(field: K, value: MtaSettings[K]) => {
    setMtaSettings(previous => ({ ...previous, [field]: value }))
    mtaPending.current = { ...mtaPending.current, [field]: value }
    setMtaSaveState({ status: 'dirty' })
    if (deployAutoSaveTimer.current !== null) clearTimeout(deployAutoSaveTimer.current)
    deployAutoSaveTimer.current = setTimeout(flushMtaConfig, 1500)
  }

  // Load the deployment mode from the API (initial load + periodic service-status refresh)
  useEffect(() => {
    const load = () => {
      apiFetch('/api/config/deployment-mode')
        .then(res => res.json())
        .then(data => {
          if (data.success && data.data) {
            // Set the mode only on first load; later polling only updates the service-status indicators
            if (!deployModeInitDone.current) {
              deployModeInitDone.current = true
              const m = data.data.mode as DeployMode
              if (m === 'mirror' || m === 'mta') setDeployMode(m)
              setDeployModeLocked(!!data.data.locked)
              const config = data.data.mta_config || {}
              setMtaSettings(previous => readMtaFields(previous, config, mtaFields))
              setConfigLoaded(true)
              setMtaSaveState(null)
            }
            // Always keep service online/offline state updated
            if (data.data.detected_services) setDetectedServices(data.data.detected_services)
          } else {
            throw new Error(data.error || '')
          }
        })
        .catch(() => {
          if (!deployModeInitDone.current) setMtaSaveState({ status: 'loadError' })
        })
      // MTA inline verdict distribution (polled alongside service status)
      apiFetch('/api/system/status')
        .then(res => res.json())
        .then(data => {
          const mta = data?.data?.mta
          if (mta && mta.online) {
            setMtaMetrics({
              accepted: mta.accepted ?? 0,
              quarantined: mta.quarantined ?? 0,
              rejected: mta.rejected ?? 0,
            })
          } else {
            setMtaMetrics(null)
          }
        })
        .catch(() => setMtaMetrics(null))
    }
    load()
    const timer = setInterval(load, 15000)
    return () => clearInterval(timer)
  }, [])

  // Save the requested mode; the service topology changes only after redeployment.
  const switchDeployMode = useCallback(async (mode: DeployMode) => {
    const previousMode = deployMode
    setDeployMode(mode)
    localStorage.setItem('vigilyx-deploy-mode', mode)
    setDeploySaving(true)
    setSwitchMsg(null)
    try {
      const res = await apiFetch('/api/config/deployment-mode', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode }),
      })
      const data = await res.json()
      if (data.success) {
        if (data.data?.detected_services) setDetectedServices(data.data.detected_services)
        window.dispatchEvent(new CustomEvent(EVENTS.DEPLOY_MODE_CHANGED, { detail: mode }))
        setSwitchMsg({
          type: 'success',
          text: t(mode === 'mta'
            ? 'settings.deployment.modeSavedMtaNeedsRedeploy'
            : 'settings.deployment.modeSavedMirrorNeedsRedeploy'),
        })
      } else {
        setSwitchMsg({ type: 'error', text: data.error || t('settings.deployment.switchFailed') })
        setDeployMode(previousMode)
        localStorage.setItem('vigilyx-deploy-mode', previousMode)
      }
    } catch {
      setSwitchMsg({ type: 'error', text: t('settings.deployment.networkError') })
      setDeployMode(previousMode)
      localStorage.setItem('vigilyx-deploy-mode', previousMode)
    } finally {
      setDeploySaving(false)
      setTimeout(() => setSwitchMsg(null), 6000)
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [deployMode, t])

  return (
    <div className="s-section-content">
      <div className="s-section-title-block">
        <h2 className="s-section-title-row">
          <span className="s-section-icon">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <rect x="2" y="2" width="20" height="8" rx="2" ry="2"/><rect x="2" y="14" width="20" height="8" rx="2" ry="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/>
            </svg>
          </span>
          {t('settings.deployment.title')}
        </h2>
        <p className="s-section-subtitle">{t('settings.deployment.subtitle')}</p>
      </div>

      {/* Operating mode */}
      <div className="s-setting-group">
        <div className="s-setting-group-header">{t('settings.deployment.operatingMode')}</div>
        {deployModeLocked && (
          <div style={{ margin: '0 12px 8px', padding: '8px 12px', borderRadius: 8, fontSize: 12, background: 'rgba(234,179,8,0.08)', border: '1px solid rgba(234,179,8,0.2)', color: '#eab308' }}>
            {t('settings.deployment.modeLocked', { mode: deployMode })}
          </div>
        )}
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, padding: '0 12px 12px' }}>
          {([
            { mode: 'mirror' as DeployMode, title: t('settings.deployment.mirrorTitle'), desc: t('settings.deployment.mirrorDesc'), online: detectedServices.sniffer_online, color: '#3b82f6' },
            { mode: 'mta' as DeployMode, title: t('settings.deployment.mtaTitle'), desc: t('settings.deployment.mtaDesc'), online: detectedServices.mta_online, color: '#f97316' },
          ]).map(card => {
            const active = deployMode === card.mode
            return (
              <div
                key={card.mode}
                onClick={() => !active && configLoaded && !deploySaving && !deployModeLocked && switchDeployMode(card.mode)}
                style={{
                  padding: '14px 16px', borderRadius: 12, cursor: active ? 'default' : 'pointer',
                  border: `1.5px solid ${active ? card.color + '60' : 'var(--border-muted)'}`,
                  background: active ? card.color + '08' : 'transparent',
                  transition: 'all 0.2s ease',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 4 }}>
                  <span style={{ fontSize: 14, fontWeight: 600, color: 'var(--text-primary)' }}>{card.title}</span>
                  <span style={{
                    fontSize: 9, fontWeight: 600, padding: '2px 8px', borderRadius: 4,
                    background: card.online ? 'rgba(34,197,94,0.12)' : 'rgba(255,255,255,0.04)',
                    color: card.online ? '#22c55e' : 'var(--text-tertiary)',
                  }}>{card.online ? t('settings.deployment.running') : t('settings.deployment.notRunning')}</span>
                </div>
                <div style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>{card.desc}</div>
              </div>
            )
          })}
        </div>
      </div>

      {/* Status mismatch notice */}
      {!deploySaving && !switchMsg && ((deployMode === 'mta' && !detectedServices.mta_online) || (deployMode === 'mirror' && !detectedServices.sniffer_online)) && (
        <div style={{ padding: '10px 16px', borderRadius: 10, fontSize: 12, background: 'rgba(234,179,8,0.08)', border: '1px solid rgba(234,179,8,0.2)', color: '#eab308', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <span>{t('settings.deployment.modeMismatch')}</span>
        </div>
      )}

      {/* Switch-result notice */}
      {deploySaving && (
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '12px 16px', borderRadius: 10, background: 'rgba(34,211,238,0.06)', border: '1px solid rgba(34,211,238,0.2)', fontSize: 13, color: '#67e8f9' }}>
          <span className="grok-spinner" /> {t('settings.deployment.switchingMode')}
        </div>
      )}
      {switchMsg && (
        <div style={{ padding: '12px 16px', borderRadius: 10, fontSize: 13, background: switchMsg.type === 'success' ? 'rgba(34,197,94,0.08)' : 'rgba(239,68,68,0.08)', border: '1px solid ' + (switchMsg.type === 'success' ? 'rgba(34,197,94,0.25)' : 'rgba(239,68,68,0.25)'), color: switchMsg.type === 'success' ? '#22c55e' : '#ef4444' }}>
          {switchMsg.type === 'success' ? '\u2713 ' : '\u2717 '}{switchMsg.text}
        </div>
      )}

      {/* Sniffer NIC configuration (shown only in mirror mode) */}
      {deployMode === 'mirror' && (
      <div className="s-setting-group">
        <div className="s-setting-group-header" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span>{t('settings.deployment.snifferNicConfig')}</span>
          {detectedServices.sniffer_online && <span style={{ fontSize: 9, padding: '2px 6px', borderRadius: 4, background: 'rgba(59,130,246,0.12)', color: '#3b82f6', fontWeight: 700 }}>{t('settings.deployment.running')}</span>}
        </div>
          <div style={{ padding: '0 16px 8px', fontSize: 11, color: 'var(--text-tertiary)', opacity: 0.8 }}>{t('settings.deployment.envVarNote')}</div>

          <div className="s-setting-row">
            <div className="s-setting-info">
              <span className="s-setting-label">{t('settings.deployment.listenInterface')}</span>
              <span className="s-setting-desc">{t('settings.deployment.listenInterfaceDesc')}</span>
            </div>
            <code style={{ fontSize: 12, fontFamily: 'var(--font-mono)', color: 'var(--text-tertiary)' }}>eth0</code>
          </div>

          <div className="s-setting-row">
            <div className="s-setting-info">
              <span className="s-setting-label">{t('settings.deployment.captureMode')}</span>
              <span className="s-setting-desc">{t('settings.deployment.captureModeDesc')}</span>
            </div>
            <span style={{ fontSize: 12, fontFamily: 'var(--font-mono)', color: 'var(--text-tertiary)', padding: '6px 12px', background: 'rgba(255,255,255,0.03)', borderRadius: 6, border: '1px solid var(--border-muted)' }}>{t('settings.deployment.captureModeDefault')}</span>
          </div>

          <div className="s-setting-row">
            <div className="s-setting-info">
              <span className="s-setting-label">{t('settings.deployment.protocolPorts')}</span>
              <span className="s-setting-desc">{t('settings.deployment.protocolPortsDesc')}</span>
            </div>
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              {[
                { proto: 'SMTP', ports: '25,465,587,2525,2526' },
                { proto: 'POP3', ports: '110,995' },
                { proto: 'IMAP', ports: '143,993' },
              ].map(p => (
                <span key={p.proto} style={{ fontSize: 10, fontFamily: 'var(--font-mono)', fontWeight: 600, padding: '3px 8px', borderRadius: 5, background: 'rgba(59,130,246,0.08)', color: '#3b82f6', border: '1px solid rgba(59,130,246,0.12)' }}>
                  {p.proto} {p.ports}
                </span>
              ))}
            </div>
          </div>

      </div>
      )}

      {/* MTA gateway configuration (shown only in MTA mode) */}
      {deployMode === 'mta' && (<>
      <div className="s-setting-group">
        <div className="s-setting-group-header" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span>{t('settings.deployment.mtaGatewayConfig')}</span>
          {detectedServices.mta_online && <span style={{ fontSize: 9, padding: '2px 6px', borderRadius: 4, background: 'rgba(249,115,22,0.12)', color: '#f97316', fontWeight: 700 }}>{t('settings.deployment.running')}</span>}
        </div>

        {/* Inline verdict distribution (only while the MTA is online) */}
        {detectedServices.mta_online && mtaMetrics && (
          <div style={{ padding: '0 12px 12px' }}>
            <div style={{ fontSize: 11, color: 'var(--text-tertiary)', marginBottom: 6 }}>{t('settings.deployment.verdictMetrics')}</div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 1, background: 'var(--border-muted)', borderRadius: 'var(--radius-md)', overflow: 'hidden' }}>
              {([
                { label: t('settings.deployment.metricAccepted'), value: mtaMetrics.accepted, color: '#22c55e' },
                { label: t('settings.deployment.metricQuarantined'), value: mtaMetrics.quarantined, color: '#f97316' },
                { label: t('settings.deployment.metricRejected'), value: mtaMetrics.rejected, color: '#ef4444' },
              ]).map(m => (
                <div key={m.label} className="db-stats-cell">
                  <span className="db-stats-num" style={{ color: m.color }}>{m.value.toLocaleString()}</span>
                  <span className="db-stats-label">{m.label}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        <fieldset disabled={!configLoaded} style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0', padding: '0' }}>
          <div className="s-setting-row">
            <div className="s-setting-info"><span className="s-setting-label">{t('settings.deployment.downstreamMta')}</span></div>
            <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
              <input className="s-input" style={{ width: 140, textAlign: 'center', fontFamily: 'var(--font-mono)', fontSize: 12 }}
                aria-label={t('settings.deployment.downstreamMta')} value={mtaSettings.mta_downstream_host} onChange={e => updateMtaField('mta_downstream_host', e.target.value)}
                placeholder="192.0.2.25" />
              <span style={{ color: 'var(--text-tertiary)', fontSize: 12 }}>:</span>
              <input className="s-input" style={{ width: 55, textAlign: 'center', fontFamily: 'var(--font-mono)', fontSize: 12 }}
                type="number" aria-label={t('settings.deployment.downstreamPort')} value={mtaSettings.mta_downstream_port} onChange={e => updateMtaField('mta_downstream_port', e.target.value)} />
            </div>
          </div>
          <div className="s-setting-row">
            <div className="s-setting-info">
              <span className="s-setting-label">{t('settings.deployment.localDomains')}</span>
              <span className="s-setting-desc" id="mta-local-domains-desc">{t('settings.deployment.localDomainsDesc')}</span>
            </div>
            <input className="s-input" style={{ width: 200, textAlign: 'center', fontFamily: 'var(--font-mono)', fontSize: 11 }}
              aria-label={t('settings.deployment.localDomains')} value={mtaSettings.mta_local_domains} aria-describedby="mta-local-domains-desc" onChange={e => updateMtaField('mta_local_domains', e.target.value)}
              placeholder="example.com" />
          </div>
        </div>

        <div className="s-setting-row">
          <div className="s-setting-info">
            <span className="s-setting-label">{t('settings.deployment.outboundRelay')}</span>
            <span className="s-setting-desc">{t('settings.deployment.outboundRelayDesc')}</span>
          </div>
          <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
            <input className="s-input" style={{ width: 180, textAlign: 'center', fontFamily: 'var(--font-mono)', fontSize: 12 }}
              aria-label={t('settings.deployment.outboundRelay')} value={mtaSettings.mta_outbound_host}
              onChange={e => updateMtaField('mta_outbound_host', e.target.value)}
              placeholder="smtp-relay.example.com" />
            <span style={{ color: 'var(--text-tertiary)', fontSize: 12 }}>:</span>
            <input className="s-input" style={{ width: 55, textAlign: 'center', fontFamily: 'var(--font-mono)', fontSize: 12 }}
              type="number" aria-label={t('settings.deployment.outboundPort')} value={mtaSettings.mta_outbound_port}
              onChange={e => updateMtaField('mta_outbound_port', e.target.value)} />
            <label style={{ display: 'flex', alignItems: 'center', gap: 5, cursor: 'pointer', marginLeft: 4 }}>
              <input type="checkbox" checked={mtaSettings.mta_outbound_starttls}
                onChange={e => updateMtaField('mta_outbound_starttls', e.target.checked)} />
              <span style={{ fontSize: 11 }}>{t('settings.deployment.outboundStarttls')}</span>
            </label>
          </div>
        </div>

        <div className="s-setting-row">
          <div className="s-setting-info">
            <span className="s-setting-label">{t('settings.deployment.trustedUpstreams')}</span>
            <span className="s-setting-desc">{t('settings.deployment.trustedUpstreamsDesc')}</span>
          </div>
          <input
            className="s-input"
            style={{ width: 260, textAlign: 'center', fontFamily: 'var(--font-mono)', fontSize: 11 }}
            aria-label={t('settings.deployment.trustedUpstreams')} value={mtaSettings.mta_trusted_upstream_cidrs}
            onChange={e => updateMtaField('mta_trusted_upstream_cidrs', e.target.value)}
            placeholder={t('settings.deployment.trustedUpstreamsPlaceholder')}
          />
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0' }}>
          <div className="s-setting-row">
            <div className="s-setting-info"><span className="s-setting-label">{t('settings.deployment.detectionTimeout')}</span></div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
              <input className="s-input" style={{ width: 55, textAlign: 'center', fontFamily: 'var(--font-mono)', fontSize: 12 }}
                type="number" aria-label={t('settings.deployment.detectionTimeout')} value={mtaSettings.mta_inline_timeout_secs} onChange={e => updateMtaField('mta_inline_timeout_secs', e.target.value)} />
              <span style={{ fontSize: 11, color: 'var(--text-tertiary)' }}>{t('settings.deployment.seconds')}</span>
            </div>
          </div>
          <div className="s-setting-row">
            <div className="s-setting-info">
              <span className="s-setting-label">{t('settings.deployment.failurePolicy')}</span>
              <span className="s-setting-desc">{t('settings.deployment.requireInspection')}</span>
            </div>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0' }}>
          <div className="s-setting-row">
            <div className="s-setting-info"><span className="s-setting-label">{t('settings.deployment.downstreamStarttls')}</span></div>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
              <input type="checkbox" aria-label={t('settings.deployment.downstreamStarttls')} checked={mtaSettings.mta_starttls}
                onChange={e => updateMtaField('mta_starttls', e.target.checked)} />
              <span style={{ fontSize: 11, color: mtaSettings.mta_starttls ? 'var(--accent-emerald)' : 'var(--text-tertiary)' }}>
                {mtaSettings.mta_starttls ? t('settings.deployment.enabled') : t('settings.deployment.disabled')}
              </span>
            </label>
          </div>
          <div className="s-setting-row">
            <div className="s-setting-info"><span className="s-setting-label">{t('settings.deployment.outboundDlp')}</span></div>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
              <input type="checkbox" aria-label={t('settings.deployment.outboundDlp')} checked={mtaSettings.mta_dlp_enabled}
                onChange={e => updateMtaField('mta_dlp_enabled', e.target.checked)} />
              <span style={{ fontSize: 11, color: mtaSettings.mta_dlp_enabled ? 'var(--accent-emerald)' : 'var(--text-tertiary)' }}>
                {mtaSettings.mta_dlp_enabled ? t('settings.deployment.enabled') : t('settings.deployment.disabled')}
              </span>
            </label>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0' }}>
          <div className="s-setting-row">
            <div className="s-setting-info"><span className="s-setting-label">{t('settings.deployment.maxConnections')}</span></div>
            <input className="s-input" style={{ width: 70, textAlign: 'center', fontFamily: 'var(--font-mono)', fontSize: 12 }}
              type="number" aria-label={t('settings.deployment.maxConnections')} value={mtaSettings.mta_max_connections} onChange={e => updateMtaField('mta_max_connections', e.target.value)} />
          </div>
          <div className="s-setting-row">
            <div className="s-setting-info"><span className="s-setting-label">{t('settings.deployment.hostname')}</span></div>
            <input className="s-input" style={{ width: 140, textAlign: 'center', fontFamily: 'var(--font-mono)', fontSize: 12 }}
              aria-label={t('settings.deployment.hostname')} value={mtaSettings.mta_hostname} onChange={e => updateMtaField('mta_hostname', e.target.value)}
              placeholder="vigilyx-mta" />
          </div>
        </div>

        <div className="s-setting-row">
          <div className="s-setting-info">
            <span className="s-setting-label">{t('settings.deployment.maxRecipients')}</span>
            <span className="s-setting-desc" id="mta-max-recipients-desc">{t('settings.deployment.maxRecipientsDesc')}</span>
          </div>
          <input
            className="s-input"
            style={{ width: 90, textAlign: 'center', fontFamily: 'var(--font-mono)', fontSize: 12 }}
            type="number"
            min={1}
            max={10000}
            step={1}
            aria-label={t('settings.deployment.maxRecipients')} value={mtaSettings.mta_max_recipients}
            aria-describedby="mta-max-recipients-desc"
            onChange={e => updateMtaField('mta_max_recipients', e.target.value)}
          />
        </div>
        </fieldset>
      </div>
      </>)}

      {mtaSaveState?.status === 'saved' && (
        <div className="s-deploy-success" role="status" style={{ marginTop: 12 }}>
          {t('settings.deployment.configSaved')}
        </div>
      )}
      {mtaSaveState?.status === 'saving' && (
        <div role="status" style={{ marginTop: 12 }}>{t('settings.saving')}</div>
      )}
      {mtaSaveState?.status === 'dirty' && (
        <button type="button" className="s-btn-primary" onClick={flushMtaConfig}>
          {t('settings.deployment.saveNow')}
        </button>
      )}
      {mtaSaveState && ['error', 'invalid', 'loadError'].includes(mtaSaveState.status) && (
        <div role="alert" style={{ color: '#ef4444', marginTop: 12 }}>
          {mtaSaveState.message || t(
            mtaSaveState.status === 'invalid' ? 'settings.deployment.invalidNumbers'
              : mtaSaveState.status === 'loadError' ? 'settings.deployment.configLoadFailed'
                : 'settings.saveFailed',
          )}
          {mtaSaveState.status === 'error' && (
            <button type="button" className="s-btn-ghost" onClick={flushMtaConfig}>
              {t('settings.deployment.retrySave')}
            </button>
          )}
        </div>
      )}
    </div>
  )
}
