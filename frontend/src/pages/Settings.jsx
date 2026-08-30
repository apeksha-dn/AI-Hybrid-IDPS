import { api } from '../api';
import { usePolling } from '../hooks/usePolling';

export default function Settings() {
  const { data: config } = usePolling(() => api.config(), 10000);

  if (!config) return <div className="empty-state">Loading configuration&hellip;</div>;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Settings</h1>
          <div className="page-subtitle">
            Read-only view of config/config.yaml. Edit that file and restart the API to change these.
          </div>
        </div>
      </div>

      <div className="grid grid-2">
        <div className="panel">
          <div className="section-title">Risk engine weights</div>
          {Object.entries(config.risk_engine.weights).map(([k, v]) => (
            <div className="model-detail-row" key={k}><span>{k}</span><span className="mono-cell">{v}</span></div>
          ))}
        </div>

        <div className="panel">
          <div className="section-title">Decision thresholds</div>
          {Object.entries(config.risk_engine.decision_thresholds).map(([k, v]) => (
            <div className="model-detail-row" key={k}><span>{k}</span><span className="mono-cell">{v}</span></div>
          ))}
          <div className="section-title" style={{ marginTop: 18 }}>Severity thresholds</div>
          {Object.entries(config.risk_engine.severity_thresholds).map(([k, v]) => (
            <div className="model-detail-row" key={k}><span>{k}</span><span className="mono-cell">{v}</span></div>
          ))}
        </div>

        <div className="panel">
          <div className="section-title">Prevention</div>
          <div className="model-detail-row"><span>Mode</span><span className="mono-cell">{config.prevention.mode}</span></div>
          <div className="model-detail-row"><span>Dry run</span><span className="mono-cell">{String(config.prevention.dry_run)}</span></div>
          <div className="model-detail-row"><span>Block backend</span><span className="mono-cell">{config.prevention.block_backend}</span></div>
          <div style={{ marginTop: 12, fontSize: 12, color: 'var(--text-faint)', lineHeight: 1.5 }}>
            {config.prevention.dry_run
              ? 'Real blocking is disabled. BLOCK decisions are logged only.'
              : 'Real blocking is enabled — this system can execute firewall rules.'}
          </div>
        </div>

        <div className="panel">
          <div className="section-title">Spoofing detection</div>
          <div className="model-detail-row"><span>ARP detection</span><span className="mono-cell">{String(config.arp_detection.enabled)}</span></div>
          <div className="model-detail-row"><span>Gateway IP</span><span className="mono-cell">{config.arp_detection.gateway_ip || 'not set'}</span></div>
          <div className="model-detail-row"><span>DNS detection</span><span className="mono-cell">{String(config.dns_detection.enabled)}</span></div>
        </div>
      </div>
    </div>
  );
}
