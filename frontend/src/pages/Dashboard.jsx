import {
  Activity,
  ShieldCheck,
  ShieldAlert,
  ShieldBan,
  Cpu,
  Wifi,
  Radar,
  MailWarning,
} from 'lucide-react';

import { api } from '../api';
import { usePolling } from '../hooks/usePolling';
import ThreatPulse from '../components/ThreatPulse';
import StatCard from '../components/StatCard';
import EventsTable from '../components/EventsTable';

export default function Dashboard() {
  const { data: stats } = usePolling(() => api.statistics(), 4000);
  const { data: events } = usePolling(() => api.events({ limit: 60 }), 4000);
  const { data: status } = usePolling(() => api.status(), 5000);
  const { data: models } = usePolling(() => api.models(), 8000);
  const { data: spoofing } = usePolling(
    () => api.spoofingStatus(5),
    5000
  );

  const modelsLoaded = models
    ? Object.values(models.models).filter((m) => m.loaded).length
    : 0;

  const modelsTotal = models
    ? Object.keys(models.models).length
    : 0;

  const anomalyLoaded = models?.models?.anomaly?.loaded;

  const arpAlerts = spoofing?.recent_arp_alerts || [];
  const dnsAlerts = spoofing?.recent_dns_alerts || [];

  return (
    <div>
      {/* =========================================================
          HEADER
      ========================================================= */}
      <div className="page-header">
        <div>
          <h1 className="page-title">Dashboard</h1>

          <div className="page-subtitle">
            Live overview of traffic, detections, and system health
          </div>
        </div>
      </div>

      {/* =========================================================
          HISTORICAL DATA NOTICE
      ========================================================= */}
      <div
        className="panel"
        style={{
          marginBottom: 24,
          borderColor: 'var(--border-color)',
        }}
      >
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 20,
            flexWrap: 'wrap',
          }}
        >
          <div>
            <div className="section-title">
              Recorded event statistics
            </div>

            <div
              style={{
                marginTop: 5,
                fontSize: 12,
                color: 'var(--text-muted)',
                lineHeight: 1.5,
              }}
            >
              Historical totals from events stored in the SQLite
              database. These values are not a count of traffic currently
              occurring on the network.
            </div>
          </div>

          <div
            style={{
              padding: '6px 10px',
              borderRadius: 5,
              background: 'rgba(255, 180, 60, 0.10)',
              color: 'var(--signal-amber)',
              fontSize: 11,
              fontWeight: 700,
              letterSpacing: '0.04em',
            }}
          >
            PREVENTION: DRY-RUN
          </div>
        </div>
      </div>

      {/* =========================================================
          THREAT PULSE
      ========================================================= */}
      <div style={{ marginBottom: 24 }}>
        <div className="eyebrow" style={{ marginBottom: 8 }}>
          Recent event activity — last 60 recorded events
        </div>

        <ThreatPulse events={events || []} />
      </div>

      {/* =========================================================
          HISTORICAL EVENT STATISTICS
      ========================================================= */}
      <div className="grid grid-4" style={{ marginBottom: 24 }}>
        <StatCard
          label="Recorded events"
          value={stats?.total_events ?? '—'}
          sublabel="All events stored in SQLite"
          icon={Activity}
          accent="var(--signal-violet)"
        />

        <StatCard
          label="Normal events"
          value={stats?.normal_traffic ?? '—'}
          sublabel="Events classified as normal"
          icon={ShieldCheck}
          accent="var(--signal-cyan)"
        />

        <StatCard
          label="Flagged events"
          value={stats?.attacks_detected ?? '—'}
          sublabel="Events requiring attention"
          icon={ShieldAlert}
          accent="var(--signal-amber)"
        />

        <StatCard
  label="Block decisions"
  value="—"
  icon={ShieldBan}
/>
      </div>

      {/* =========================================================
          SYSTEM STATUS
      ========================================================= */}
      <div className="grid grid-4" style={{ marginBottom: 24 }}>
        <StatCard
          label="ML models loaded"
          value={`${modelsLoaded} / ${modelsTotal}`}
          sublabel="Trained model artifacts"
          icon={Cpu}
        />

        <StatCard
          label="Active flows"
          value={status?.active_flows ?? '—'}
          sublabel="Currently tracked in memory"
          icon={Wifi}
        />

        <StatCard
          label="Recent ARP alerts"
          value={arpAlerts.length}
          sublabel="Latest 5 stored alerts"
          icon={Radar}
        />

        <StatCard
          label="Recent DNS alerts"
          value={dnsAlerts.length}
          sublabel="Latest 5 stored alerts"
          icon={MailWarning}
        />
      </div>

      {/* =========================================================
          ANOMALY WARNING
      ========================================================= */}
      {!anomalyLoaded && (
        <div
          className="panel"
          style={{
            marginBottom: 24,
            borderColor: 'var(--signal-amber)',
          }}
        >
          <div
            className="section-title"
            style={{
              color: 'var(--signal-amber)',
            }}
          >
            Anomaly detector not trained
          </div>

          <div
            style={{
              fontSize: 13,
              color: 'var(--text-muted)',
            }}
          >
            Signature rules and spoofing detection are still active.
            Run the training pipeline against the real CIC-IDS-2017
            dataset to enable ML and anomaly detection — see
            TRAINING.md.
          </div>
        </div>
      )}

      {/* =========================================================
          ARP SPOOFING ALERTS
      ========================================================= */}
      <div className="panel" style={{ marginBottom: 24 }}>
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            marginBottom: 16,
          }}
        >
          <div>
            <div className="section-title">
              ARP Spoofing Alerts
            </div>

            <div
              style={{
                fontSize: 12,
                color: 'var(--text-muted)',
                marginTop: 4,
              }}
            >
              Recently detected ARP cache poisoning indicators
            </div>
          </div>

          <div
            style={{
              fontSize: 12,
              color: arpAlerts.length
                ? 'var(--signal-red)'
                : 'var(--signal-cyan)',
              fontWeight: 600,
            }}
          >
            {arpAlerts.length} recent alert
            {arpAlerts.length !== 1 ? 's' : ''}
          </div>
        </div>

        {arpAlerts.length === 0 ? (
          <div className="empty-state">
            No ARP spoofing alerts recorded.
          </div>
        ) : (
          <div
            style={{
              display: 'flex',
              flexDirection: 'column',
              gap: 12,
            }}
          >
            {arpAlerts.map((alert) => (
              <div
                key={alert.alert_id}
                style={{
                  border: '1px solid var(--border-color)',
                  borderRadius: 8,
                  padding: 16,
                  background: 'var(--surface-2)',
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    marginBottom: 14,
                  }}
                >
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 10,
                    }}
                  >
                    <Radar
                      size={18}
                      color="var(--signal-red)"
                    />

                    <span
                      style={{
                        fontWeight: 700,
                        color: 'var(--signal-red)',
                      }}
                    >
                      ARP SPOOFING DETECTED
                    </span>
                  </div>

                  <span
                    style={{
                      padding: '4px 8px',
                      borderRadius: 4,
                      background: 'rgba(255, 80, 80, 0.12)',
                      color: 'var(--signal-red)',
                      fontSize: 11,
                      fontWeight: 700,
                    }}
                  >
                    {alert.severity}
                  </span>
                </div>

                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns:
                      'repeat(auto-fit, minmax(180px, 1fr))',
                    gap: 14,
                    marginBottom: 14,
                  }}
                >
                  <div>
                    <div className="eyebrow">Affected IP</div>
                    <div className="mono-cell">
                      {alert.affected_ip || '—'}
                    </div>
                  </div>

                  <div>
                    <div className="eyebrow">Source IP</div>
                    <div className="mono-cell">
                      {alert.source_ip || '—'}
                    </div>
                  </div>

                  <div>
                    <div className="eyebrow">Previous MAC</div>
                    <div className="mono-cell">
                      {alert.previous_mac || '—'}
                    </div>
                  </div>

                  <div>
                    <div className="eyebrow">Observed MAC</div>
                    <div className="mono-cell">
                      {alert.observed_mac || '—'}
                    </div>
                  </div>

                  <div>
                    <div className="eyebrow">Database ID</div>
                    <div className="mono-cell">
                      #{alert.alert_id}
                    </div>
                  </div>

                  <div>
                    <div className="eyebrow">Recorded At</div>
                    <div className="mono-cell">
                      {new Date(alert.timestamp).toLocaleString()}
                    </div>
                  </div>
                </div>

                <div
                  style={{
                    padding: 12,
                    borderRadius: 6,
                    background: 'var(--surface-1)',
                    border: '1px solid var(--border-color)',
                  }}
                >
                  <div
                    className="eyebrow"
                    style={{ marginBottom: 5 }}
                  >
                    Detection reason
                  </div>

                  <div
                    style={{
                      fontSize: 13,
                      color: 'var(--text-muted)',
                      lineHeight: 1.5,
                    }}
                  >
                    {alert.reason || 'No reason provided'}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* =========================================================
          DNS SPOOFING ALERTS
      ========================================================= */}
      <div className="panel" style={{ marginBottom: 24 }}>
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            marginBottom: 16,
          }}
        >
          <div>
            <div className="section-title">
              DNS Spoofing Alerts
            </div>

            <div
              style={{
                fontSize: 12,
                color: 'var(--text-muted)',
                marginTop: 4,
              }}
            >
              Recently detected suspicious DNS responses
            </div>
          </div>

          <div
            style={{
              fontSize: 12,
              color: dnsAlerts.length
                ? 'var(--signal-amber)'
                : 'var(--signal-cyan)',
              fontWeight: 600,
            }}
          >
            {dnsAlerts.length} recent alert
            {dnsAlerts.length !== 1 ? 's' : ''}
          </div>
        </div>

        {dnsAlerts.length === 0 ? (
          <div className="empty-state">
            No DNS spoofing alerts recorded.
          </div>
        ) : (
          <div
            style={{
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
            }}
          >
            {dnsAlerts.map((alert) => (
              <div
                key={alert.alert_id}
                style={{
                  border: '1px solid var(--border-color)',
                  borderRadius: 8,
                  padding: 14,
                  background: 'var(--surface-2)',
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    gap: 16,
                  }}
                >
                  <div>
                    <div
                      style={{
                        fontWeight: 700,
                        marginBottom: 6,
                      }}
                    >
                      DNS SPOOFING
                    </div>

                    <div className="mono-cell">
                      {alert.dns_query || 'Unknown query'}
                    </div>
                  </div>

                  <div
                    style={{
                      color: 'var(--signal-amber)',
                      fontWeight: 700,
                      fontSize: 11,
                    }}
                  >
                    {alert.severity}
                  </div>
                </div>

                                <div
                  style={{
                    marginTop: 10,
                    fontSize: 12,
                    color: 'var(--text-muted)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 6,
                  }}
                >
                  {alert.dns_expected && (
                    <div>
                      <strong>Expected IP:</strong>{' '}
                      <span className="mono-cell">
                        {alert.dns_expected}
                      </span>
                    </div>
                  )}

                  {alert.dns_observed && (
                    <div>
                      <strong>Observed IP:</strong>{' '}
                      <span className="mono-cell">
                        {alert.dns_observed}
                      </span>
                    </div>
                  )}

                  <div>{alert.reason}</div>
                
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* =========================================================
          RECENT EVENTS
      ========================================================= */}
      <div className="panel">
        <div className="section-title">
          Recent recorded events
        </div>

        <div
          style={{
            fontSize: 12,
            color: 'var(--text-muted)',
            marginBottom: 14,
          }}
        >
          Latest events stored by the detection engine.
        </div>

        <EventsTable
          events={(events || []).slice(0, 10)}
        />
      </div>
    </div>
  );
}