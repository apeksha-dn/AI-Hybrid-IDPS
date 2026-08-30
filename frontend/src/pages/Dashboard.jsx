import { Activity, ShieldCheck, ShieldAlert, ShieldBan, Cpu, Wifi, Radar, MailWarning } from 'lucide-react';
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
  const { data: spoofing } = usePolling(() => api.spoofingStatus(5), 5000);

  const modelsLoaded = models ? Object.values(models.models).filter((m) => m.loaded).length : 0;
  const modelsTotal = models ? Object.keys(models.models).length : 0;
  const anomalyLoaded = models?.models?.anomaly?.loaded;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Dashboard</h1>
          <div className="page-subtitle">Live overview of traffic, detections, and system health</div>
        </div>
      </div>

      <div style={{ marginBottom: 24 }}>
        <div className="eyebrow" style={{ marginBottom: 8 }}>Threat pulse — last 60 events</div>
        <ThreatPulse events={events || []} />
      </div>

      <div className="grid grid-4" style={{ marginBottom: 24 }}>
        <StatCard label="Total events" value={stats?.total_events ?? '—'} icon={Activity} accent="var(--signal-violet)" />
        <StatCard label="Normal traffic" value={stats?.normal_traffic ?? '—'} icon={ShieldCheck} accent="var(--signal-cyan)" />
        <StatCard label="Attacks detected" value={stats?.attacks_detected ?? '—'} icon={ShieldAlert} accent="var(--signal-amber)" />
        <StatCard label="Blocked" value={stats?.blocked_events ?? '—'} icon={ShieldBan} accent="var(--signal-red)" />
      </div>

      <div className="grid grid-4" style={{ marginBottom: 24 }}>
        <StatCard
          label="Active detectors"
          value={`${modelsLoaded} / ${modelsTotal}`}
          sublabel={modelsLoaded === 0 ? 'No models trained yet' : 'ML models loaded'}
          icon={Cpu}
        />
        <StatCard
          label="Active flows"
          value={status?.active_flows ?? '—'}
          sublabel="Tracked in memory"
          icon={Wifi}
        />
        <StatCard
          label="ARP alerts"
          value={spoofing?.recent_arp_alerts?.length ?? 0}
          sublabel="Most recent 5"
          icon={Radar}
        />
        <StatCard
          label="DNS alerts"
          value={spoofing?.recent_dns_alerts?.length ?? 0}
          sublabel="Most recent 5"
          icon={MailWarning}
        />
      </div>

      {!anomalyLoaded && (
        <div className="panel" style={{ marginBottom: 24, borderColor: 'var(--signal-amber)' }}>
          <div className="section-title" style={{ color: 'var(--signal-amber)' }}>Anomaly detector not trained</div>
          <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>
            Signature rules and spoofing detection are still active. Run the training pipeline against the
            real CIC-IDS-2017 dataset to enable ML and anomaly detection — see TRAINING.md.
          </div>
        </div>
      )}

      <div className="panel">
        <div className="section-title">Recent events</div>
        <EventsTable events={(events || []).slice(0, 10)} />
      </div>
    </div>
  );
}
