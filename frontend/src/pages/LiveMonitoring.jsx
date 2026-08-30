import { api } from '../api';
import { usePolling } from '../hooks/usePolling';
import ThreatPulse from '../components/ThreatPulse';
import EventsTable from '../components/EventsTable';

export default function LiveMonitoring() {
  const { data: events, loading } = usePolling(() => api.events({ limit: 100 }), 2500);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Live Monitoring</h1>
          <div className="page-subtitle">Refreshing every 2.5s via API polling</div>
        </div>
      </div>

      <div style={{ marginBottom: 24 }}>
        <ThreatPulse events={events || []} />
      </div>

      <div className="panel">
        <div className="section-title">Live event stream</div>
        <EventsTable events={events} loading={loading} />
      </div>
    </div>
  );
}
