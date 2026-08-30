import { useState } from 'react';
import { api } from '../api';
import { usePolling } from '../hooks/usePolling';
import EventsTable from '../components/EventsTable';
import './EventsPage.css';

const SEVERITIES = ['', 'NORMAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
const DECISIONS = ['', 'ALLOW', 'ALERT', 'BLOCK'];

export default function EventsPage() {
  const [severity, setSeverity] = useState('');
  const [decision, setDecision] = useState('');

  const params = { limit: 100 };
  if (severity) params.severity = severity;
  if (decision) params.decision = decision;

  const { data: events, loading } = usePolling(() => api.events(params), 4000, [severity, decision]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Events</h1>
          <div className="page-subtitle">All stored detection events, filterable by severity and decision</div>
        </div>
      </div>

      <div className="filter-bar">
        <select className="filter-select" value={severity} onChange={(e) => setSeverity(e.target.value)}>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s || 'All severities'}</option>)}
        </select>
        <select className="filter-select" value={decision} onChange={(e) => setDecision(e.target.value)}>
          {DECISIONS.map((d) => <option key={d} value={d}>{d || 'All decisions'}</option>)}
        </select>
      </div>

      <div className="panel">
        <EventsTable events={events} loading={loading} />
      </div>
    </div>
  );
}
