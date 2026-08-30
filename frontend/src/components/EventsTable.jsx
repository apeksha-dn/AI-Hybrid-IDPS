import { SeverityBadge, DecisionBadge, PreventionStatusBadge } from './Badges';

export default function EventsTable({ events, loading }) {
  if (loading) {
    return <div className="empty-state">Loading events&hellip;</div>;
  }
  if (!events || events.length === 0) {
    return <div className="empty-state">No events recorded yet. Traffic will appear here as it's detected.</div>;
  }

  return (
    <table>
      <thead>
        <tr>
          <th>Time</th>
          <th>Source</th>
          <th>Destination</th>
          <th>Protocol</th>
          <th>Detector</th>
          <th>Risk</th>
          <th>Severity</th>
          <th>Decision</th>
          <th>Prevention</th>
        </tr>
      </thead>
      <tbody>
        {events.map((e) => (
          <tr key={e.event_id}>
            <td className="mono-cell">{new Date(e.timestamp).toLocaleTimeString()}</td>
            <td className="mono-cell">{e.source_ip ? `${e.source_ip}${e.source_port ? ':' + e.source_port : ''}` : '—'}</td>
            <td className="mono-cell">{e.destination_ip ? `${e.destination_ip}${e.destination_port ? ':' + e.destination_port : ''}` : '—'}</td>
            <td className="mono-cell">{e.protocol || '—'}</td>
            <td className="mono-cell">{e.detector}</td>
            <td className="mono-cell">{e.risk_score}</td>
            <td><SeverityBadge severity={e.severity} /></td>
            <td><DecisionBadge decision={e.decision} /></td>
            <td><PreventionStatusBadge status={e.prevention_status} /></td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
