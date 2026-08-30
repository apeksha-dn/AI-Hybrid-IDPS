import { SEVERITY_COLOR } from '../api';
import './ThreatPulse.css';

/**
 * The dashboard's signature element: a scrolling strip of ticks representing
 * the most recent detection events, colored by severity and sized by risk
 * score. This is literally what the system does - inspect a stream of
 * traffic and score it - rendered as the stream itself, not a generic
 * hero graphic.
 */
export default function ThreatPulse({ events = [] }) {
  const recent = events.slice(0, 60);

  return (
    <div className="pulse">
      <div className="pulse-track">
        {recent.length === 0 && (
          <div className="pulse-empty">awaiting traffic&hellip;</div>
        )}
        {recent.map((e, i) => {
          const height = Math.max(14, Math.min(100, e.risk_score)) / 100 * 36 + 6;
          const color = SEVERITY_COLOR[e.severity] || 'var(--text-faint)';
          return (
            <div
              key={e.event_id ?? i}
              className="pulse-tick"
              style={{ height: `${height}px`, background: color }}
              title={`${e.severity} · risk ${e.risk_score} · ${e.decision}`}
            />
          );
        })}
      </div>
      <div className="pulse-baseline" />
    </div>
  );
}
