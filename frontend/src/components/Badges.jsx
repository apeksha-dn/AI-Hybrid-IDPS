import { SEVERITY_COLOR, DECISION_COLOR } from '../api';

export function SeverityBadge({ severity }) {
  const color = SEVERITY_COLOR[severity] || 'var(--text-faint)';
  return (
    <span className="badge" style={{ color, background: `color-mix(in srgb, ${color} 14%, transparent)` }}>
      <span className="badge-dot" />
      {severity}
    </span>
  );
}

export function DecisionBadge({ decision }) {
  const color = DECISION_COLOR[decision] || 'var(--text-faint)';
  return (
    <span className="badge" style={{ color, background: `color-mix(in srgb, ${color} 14%, transparent)` }}>
      <span className="badge-dot" />
      {decision}
    </span>
  );
}

const PREVENTION_STATUS_COLOR = {
  SKIPPED: 'var(--text-faint)',
  DRY_RUN: 'var(--signal-amber)',
  APPLIED: 'var(--signal-red)',
  ALREADY_BLOCKED: 'var(--signal-violet)',
  ALERT_ONLY: 'var(--signal-amber)',
  FAILED: 'var(--signal-red)',
};

const PREVENTION_STATUS_LABEL = {
  SKIPPED: 'Normal',
  DRY_RUN: 'Block (dry-run)',
  APPLIED: 'Blocked',
  ALREADY_BLOCKED: 'Already Blocked',
  ALERT_ONLY: 'Alert only',
  FAILED: 'Block failed',
};

export function PreventionStatusBadge({ status }) {
  if (!status) return <span className="mono-cell">—</span>;
  const color = PREVENTION_STATUS_COLOR[status] || 'var(--text-faint)';
  const label = PREVENTION_STATUS_LABEL[status] || status;
  return (
    <span className="badge" style={{ color, background: `color-mix(in srgb, ${color} 14%, transparent)` }}>
      <span className="badge-dot" />
      {label}
    </span>
  );
}
