import './StatCard.css';

export default function StatCard({ label, value, sublabel, accent, icon: Icon }) {
  return (
    <div className="stat-card" style={accent ? { '--accent': accent } : undefined}>
      <div className="stat-card-top">
        <span className="eyebrow">{label}</span>
        {Icon && <Icon size={15} strokeWidth={2} color={accent || 'var(--text-faint)'} />}
      </div>
      <div className="stat-card-value">{value}</div>
      {sublabel && <div className="stat-card-sublabel">{sublabel}</div>}
    </div>
  );
}
