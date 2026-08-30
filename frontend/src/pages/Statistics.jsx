import { PieChart, Pie, Cell, ResponsiveContainer, Legend, Tooltip } from 'recharts';
import { api } from '../api';
import { usePolling } from '../hooks/usePolling';
import StatCard from '../components/StatCard';
import { Activity, ShieldCheck, ShieldAlert, ShieldBan } from 'lucide-react';

const DECISION_COLORS = { ALLOW: '#4FD1C5', ALERT: '#F2B84B', BLOCK: '#FF5D5D' };

export default function Statistics() {
  const { data: stats } = usePolling(() => api.statistics(), 5000);

  const decisionData = Object.entries(stats?.by_decision || {}).map(([name, value]) => ({ name, value }));

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Statistics</h1>
          <div className="page-subtitle">Aggregate detection statistics across all stored events</div>
        </div>
      </div>

      <div className="grid grid-4" style={{ marginBottom: 24 }}>
        <StatCard label="Total events" value={stats?.total_events ?? '—'} icon={Activity} />
        <StatCard label="Normal" value={stats?.normal_traffic ?? '—'} icon={ShieldCheck} accent="var(--signal-cyan)" />
        <StatCard label="Attacks" value={stats?.attacks_detected ?? '—'} icon={ShieldAlert} accent="var(--signal-amber)" />
        <StatCard label="Blocked" value={stats?.blocked_events ?? '—'} icon={ShieldBan} accent="var(--signal-red)" />
      </div>

      <div className="grid grid-2">
        <div className="panel">
          <div className="section-title">Decisions</div>
          {decisionData.length === 0 ? (
            <div className="empty-state">No events recorded yet.</div>
          ) : (
            <ResponsiveContainer width="100%" height={260}>
              <PieChart>
                <Pie data={decisionData} dataKey="value" nameKey="name" innerRadius={55} outerRadius={90} paddingAngle={2}>
                  {decisionData.map((d) => <Cell key={d.name} fill={DECISION_COLORS[d.name] || '#8A93A6'} />)}
                </Pie>
                <Tooltip contentStyle={{ background: '#171F30', border: '1px solid #2E3850', borderRadius: 8, fontSize: 12.5, fontFamily: 'JetBrains Mono' }} />
                <Legend wrapperStyle={{ fontSize: 12, fontFamily: 'JetBrains Mono' }} />
              </PieChart>
            </ResponsiveContainer>
          )}
        </div>

        <div className="panel">
          <div className="section-title">Spoofing alert totals</div>
          <div className="model-detail-row" style={{ padding: '10px 0' }}>
            <span>ARP spoofing alerts</span>
            <span className="mono-cell">{stats?.arp_alerts_count ?? 0}</span>
          </div>
          <div className="model-detail-row" style={{ padding: '10px 0' }}>
            <span>DNS spoofing alerts</span>
            <span className="mono-cell">{stats?.dns_alerts_count ?? 0}</span>
          </div>
        </div>
      </div>
    </div>
  );
}
