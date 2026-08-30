import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Cell } from 'recharts';
import { api } from '../api';
import { usePolling } from '../hooks/usePolling';

const ATTACK_TYPES = ['dos', 'ddos', 'botnet', 'bruteforce', 'sqli', 'anomaly', 'arp_spoofing', 'dns_spoofing'];
const CHART_COLORS = ['#4FD1C5', '#F2B84B', '#FF5D5D', '#7C6FF0', '#5FA8D3', '#E58F65', '#B892FF', '#F26C6C'];

function tooltipStyle() {
  return {
    background: '#171F30',
    border: '1px solid #2E3850',
    borderRadius: 8,
    fontSize: 12.5,
    fontFamily: 'JetBrains Mono, monospace',
    color: '#E8EDF5',
  };
}

export default function AttackAnalysis() {
  const { data: stats } = usePolling(() => api.statistics(), 5000);

  const byDetector = stats?.by_detector || {};
  const chartData = ATTACK_TYPES
    .filter((t) => byDetector[t] !== undefined)
    .map((t) => ({ name: t, count: byDetector[t] }));

  // Include any detector present that isn't in our known list (e.g. dos_signature),
  // excluding "none" which represents normal traffic with no attack attribution.
  Object.keys(byDetector).forEach((k) => {
    if (k !== 'none' && !ATTACK_TYPES.includes(k) && !chartData.find((c) => c.name === k)) {
      chartData.push({ name: k, count: byDetector[k] });
    }
  });

  const severityData = Object.entries(stats?.by_severity || {}).map(([name, count]) => ({ name, count }));

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Attack Analysis</h1>
          <div className="page-subtitle">Detections broken down by attack type and severity</div>
        </div>
      </div>

      <div className="grid grid-2" style={{ marginBottom: 24 }}>
        <div className="panel">
          <div className="section-title">Detections by attack type</div>
          {chartData.length === 0 ? (
            <div className="empty-state">No attack detections recorded yet.</div>
          ) : (
            <ResponsiveContainer width="100%" height={280}>
              <BarChart data={chartData} margin={{ top: 4, right: 8, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#232B3D" vertical={false} />
                <XAxis dataKey="name" tick={{ fill: '#8A93A6', fontSize: 11, fontFamily: 'JetBrains Mono' }} axisLine={{ stroke: '#232B3D' }} tickLine={false} />
                <YAxis tick={{ fill: '#8A93A6', fontSize: 11, fontFamily: 'JetBrains Mono' }} axisLine={{ stroke: '#232B3D' }} tickLine={false} allowDecimals={false} />
                <Tooltip contentStyle={tooltipStyle()} cursor={{ fill: 'rgba(124,111,240,0.08)' }} />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {chartData.map((entry, i) => <Cell key={entry.name} fill={CHART_COLORS[i % CHART_COLORS.length]} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>

        <div className="panel">
          <div className="section-title">Events by severity</div>
          {severityData.length === 0 ? (
            <div className="empty-state">No events recorded yet.</div>
          ) : (
            <ResponsiveContainer width="100%" height={280}>
              <BarChart data={severityData} margin={{ top: 4, right: 8, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#232B3D" vertical={false} />
                <XAxis dataKey="name" tick={{ fill: '#8A93A6', fontSize: 11, fontFamily: 'JetBrains Mono' }} axisLine={{ stroke: '#232B3D' }} tickLine={false} />
                <YAxis tick={{ fill: '#8A93A6', fontSize: 11, fontFamily: 'JetBrains Mono' }} axisLine={{ stroke: '#232B3D' }} tickLine={false} allowDecimals={false} />
                <Tooltip contentStyle={tooltipStyle()} cursor={{ fill: 'rgba(124,111,240,0.08)' }} />
                <Bar dataKey="count" radius={[4, 4, 0, 0]} fill="#7C6FF0" />
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="section-title">Coverage</div>
        <div style={{ fontSize: 13, color: 'var(--text-muted)', lineHeight: 1.7 }}>
          DoS · DDoS · Botnet · Brute Force · SQL Injection detection require trained models (see Models page).
          ARP Spoofing and DNS Spoofing detection run independently of ML and are always active.
          The Anomaly detector flags traffic that differs from learned-normal behavior — it cannot guarantee
          detection of all zero-day attacks.
        </div>
      </div>
    </div>
  );
}
