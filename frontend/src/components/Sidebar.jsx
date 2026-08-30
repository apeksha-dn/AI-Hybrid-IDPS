import { NavLink } from 'react-router-dom';
import { LayoutGrid, Radio, ListTree, Swords, Cpu, BarChart3, SlidersHorizontal, ShieldHalf } from 'lucide-react';
import './Sidebar.css';

const NAV = [
  { to: '/', label: 'Dashboard', icon: LayoutGrid, end: true },
  { to: '/live', label: 'Live Monitoring', icon: Radio },
  { to: '/events', label: 'Events', icon: ListTree },
  { to: '/attacks', label: 'Attack Analysis', icon: Swords },
  { to: '/models', label: 'Models', icon: Cpu },
  { to: '/statistics', label: 'Statistics', icon: BarChart3 },
  { to: '/settings', label: 'Settings', icon: SlidersHorizontal },
];

export default function Sidebar() {
  return (
    <aside className="sidebar">
      <div className="sidebar-brand">
        <ShieldHalf size={20} strokeWidth={2.25} color="var(--signal-violet)" />
        <div>
          <div className="sidebar-brand-name">AI-Hybrid-IDPS</div>
          <div className="sidebar-brand-tag">intrusion detection &amp; prevention</div>
        </div>
      </div>

      <nav className="sidebar-nav">
        {NAV.map(({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            className={({ isActive }) => `sidebar-link${isActive ? ' active' : ''}`}
          >
            <Icon size={16} strokeWidth={2} />
            {label}
          </NavLink>
        ))}
      </nav>

      <div className="sidebar-footer">
        <span className="eyebrow">v1.0.0</span>
      </div>
    </aside>
  );
}
