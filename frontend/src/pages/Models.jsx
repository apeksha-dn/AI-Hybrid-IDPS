import { CheckCircle2, XCircle } from 'lucide-react';
import { api } from '../api';
import { usePolling } from '../hooks/usePolling';
import './Models.css';

const LABELS = {
  dos: 'DoS',
  ddos: 'DDoS',
  botnet: 'Botnet',
  bruteforce: 'Brute Force',
  sqli: 'SQL Injection',
  anomaly: 'Anomaly (Isolation Forest)',
};

export default function Models() {
  const { data } = usePolling(() => api.models(), 8000);
  const models = data?.models || {};

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Models</h1>
          <div className="page-subtitle">
            A model only shows as loaded if it actually loaded successfully — never a placeholder.
          </div>
        </div>
      </div>

      <div className="model-grid">
        {Object.entries(models).map(([name, m]) => (
          <div key={name} className="panel model-card">
            <div className="model-card-head">
              <div>
                <div className="model-card-name">
                  {LABELS[name] || name}
                </div>

                <div
                  className="eyebrow"
                  style={{ marginTop: 2 }}
                >
                  {name}
                </div>
              </div>

              {m.loaded ? (
                <CheckCircle2
                  size={20}
                  color="var(--signal-cyan)"
                />
              ) : (
                <XCircle
                  size={20}
                  color="var(--text-faint)"
                />
              )}
            </div>

            <div className={`model-status ${m.loaded ? 'ok' : 'off'}`}>
              {m.loaded ? 'Loaded' : 'Not trained'}
            </div>

            <div className="model-detail-row">
              <span>Feature count</span>
              <span className="mono-cell">
                {m.feature_count}
              </span>
            </div>

            <div className="model-detail-row">
              <span>Model version</span>
              <span className="mono-cell">
                {m.model_version || '—'}
              </span>
            </div>

            {m.loaded && m.metrics && (
              <div className="model-metrics">
                {m.metrics.test_metrics ? (
                  <>
                    <MetricRow
                      label="Accuracy"
                      value={m.metrics.test_metrics.accuracy}
                    />

                    <MetricRow
                      label="Precision"
                      value={m.metrics.test_metrics.precision}
                    />

                    <MetricRow
                      label="Recall"
                      value={m.metrics.test_metrics.recall}
                    />

                    <MetricRow
                      label="F1 score"
                      value={m.metrics.test_metrics.f1_score}
                    />
                  </>
                ) : (
                  <MetricRow
                    label="Benign FP rate"
                    value={
                      m.metrics
                        .benign_false_positive_rate_on_held_out_benign
                    }
                  />
                )}
              </div>
            )}

            {!m.loaded && (
              <div className="model-error">
                {m.load_error ||
                  'Run training/prepare_dataset.py then the matching train_*.py script.'}
              </div>
            )}

            {m.limitation && (
              <div className="model-limitation">
                {m.limitation}
              </div>
            )}

            {/* Important reliability warning for models with very
                small or otherwise limited evaluation data. */}
            {m.metrics?.reliability_warning && (
              <div className="model-limitation">
                {m.metrics.reliability_warning}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

function MetricRow({ label, value }) {
  return (
    <div className="model-detail-row">
      <span>{label}</span>

      <span className="mono-cell">
        {typeof value === 'number'
          ? value.toFixed(3)
          : '—'}
      </span>
    </div>
  );
}