import { useEffect, useState } from 'react';

type Field = 'host' | 'ip' | 'email';
type Count = { numerator: number; denominator: number; rate: number | null };
type Row = {
  condition: 'C1' | 'C2' | 'C3'; groups: number; direct_groups: number; linkage_groups: number; timing_groups: number; task: Count;
  task_interval: [number, number] | null; conformance: Count; direct: number | null;
  linkage: Count; false_links: Count; median_ms: number | null;
  status: 'qualifies' | 'disqualified' | 'insufficient'; reasons: string[];
  task_margin_pp: number | null; timing_margin_ms: number | null;
};
type Evidence = {
  outcome: 'pending' | 'insufficient' | 'zero' | 'one' | 'several';
  rows?: Row[]; choices?: string[]; groups?: string[]; timing_label?: string;
  revision?: string; policy?: string; minimum_groups?: number;
  score_sha256?: string; corpus_sha256?: string; protocol_revision?: string; analysis_revision?: string;
};

const fields: Record<Field, string> = {host: 'Internal host', ip: 'Internal IPv4', email: 'Private email'};
const conditionNames = {C1: 'C1 Redact', C2: 'C2 Generalise', C3: 'C3 Scoped token'};
const statuses = {qualifies: 'Qualifies', disqualified: 'Disqualified', insufficient: 'Insufficient evidence'};
const statusesClass = {qualifies: 'pass', disqualified: 'stop', insufficient: ''};
const count = (value: Count) => value.denominator ? `${value.numerator}/${value.denominator}` : 'Undefined (0 eligible)';
const signed = (value: number, decimals: number) => `${value >= 0 ? '+' : ''}${value.toFixed(decimals)}`;

export function Benchmark({purpose, detectedField, back, next}: {
  purpose: string; detectedField?: string; back: () => void; next: () => void;
}) {
  const initial = (Object.keys(fields) as Field[]).find(key => fields[key] === detectedField) ?? 'host';
  const [field, setField] = useState<Field>(initial);
  const [loaded, setLoaded] = useState<{field: Field; value: Evidence}>();
  const [failure, setFailure] = useState<Field>();
  const evidence = loaded?.field === field ? loaded.value : undefined;

  useEffect(() => {
    const controller = new AbortController();
    fetch(`/api/evidence?field=${field}`, {signal: controller.signal})
      .then(async response => {
        if (!response.ok) throw new Error('Evidence is unavailable.');
        const data: Evidence = await response.json();
        if (!controller.signal.aborted) setLoaded({field, value: data});
      })
      .catch(() => {
        if (!controller.signal.aborted) setFailure(field);
      });
    return () => controller.abort();
  }, [field]);

  return <>
    <section className="card full">
      <h2>Evidence for this choice</h2>
      <p className="hint">{purpose} · {evidence?.policy ?? 'Development policy'}</p>
      <label className="field-label" htmlFor="benchmark-field">Field assessed</label>
      <select id="benchmark-field" className="evidence-field" value={field} onChange={event => {
        setLoaded(undefined);
        setFailure(undefined);
        setField(event.target.value as Field);
      }}>
        {(Object.keys(fields) as Field[]).map(key => <option key={key} value={key}>{fields[key]}</option>)}
      </select>
      {failure === field ? <p className="notice stop" role="alert">Evidence could not load. Return to preview and reopen this step.</p>
        : !evidence ? <p className="notice" role="status">Loading benchmark evidence…</p>
        : evidence.outcome === 'pending' ? <p className="notice"><strong>Benchmark results pending</strong><br/>
          Release eligibility follows the development policy and analyst review.</p>
        : !evidence.rows ? <p className="notice"><strong>Insufficient evidence</strong><br/>
          The current catalogue has no reviewed result for this field and purpose.</p>
        : <>
          <div className="table-scroll evidence-table" role="region" aria-label="Benchmark comparison" tabIndex={0}>
            <table>
              <thead><tr>{['Condition', 'Task success', 'Extra true links', 'False links', 'Conformance',
                'Direct IDs', 'Median edit time', 'Decision'].map(name => <th scope="col" key={name}>{name}</th>)}</tr></thead>
              <tbody>{evidence.rows.map(row => <tr key={row.condition}>
                <th scope="row">{conditionNames[row.condition]}<small>{row.groups} contributing groups</small></th>
                <td>{count(row.task)}{row.task_interval && <small>95% interval {(row.task_interval[0] * 100).toFixed(0)}–{(row.task_interval[1] * 100).toFixed(0)}%</small>}
                  {row.task_margin_pp !== null && <small>{signed(row.task_margin_pp, 1)} pp from cutoff</small>}</td>
                <td>{count(row.linkage)}<small>{row.linkage_groups} groups</small></td><td>{count(row.false_links)}</td><td>{count(row.conformance)}</td>
                <td>{row.direct ?? 'Undefined'}<small>{row.direct_groups} groups</small></td>
                <td>{row.median_ms === null ? 'Undefined' : `${row.median_ms.toFixed(2)} ms`}<small>{row.timing_groups} groups</small>
                  {row.timing_margin_ms !== null && <small>{signed(row.timing_margin_ms, 2)} ms headroom</small>}</td>
                <td><span className={`badge ${statusesClass[row.status]}`}>{statuses[row.status]}</span>
                  {row.reasons.map(reason => <small key={reason}>{reason}</small>)}</td>
              </tr>)}</tbody>
            </table>
          </div>
          <p className="notice" role="status">{
            evidence.outcome === 'one' ? `${evidence.choices?.[0]} qualifies in this reviewed cell.`
            : evidence.outcome === 'several' ? `${evidence.choices?.join(' and ')} qualify. Compare the measured trade-offs above.`
            : evidence.outcome === 'zero' ? 'No condition meets the selection criteria.'
            : 'Insufficient evidence to recommend a condition.'
          }</p>
        </>}
      <div className="actions">
        <button onClick={back}>Back to preview</button>
        <button className="primary" onClick={next}>Continue to release</button>
      </div>
    </section>
    <section className="card">
      <h2>Basis</h2>
      {evidence?.rows ? <>
        <p className="hint">{evidence.revision} · {evidence.groups?.length} incident groups · minimum {evidence.minimum_groups}</p>
        <p className="notice">Zero direct identifiers, full conformance, at least 90% task success and median edit time below 100 ms. Blocking also requires zero additional unauthorised links.</p>
        <details className="evidence-basis">
          <summary>Review provenance</summary>
          <p>Groups {evidence.groups?.join(', ')}</p><p>Protocol {evidence.protocol_revision} · Analysis {evidence.analysis_revision}</p>
          <p>Timing {evidence.timing_label}</p>
          <p className="mono">Corpus {evidence.corpus_sha256}</p><p className="mono">Scores {evidence.score_sha256}</p>
        </details>
      </> : <p className="hint">Reviewed evidence will show its policy, eligible cases and independent incident groups.</p>}
    </section>
    <section className="card">
      <h2>About this file</h2>
      <p className="hint">The preview shows changes and validation for the current file. Export requires separate analyst approval.</p>
    </section>
  </>;
}
