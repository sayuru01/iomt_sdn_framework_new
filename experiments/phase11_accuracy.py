"""Score explicitly labelled detection trials against controller JSONL events.

This tool does not launch Mininet, generate attacks, or alter the controller.
Each run requires operator-confirmed trial boundaries and detector availability.
"""
import argparse
import csv
import hashlib
import json
import math
import sqlite3
from pathlib import Path

ATTACK_REASONS = {'PACKET_BURST', 'PORT_SCAN', 'LATERAL_MOVEMENT'}
HOSPITAL_HOSTS = {f'h{i}' for i in range(1, 10)}
SCHEMA = '''
CREATE TABLE IF NOT EXISTS experiment_runs (
 id INTEGER PRIMARY KEY, label TEXT NOT NULL, k REAL NOT NULL,
 baseline_path TEXT NOT NULL, baseline_sha256 TEXT NOT NULL,
 event_log TEXT NOT NULL, detector_verified INTEGER NOT NULL,
 created_utc TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS experiment_trials (
 id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL REFERENCES experiment_runs(id),
 trial_key TEXT NOT NULL, host TEXT NOT NULL, label TEXT NOT NULL,
 attack_type TEXT, start REAL NOT NULL, end REAL NOT NULL,
 status TEXT NOT NULL, notes TEXT, metadata_json TEXT NOT NULL, outcome TEXT, detection_delay_ms REAL,
 correct_type INTEGER, UNIQUE(run_id, trial_key)
);
CREATE TABLE IF NOT EXISTS experiment_trial_alerts (
 id INTEGER PRIMARY KEY, trial_id INTEGER NOT NULL REFERENCES experiment_trials(id),
 event_timestamp REAL NOT NULL, reason TEXT NOT NULL, event_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS experiment_trial_scores_v2 (
 trial_id INTEGER PRIMARY KEY REFERENCES experiment_trials(id),
 binary_outcome TEXT, strict_outcome TEXT, unrelated_alerts_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS experiment_strict_matrices (
 run_id INTEGER PRIMARY KEY REFERENCES experiment_runs(id), tp INTEGER NOT NULL,
 tn INTEGER NOT NULL, fp INTEGER NOT NULL, fn INTEGER NOT NULL,
 invalid INTEGER NOT NULL, accuracy REAL, precision REAL, recall REAL,
 specificity REAL, false_positive_rate REAL, f1 REAL
);
CREATE TABLE IF NOT EXISTS experiment_matrices (
 run_id INTEGER PRIMARY KEY REFERENCES experiment_runs(id), tp INTEGER NOT NULL,
 tn INTEGER NOT NULL, fp INTEGER NOT NULL, fn INTEGER NOT NULL,
 invalid INTEGER NOT NULL, accuracy REAL, precision REAL, recall REAL,
 specificity REAL, false_positive_rate REAL, f1 REAL
);
'''


def ratio(a, b):
    return a / b if b else None


def score(trials, events):
    """Use half-open trial windows; invalid trials never count as TN/FN."""
    grouped = []
    for row in trials:
        required = ('trial_id', 'host', 'label', 'start', 'end', 'status')
        if any(row.get(key, '') == '' for key in required):
            raise ValueError('Every trial requires trial_id, host, label, start, end, status')
        item = dict(row)
        item['start'], item['end'] = float(row['start']), float(row['end'])
        if not all(math.isfinite(item[key]) for key in ('start', 'end')) or item['end'] <= item['start']:
            raise ValueError('Trial times must be finite and end must follow start')
        if row['label'] not in ('attack', 'normal') or row['status'] not in ('complete', 'invalid'):
            raise ValueError('label must be attack/normal; status complete/invalid')
        if row['label'] == 'attack' and row.get('attack_type') not in ATTACK_REASONS:
            raise ValueError('Attack trial needs a supported attack_type')
        grouped.append(item)
    if len({r['trial_id'] for r in grouped}) != len(grouped):
        raise ValueError('Duplicate trial_id')
    for i, a in enumerate(grouped):
        for b in grouped[i + 1:]:
            if a['start'] < b['end'] and b['start'] < a['end']:
                raise ValueError('Overlapping trial windows make network-wide attribution ambiguous')
    binary = collections_counter()
    strict = collections_counter()
    eligible = [e for e in events if e.get('source_class') == 'internal_known'
                and e.get('host_id') in HOSPITAL_HOSTS and e.get('reason') in ATTACK_REASONS]
    for row in grouped:
        in_window = sorted((e for e in eligible if row['start'] <= e['timestamp'] < row['end']),
                           key=lambda e: e['timestamp'])
        if row['label'] == 'normal':
            row['alerts'] = in_window
            row['unrelated_alerts'] = []
        else:
            row['alerts'] = [e for e in in_window if e['host_id'] == row['host']]
            row['unrelated_alerts'] = [e for e in in_window if e['host_id'] != row['host']]
        if row['status'] == 'invalid':
            row['outcome'], row['strict_outcome'], row['delay'], row['correct_type'] = None, None, None, None
            binary['invalid'] += 1
            strict['invalid'] += 1
            continue
        is_attack = row['label'] == 'attack'
        detected = bool(row['alerts'])
        relevant = next((e for e in row['alerts'] if e['reason'] == row.get('attack_type')), None)
        row['outcome'] = ('tp' if detected else 'fn') if is_attack else ('fp' if detected else 'tn')
        row['strict_outcome'] = ('tp' if relevant else 'fn') if is_attack else row['outcome']
        binary[row['outcome']] += 1
        strict[row['strict_outcome']] += 1
        row['correct_type'] = int(relevant is not None) if is_attack else None
        row['delay'] = (relevant['timestamp'] - row['start']) * 1000 if relevant else None
    def add_metrics(counts):
        tp, tn, fp, fn = (counts[x] for x in ('tp', 'tn', 'fp', 'fn'))
        counts.update(accuracy=ratio(tp + tn, tp + tn + fp + fn), precision=ratio(tp, tp + fp),
                      recall=ratio(tp, tp + fn), specificity=ratio(tn, tn + fp),
                      false_positive_rate=ratio(fp, fp + tn), f1=ratio(2 * tp, 2 * tp + fp + fn))
    add_metrics(binary)
    add_metrics(strict)
    binary['strict'] = strict
    return grouped, binary


def collections_counter():
    return dict.fromkeys(('tp', 'tn', 'fp', 'fn', 'invalid'), 0)


def export_csv(db, run_id, output_dir):
    """Export committed DB rows; filenames include run ID to avoid replacement."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    queries = {
        'trials': "SELECT t.*, r.k, v.strict_outcome, v.unrelated_alerts_json FROM experiment_trials t JOIN experiment_runs r ON r.id=t.run_id LEFT JOIN experiment_trial_scores_v2 v ON v.trial_id=t.id WHERE t.run_id=? ORDER BY t.id",
        'alerts': "SELECT a.*, t.trial_key FROM experiment_trial_alerts a JOIN experiment_trials t ON t.id=a.trial_id WHERE t.run_id=? ORDER BY a.id",
        'matrix': "SELECT r.k, m.* FROM experiment_matrices m JOIN experiment_runs r ON r.id=m.run_id WHERE m.run_id=?",
        'strict_matrix': "SELECT r.k, s.* FROM experiment_strict_matrices s JOIN experiment_runs r ON r.id=s.run_id WHERE s.run_id=?",
        'run': "SELECT * FROM experiment_runs WHERE id=?",
    }
    paths = []
    for name, query in queries.items():
        cursor = db.execute(query, (run_id,))
        path = output_dir / f'run_{run_id}_{name}.csv'
        with path.open('x', newline='', encoding='utf-8') as output:
            writer = csv.writer(output)
            writer.writerow([item[0] for item in cursor.description])
            writer.writerows(cursor)
        paths.append(path)
    return paths


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--trials', required=True, help='CSV with trial_id,host,label,attack_type,start,end,status,notes')
    parser.add_argument('--events', required=True, help='controller detection_events_<timestamp>.jsonl')
    parser.add_argument('--baseline', default='baseline_stats.json')
    parser.add_argument('--db', default='database/iomt_security.db')
    parser.add_argument('--k', type=float, required=True, choices=(2, 2.5, 3))
    parser.add_argument('--label', required=True, help='descriptive experiment label')
    parser.add_argument('--output-dir', default='results/phase11', help='directory for separate CSV exports')
    parser.add_argument('--detector-verified', action='store_true', help='confirm correct k/baseline and complete controller log for all complete trials')
    args = parser.parse_args()
    if not args.detector_verified:
        parser.error('verify detector configuration and log completeness, then pass --detector-verified')
    with open(args.trials, newline='', encoding='utf-8') as f:
        trials = list(csv.DictReader(f))
    if not trials:
        parser.error('trial CSV is empty')
    events = []
    with open(args.events, encoding='utf-8') as f:
        for line in f:
            if not line.strip():
                continue
            event = json.loads(line)
            if not isinstance(event.get('timestamp'), (int, float)) or not math.isfinite(event['timestamp']):
                raise ValueError('Event timestamp missing or invalid')
            events.append(event)
    rows, counts = score(trials, events)
    baseline_hash = hashlib.sha256(Path(args.baseline).read_bytes()).hexdigest()
    with sqlite3.connect(args.db) as db:
        db.execute('PRAGMA foreign_keys=ON')
        db.executescript(SCHEMA)
        cur = db.execute('INSERT INTO experiment_runs(label,k,baseline_path,baseline_sha256,event_log,detector_verified) VALUES(?,?,?,?,?,1)',
                         (args.label, args.k, args.baseline, baseline_hash, args.events))
        run_id = cur.lastrowid
        for row in rows:
            cur = db.execute('INSERT INTO experiment_trials(run_id,trial_key,host,label,attack_type,start,end,status,notes,metadata_json,outcome,detection_delay_ms,correct_type) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (run_id,row['trial_id'],row['host'],row['label'],row.get('attack_type') or None,row['start'],row['end'],row['status'],row.get('notes'),json.dumps({k:v for k,v in row.items() if k not in ('alerts','unrelated_alerts','outcome','strict_outcome','delay','correct_type')},sort_keys=True),row['outcome'],row['delay'],row['correct_type']))
            trial_db_id = cur.lastrowid
            db.execute('INSERT INTO experiment_trial_scores_v2(trial_id,binary_outcome,strict_outcome,unrelated_alerts_json) VALUES(?,?,?,?)',
                       (trial_db_id,row['outcome'],row['strict_outcome'],json.dumps(row['unrelated_alerts'],sort_keys=True)))
            for event in row['alerts'] + row['unrelated_alerts']:
                db.execute('INSERT INTO experiment_trial_alerts(trial_id,event_timestamp,reason,event_json) VALUES(?,?,?,?)',
                           (trial_db_id,event['timestamp'],event['reason'],json.dumps(event,sort_keys=True)))
        fields = ('tp','tn','fp','fn','invalid','accuracy','precision','recall','specificity','false_positive_rate','f1')
        db.execute('INSERT INTO experiment_matrices VALUES (' + ','.join('?' for _ in range(len(fields)+1)) + ')',
                   (run_id, *(counts[x] for x in fields)))
        db.execute('INSERT INTO experiment_strict_matrices VALUES (' + ','.join('?' for _ in range(len(fields)+1)) + ')',
                   (run_id, *(counts['strict'][x] for x in fields)))
    try:
        with sqlite3.connect(args.db) as export_db:
            export_paths = export_csv(export_db, run_id, args.output_dir)
    except OSError as exc:
        raise RuntimeError(f'Run {run_id} was saved to database, but CSV export failed: {exc}') from exc
    print('run_id:',run_id,'k:',args.k,'baseline_sha256:',baseline_hash)
    for path in export_paths:
        print('CSV:', path)
    print(json.dumps(counts, sort_keys=True))
    print('Normal trials score any hospital alert; attacks require the trial host. Binary uses any attack alert; strict requires expected type.')
    print('No Mininet trial or attack was run by this tool.')


if __name__ == '__main__':
    main()
