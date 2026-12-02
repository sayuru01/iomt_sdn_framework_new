"""Persistent Phase 11 trial checkpoints. Does not run Mininet itself."""
import csv
import hashlib
import json
import os
import sqlite3
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CODE_FILES = (
    'ryu_controller_final.py', 'topology.py', 'modules/module1_detect.py',
    'modules/module3_contain.py', 'modules/source_classification.py',
    'modules/detection_event.py', 'modules/maintenance_policy.py',
    'simulators/traffic_sim.py', 'simulators/clinical_ranges.py',
    'simulators/udp_listener.py', 'database/db_manager.py', 'experiments/phase5_attack_sim.py',
    'experiments/phase11_accuracy.py', 'experiments/phase11_plan.py',
    'experiments/phase11_checkpoint.py', 'experiments/phase11_runner.py',
)
SCHEMA = '''
CREATE TABLE IF NOT EXISTS phase11_sessions (
 id INTEGER PRIMARY KEY, identity_json TEXT NOT NULL, created_utc TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS phase11_matrices (
 session_id INTEGER PRIMARY KEY REFERENCES phase11_sessions(id), k REAL NOT NULL,
 tp INTEGER NOT NULL, tn INTEGER NOT NULL, fp INTEGER NOT NULL, fn INTEGER NOT NULL,
 invalid INTEGER NOT NULL, completed INTEGER NOT NULL, pending INTEGER NOT NULL,
 interrupted INTEGER NOT NULL, running INTEGER NOT NULL, planned INTEGER NOT NULL,
 accuracy REAL, precision REAL, recall REAL, specificity REAL, false_positive_rate REAL, f1 REAL,
 all_completed INTEGER NOT NULL, result_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS phase11_strict_matrices (
 session_id INTEGER PRIMARY KEY REFERENCES phase11_sessions(id), k REAL NOT NULL,
 tp INTEGER NOT NULL, tn INTEGER NOT NULL, fp INTEGER NOT NULL, fn INTEGER NOT NULL,
 invalid INTEGER NOT NULL, completed INTEGER NOT NULL, pending INTEGER NOT NULL,
 interrupted INTEGER NOT NULL, running INTEGER NOT NULL, planned INTEGER NOT NULL,
 accuracy REAL, precision REAL, recall REAL, specificity REAL, false_positive_rate REAL, f1 REAL,
 all_completed INTEGER NOT NULL, result_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS phase11_attempts (
 id INTEGER PRIMARY KEY, session_id INTEGER NOT NULL REFERENCES phase11_sessions(id),
 trial_id TEXT NOT NULL, attempt INTEGER NOT NULL, status TEXT NOT NULL,
 plan_json TEXT NOT NULL, start REAL, end REAL, result_json TEXT,
 UNIQUE(session_id, trial_id, attempt)
);
'''


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def make_identity(plan_path, baseline_path, k, config, root=ROOT):
    if k not in (2, 2.5, 3):
        raise ValueError('k must be 2, 2.5 or 3')
    return {'k': k, 'plan_sha256': digest(plan_path), 'baseline_sha256': digest(baseline_path),
            'code_sha256': {p: digest(Path(root)/p) for p in CODE_FILES}, 'config': config}


class Checkpoint:
    def __init__(self, db_path):
        self.db = sqlite3.connect(db_path)
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.executescript(SCHEMA)
        self.db.commit()

    def close(self):
        self.db.close()

    def start_session(self, identity):
        with self.db:
            cur = self.db.execute('INSERT INTO phase11_sessions(identity_json) VALUES(?)',
                                  (json.dumps(identity, sort_keys=True),))
        return cur.lastrowid

    def resume(self, session_id, identity):
        row = self.db.execute('SELECT identity_json FROM phase11_sessions WHERE id=?', (session_id,)).fetchone()
        if row is None:
            raise ValueError('Unknown checkpoint session')
        if json.loads(row[0]) != identity:
            raise ValueError('Cannot resume: k, plan, baseline, code or configuration changed')
        with self.db:
            self.db.execute("UPDATE phase11_attempts SET status='interrupted',end=?,result_json=? WHERE session_id=? AND status='running'",
                            (time.time(), json.dumps({'error':'Interrupted before completion; retry required'}), session_id))

    def begin(self, session_id, trial):
        key = trial['trial_id']
        with self.db:
            row = self.db.execute('SELECT status,attempt FROM phase11_attempts WHERE session_id=? AND trial_id=? ORDER BY attempt DESC LIMIT 1', (session_id, key)).fetchone()
            if row and row[0] == 'complete':
                return None
            if row and row[0] == 'running':
                raise ValueError('Trial already running; resume session first')
            attempt = row[1] + 1 if row else 1
            cur = self.db.execute("INSERT INTO phase11_attempts(session_id,trial_id,attempt,status,plan_json,start) VALUES(?,?,?,'running',?,?)",
                                  (session_id,key,attempt,json.dumps(trial,sort_keys=True),time.time()))
        return cur.lastrowid

    def finish(self, attempt_id, status, start, end, result):
        if status not in ('complete', 'invalid', 'interrupted'):
            raise ValueError('Invalid terminal status')
        with self.db:
            cur = self.db.execute("UPDATE phase11_attempts SET status=?,start=?,end=?,result_json=? WHERE id=? AND status='running'",
                                  (status,start,end,json.dumps(result,sort_keys=True),attempt_id))
            if cur.rowcount != 1:
                raise ValueError('Attempt is not running')

    def latest_attempts(self, session_id):
        return self.db.execute("""SELECT a.trial_id,a.status,a.plan_json,a.start,a.end,a.result_json
            FROM phase11_attempts a JOIN (
              SELECT trial_id,MAX(attempt) AS attempt FROM phase11_attempts
              WHERE session_id=? GROUP BY trial_id
            ) x ON a.trial_id=x.trial_id AND a.attempt=x.attempt
            WHERE a.session_id=? ORDER BY a.id""", (session_id,session_id)).fetchall()

    def save_matrix(self, session_id, result, strict_result):
        fields = ('k','tp','tn','fp','fn','invalid','completed','pending','interrupted','running',
                  'planned','accuracy','precision','recall','specificity','false_positive_rate','f1','all_completed')
        with self.db:
            for table, matrix in (('phase11_matrices',result),('phase11_strict_matrices',strict_result)):
                self.db.execute('INSERT OR REPLACE INTO ' + table + '(session_id,' + ','.join(fields) + ',result_json) VALUES(' + ','.join('?' for _ in range(len(fields)+2)) + ')',
                                (session_id, *(matrix[key] for key in fields), json.dumps(matrix,sort_keys=True)))

    def export(self, session_id, path):
        """Atomic replace: an interruption cannot truncate the prior progress CSV."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        cursor = self.db.execute('SELECT id,session_id,trial_id,attempt,status,plan_json,start,end,result_json FROM phase11_attempts WHERE session_id=? ORDER BY id', (session_id,))
        temp_name = None
        try:
            with tempfile.NamedTemporaryFile('w', newline='', encoding='utf-8', dir=path.parent, delete=False) as f:
                temp_name = f.name
                writer = csv.writer(f)
                writer.writerow([x[0] for x in cursor.description])
                writer.writerows(cursor)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp_name, path)
        finally:
            if temp_name and os.path.exists(temp_name):
                os.unlink(temp_name)
