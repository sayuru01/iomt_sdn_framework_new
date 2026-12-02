import importlib.util
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('phase11', ROOT/'experiments/phase11_accuracy.py')
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


def event(ts, host='h5', reason='PACKET_BURST', source_class='internal_known'):
    return {'timestamp': ts, 'host_id': host, 'reason': reason, 'source_class': source_class}


class Phase11Tests(unittest.TestCase):
    def test_binary_counts_multiple_alerts_wrong_type_and_invalid(self):
        rows = [dict(trial_id='a',host='h5',label='attack',attack_type='PORT_SCAN',start='10',end='20',status='complete'),
                dict(trial_id='b',host='h5',label='normal',start='21',end='30',status='complete'),
                dict(trial_id='c',host='h5',label='attack',attack_type='PACKET_BURST',start='31',end='40',status='complete'),
                dict(trial_id='d',host='h5',label='normal',start='41',end='50',status='complete'),
                dict(trial_id='e',host='h5',label='attack',attack_type='PORT_SCAN',start='51',end='60',status='invalid')]
        result, matrix = mod.score(rows, [event(11), event(12), event(25), event(35,source_class='external')])
        self.assertEqual([matrix[k] for k in ('tp','fp','fn','tn','invalid')], [1,1,1,1,1])
        self.assertEqual(result[0]['correct_type'], 0)
        self.assertIsNone(result[0]['delay'])
        self.assertEqual(len(result[0]['alerts']), 2)
        self.assertEqual(matrix['recall'], .5)

    def test_whole_network_fp_and_strict_mismatch(self):
        trials=[dict(trial_id='n',host='h6',label='normal',start='10',end='20',status='complete'),
                dict(trial_id='a',host='h5',label='attack',attack_type='PORT_SCAN',start='21',end='30',status='complete'),
                dict(trial_id='b',host='h5',label='attack',attack_type='PORT_SCAN',start='31',end='40',status='complete')]
        events=[event(11,'h1'),event(12,'h8'),event(22,'h5','PACKET_BURST'),
                event(23,'h6','PORT_SCAN'),event(32,'h5','PACKET_BURST'),event(33,'h5','PORT_SCAN')]
        rows, counts=mod.score(trials,events)
        self.assertEqual((counts['fp'],counts['tp']), (1,2))
        self.assertEqual((counts['strict']['fp'],counts['strict']['tp'],counts['strict']['fn']), (1,1,1))
        self.assertEqual(len(rows[0]['alerts']),2)
        self.assertEqual(rows[1]['outcome'],'tp')
        self.assertEqual(rows[1]['strict_outcome'],'fn')
        self.assertEqual(len(rows[1]['unrelated_alerts']),1)
        self.assertEqual(rows[2]['strict_outcome'],'tp')

    def test_different_host_overlapping_trials_rejected(self):
        trials=[dict(trial_id='a',host='h1',label='normal',start='1',end='5',status='complete'),
                dict(trial_id='b',host='h2',label='normal',start='4',end='7',status='complete')]
        with self.assertRaises(ValueError):mod.score(trials,[])

    def test_overlap_rejected_and_undefined_metrics_null(self):
        trial = dict(trial_id='1',host='h1',label='normal',start='1',end='2',status='complete')
        with self.assertRaises(ValueError):
            mod.score([trial, dict(trial, trial_id='2', start='1.9', end='3')], [])
        _rows, m = mod.score([trial], [])
        self.assertIsNone(m['recall'])
        self.assertIsNone(m['precision'])

    def test_cli_writes_separate_sqlite_tables(self):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            (temp/'baseline.json').write_text('{}')
            (temp/'trials.csv').write_text('trial_id,host,label,attack_type,start,end,status,notes\n1,h5,attack,PACKET_BURST,10,20,complete,test\n2,h5,normal,,21,30,complete,\n')
            (temp/'events.jsonl').write_text(json.dumps(event(12))+'\n')
            db = temp/'results.db'
            run = subprocess.run([sys.executable,'-B',str(ROOT/'experiments/phase11_accuracy.py'),'--trials',str(temp/'trials.csv'),'--events',str(temp/'events.jsonl'),'--baseline',str(temp/'baseline.json'),'--db',str(db),'--k','2.5','--label','pilot','--output-dir',str(temp/'exports'),'--detector-verified'],capture_output=True,text=True,check=True)
            self.assertIn('"tp": 1',run.stdout)
            self.assertTrue((temp/'exports'/'run_1_trials.csv').is_file())
            self.assertTrue((temp/'exports'/'run_1_matrix.csv').is_file())
            self.assertTrue((temp/'exports'/'run_1_strict_matrix.csv').is_file())
            self.assertTrue((temp/'exports'/'run_1_alerts.csv').is_file())
            self.assertTrue((temp/'exports'/'run_1_run.csv').is_file())
            with sqlite3.connect(db) as conn:
                self.assertEqual(conn.execute('select tp,tn,fp,fn from experiment_matrices').fetchone(), (1,1,0,0))
                self.assertEqual(conn.execute('select tp,tn,fp,fn from experiment_strict_matrices').fetchone(), (1,1,0,0))
                self.assertEqual(conn.execute('select k from experiment_runs').fetchone(), (2.5,))
                self.assertEqual(conn.execute('select detection_delay_ms from experiment_trials where trial_key="1"').fetchone(), (2000.0,))


if __name__ == '__main__':
    unittest.main()
