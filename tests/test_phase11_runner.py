import csv
import contextlib
import io
import importlib.util
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'experiments'))
import phase11_checkpoint as cp
import phase11_plan as plan
import phase11_runner as runner


class RunnerTests(unittest.TestCase):
    def test_plan_validation_and_rejects_invalid(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'plan.csv'
            rows=plan.populate_plan(plan.build_plan(11),json.loads((ROOT/'baseline_stats.json').read_text()))
            with p.open('w',newline='') as f:
                w=csv.DictWriter(f,fieldnames=plan.FIELDS);w.writeheader();w.writerows(rows)
            self.assertEqual(len(runner.read_plan(p)),60)
            rows[0]['targets']='not-an-ip';rows[0]['label']='attack';rows[0]['attack_type']='PORT_SCAN'
            with p.open('w',newline='') as f:
                w=csv.DictWriter(f,fieldnames=plan.FIELDS);w.writeheader();w.writerows(rows)
            with self.assertRaises(ValueError):runner.read_plan(p)

    def test_neutral_check_rejects_burst_and_stale(self):
        baseline=json.loads((ROOT/'baseline_stats.json').read_text())
        def row(ts,n): return {'timestamp':str(ts),'poll_interval_s':'1','host':'h1','fast_mode':'0','packet_delta':str(n),'distinct_dst_ips':'1','distinct_dst_ports':'1'}
        self.assertTrue(runner.neutral_rows('h1',3,baseline,[row(10,1),row(11,1),row(12,1)],9,12))
        self.assertFalse(runner.neutral_rows('h1',3,baseline,[row(10,1),row(11,2),row(12,1)],9,12))
        self.assertFalse(runner.neutral_rows('h1',3,baseline,[row(10,1),row(11,1),row(12,1)],9,20))

    def test_trial_evidence_retains_alerts_from_other_hospital_hosts(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);raw=root/'raw.csv';flow=root/'flow.csv';events=root/'events.jsonl'
            raw.write_text('timestamp,host,packet_delta,poll_interval_s\n11,h6,1,1\n')
            flow.write_text('timestamp,source_host,destination_ip,destination_port,packet_delta\n11,h6,10.0.0.7,5005,1\n')
            other={'timestamp':11,'host_id':'h1','source_class':'internal_known','reason':'PACKET_BURST'}
            events.write_text(json.dumps(other)+'\n')
            _raw,_flows,collected=runner.collect_trial_evidence({'host':'h6'},10,12,raw,flow,events)
            self.assertEqual(collected,[other])

    def test_attack_requires_all_destinations_and_sender_success(self):
        trial={'host':'h5','label':'attack','targets':'10.0.0.6','ports':'5005;6001'}
        raw=[{'poll_interval_s':'1'}]
        flow=[{'destination_ip':'10.0.0.6','destination_port':'5005','packet_delta':'1'}]
        self.assertFalse(runner.trial_valid(trial,raw,flow,{'send_errors':0,'send_succeeded':2}, {'ok':True})[0])
        flow.append({'destination_ip':'10.0.0.6','destination_port':'6001','packet_delta':'1'})
        self.assertTrue(runner.trial_valid(trial,raw,flow,{'send_errors':0,'send_succeeded':2}, {'ok':True})[0])
        self.assertFalse(runner.trial_valid(trial,raw,flow,{'send_errors':0,'send_succeeded':2}, {'ok':False, 'reason':'missing'})[0])
        self.assertFalse(runner.trial_valid(trial,raw,flow,{'send_errors':1,'send_succeeded':1}, {'ok':True})[0])

    def test_normal_coverage_requires_all_three_switches_and_no_long_gaps(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'health.csv'
            path.write_text('timestamp,switch_dpid\n1,1\n2,1\n1,2\n2,2\n')
            self.assertFalse(runner.health_coverage('h1','normal',0,3,path)['ok'])
            with path.open('a') as f:f.write('1,3\n2,3\n')
            self.assertTrue(runner.health_coverage('h1','normal',0,3,path)['ok'])
            self.assertFalse(runner.health_coverage('h1','normal',0,20,path)['ok'])

    def test_zero_baseline_threshold_rejected(self):
        baseline=json.loads((ROOT/'baseline_stats.json').read_text())
        baseline['h1']['dst_ports']={'mean':0, 'sd':0}
        with self.assertRaises(ValueError):runner.validate_baseline(baseline,3)

    def test_reports_never_count_invalid_or_interrupted_as_normal(self):
        with tempfile.TemporaryDirectory() as t:
            c=cp.Checkpoint(str(Path(t)/'db.sqlite')); sid=c.start_session({'k':3})
            attack={'trial_id':'A','host':'h5','label':'attack','attack_type':'PACKET_BURST'}
            aid=c.begin(sid,attack)
            e={'timestamp':11.0,'host_id':'h5','source_class':'internal_known','reason':'PACKET_BURST'}
            c.finish(aid,'complete',10,20,{'events':[e]})
            bid=c.begin(sid,{'trial_id':'B','host':'h1','label':'normal'})
            c.finish(bid,'invalid',21,22,{'error':'missing poll'})
            c.begin(sid,{'trial_id':'C','host':'h8','label':'normal'})
            c.resume(sid,{'k':3})
            report=runner.export_reports(c,sid,4,Path(t)/'out',3)
            self.assertEqual((report['tp'],report['tn'],report['fn'],report['invalid'],report['interrupted'],report['pending']), (1,0,0,1,1,1))
            self.assertFalse(report['all_completed'])
            self.assertTrue((Path(t)/'out'/f'checkpoint_{sid}_matrix.csv').exists())
            self.assertTrue((Path(t)/'out'/f'checkpoint_{sid}_strict_matrix.csv').exists())
            saved=json.loads(c.db.execute('select result_json from phase11_matrices where session_id=?',(sid,)).fetchone()[0])
            self.assertEqual(saved['tp'],1)
            strict=json.loads(c.db.execute('select result_json from phase11_strict_matrices where session_id=?',(sid,)).fetchone()[0])
            self.assertEqual(strict['tp'],1)
            c.close()


    def test_runner_interruption_resume_skips_completed_trial(self):
        class Clock:
            def __init__(self): self.now=1000; self.interrupt=True; self.calls=0
            def time(self): return self.now
            def sleep(self, seconds):
                self.calls+=1
                if self.interrupt and self.calls == 2: raise KeyboardInterrupt()
                self.now += seconds
        with tempfile.TemporaryDirectory() as t:
            t=Path(t); db=t/'db.sqlite'; output=t/'out'; pids=t/'pids.json'
            pids.write_text(json.dumps({f'h{i}':i for i in range(1,10)}))
            rows=[{'trial_id':'T1','host':'h5','label':'attack','attack_type':'PACKET_BURST','targets':'10.0.0.6','ports':'5005','rate_pps':'5','traffic_duration_s':'1','observation_s':'3'},
                  {'trial_id':'T2','host':'h1','label':'normal','attack_type':'','observation_s':'3'}]
            clock=Clock(); sent=[]
            def send(*args,**kwargs):
                sent.append(args[0])
                return {'start_epoch':clock.now,'send_succeeded':5,'send_errors':0}
            def evidence(row,start,end,*args):
                e={'timestamp':start+0.1,'host_id':row['host'],'source_class':'internal_known','reason':'PACKET_BURST'}
                return ([{'poll_interval_s':'1','packet_delta':'1'}],[],[e] if row['label']=='attack' else [])
            args=['phase11','--plan',str(t/'plan.csv'),'--k','3','--controller-pid','5','--host-pids',str(pids),'--raw-log',str(t/'raw'),'--flow-log',str(t/'flow'),'--events',str(t/'events'),'--health-log',str(t/'health'),'--db',str(db),'--output-dir',str(output),'--confirm-normal-timing','--confirm-baseline-loaded','--execute']
            identity={'k':3,'plan':'same'}
            with patch.object(sys,'argv',args), patch.object(runner,'read_plan',return_value=rows), patch.object(runner,'verify_hosts'), patch.object(runner,'ensure_no_active_generator'), patch.object(runner,'verify_controller'), patch.object(runner.os,'geteuid',return_value=0), patch.object(runner,'make_identity',return_value=identity), patch.object(runner,'wait_for_neutral',return_value=True), patch.object(runner,'wait_for_network_neutral',return_value=True), patch.object(runner,'collect_trial_evidence',side_effect=evidence), patch.object(runner,'health_coverage',return_value={'ok':True,'counts':{'2':2},'reason':''}), patch.object(runner,'trial_valid',return_value=(True,'')), patch.object(runner,'run_sender',side_effect=send), patch.object(runner,'time',clock), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(KeyboardInterrupt): runner.main()
                with sqlite3.connect(db) as conn: sid=conn.execute('select id from phase11_sessions').fetchone()[0]
                clock.interrupt=False
                with patch.object(sys,'argv',args+['--resume',str(sid)]): runner.main()
            with sqlite3.connect(db) as conn:
                states=conn.execute('select trial_id,attempt,status from phase11_attempts order by id').fetchall()
            self.assertEqual(states,[('T1',1,'complete'),('T2',1,'interrupted'),('T2',2,'complete')])
            self.assertEqual(len(sent),1)
            self.assertTrue((output/f'checkpoint_{sid}_matrix.csv').exists())


    def test_runner_reads_real_evidence_files_and_saves_complete_trial(self):
        class Clock:
            def __init__(self): self.now=1000.0
            def time(self): return self.now
            def sleep(self, seconds): self.now+=seconds
        with tempfile.TemporaryDirectory() as t:
            t=Path(t);pids=t/'pids.json';db=t/'db.sqlite';out=t/'out'
            pids.write_text(json.dumps({f'h{i}':i for i in range(1,10)}))
            (t/'raw.csv').write_text('timestamp,host,packet_delta,poll_interval_s\n1001,h5,5,1\n')
            (t/'flow.csv').write_text('timestamp,source_host,destination_ip,destination_port,packet_delta\n1001,h5,10.0.0.6,5005,5\n')
            (t/'health.csv').write_text('timestamp,switch_dpid\n1001,2\n1002,2\n')
            event={'timestamp':1001.5,'host_id':'h5','source_class':'internal_known','reason':'PACKET_BURST'}
            (t/'events.jsonl').write_text(json.dumps(event)+'\n')
            row={'trial_id':'T1','host':'h5','label':'attack','attack_type':'PACKET_BURST','targets':'10.0.0.6','ports':'5005','rate_pps':'5','traffic_duration_s':'1','observation_s':'3'}
            args=['phase11','--plan',str(t/'plan.csv'),'--k','3','--controller-pid','5','--host-pids',str(pids),'--raw-log',str(t/'raw.csv'),'--flow-log',str(t/'flow.csv'),'--events',str(t/'events.jsonl'),'--health-log',str(t/'health.csv'),'--db',str(db),'--output-dir',str(out),'--confirm-normal-timing','--confirm-baseline-loaded','--execute']
            clock=Clock()
            with patch.object(sys,'argv',args),patch.object(runner,'read_plan',return_value=[row]),patch.object(runner,'verify_hosts'),patch.object(runner,'verify_controller'),patch.object(runner,'ensure_no_active_generator'),patch.object(runner.os,'geteuid',return_value=0),patch.object(runner,'make_identity',return_value={'k':3}),patch.object(runner,'wait_for_neutral',return_value=True),patch.object(runner,'run_sender',return_value={'start_epoch':1000,'send_succeeded':5,'send_errors':0}),patch.object(runner,'time',clock),contextlib.redirect_stdout(io.StringIO()):
                runner.main()
            with sqlite3.connect(db) as conn:
                status,result=conn.execute('select status,result_json from phase11_attempts').fetchone()
                self.assertEqual(status,'complete')
                self.assertEqual(json.loads(result)['detector_health_polls']['counts'],{'2':2})
                self.assertEqual(conn.execute('select tp,fn from phase11_matrices').fetchone(),(1,0))
            self.assertTrue((out/'checkpoint_1_scored_trials.csv').exists())


if __name__=='__main__':unittest.main()
