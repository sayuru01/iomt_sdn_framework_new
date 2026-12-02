import importlib.util
import tempfile
import unittest
from pathlib import Path

PATH = Path(__file__).resolve().parents[1]/'experiments/phase11_checkpoint.py'
spec = importlib.util.spec_from_file_location('phase11_checkpoint', PATH)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class CheckpointTests(unittest.TestCase):
    def test_resume_preserves_completed_and_retries_running(self):
        with tempfile.TemporaryDirectory() as t:
            c = m.Checkpoint(str(Path(t)/'db.sqlite'))
            identity = {'k': 3, 'plan_sha256':'p', 'baseline_sha256':'b','code_sha256':{},'config':{}}
            sid = c.start_session(identity)
            first = c.begin(sid, {'trial_id':'T1'})
            c.finish(first, 'complete', 1, 2, {'events':[]})
            c.begin(sid, {'trial_id':'T2'})
            c.close()
            c = m.Checkpoint(str(Path(t)/'db.sqlite'))
            with self.assertRaises(ValueError):
                c.resume(sid, dict(identity, k=2))
            c.resume(sid, identity)
            self.assertIsNone(c.begin(sid, {'trial_id':'T1'}))
            attempt = c.begin(sid, {'trial_id':'T2'})
            c.finish(attempt, 'complete', 3, 4, {'events':[]})
            rows = c.db.execute('select trial_id,attempt,status from phase11_attempts order by id').fetchall()
            self.assertEqual(rows, [('T1',1,'complete'),('T2',1,'interrupted'),('T2',2,'complete')])
            path=Path(t)/'progress.csv'
            c.export(sid,path)
            self.assertIn('interrupted',path.read_text())
            c.close()

    def test_open_existing_checkpoint_keeps_old_rows_and_adds_strict_table(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'old.sqlite'
            with sqlite3.connect(path) as db:
                db.execute('create table phase11_sessions (id integer primary key, identity_json text not null, created_utc text)')
                db.execute('insert into phase11_sessions(id,identity_json) values(1,?)', ('{}',))
            c=m.Checkpoint(path)
            self.assertEqual(c.db.execute('select identity_json from phase11_sessions where id=1').fetchone(),('{}',))
            self.assertIsNotNone(c.db.execute("select name from sqlite_master where type='table' and name='phase11_strict_matrices'").fetchone())
            c.close()

    def test_code_and_plan_hashes_detect_modification(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            for name in m.CODE_FILES:
                p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text('x')
            plan=root/'plan.csv';plan.write_text('one')
            base=root/'base.json';base.write_text('{}')
            identity=m.make_identity(plan,base,3,{'mode':'test'},root)
            plan.write_text('two')
            changed=m.make_identity(plan,base,3,{'mode':'test'},root)
            self.assertNotEqual(identity['plan_sha256'],changed['plan_sha256'])


if __name__ == '__main__': unittest.main()
