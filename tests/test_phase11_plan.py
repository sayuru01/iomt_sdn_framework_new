import importlib.util
import json
import unittest
from collections import Counter
from pathlib import Path

PATH = Path(__file__).resolve().parents[1]/'experiments/phase11_plan.py'
spec = importlib.util.spec_from_file_location('phase11_plan', PATH)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class PlanTests(unittest.TestCase):
    def test_balanced_and_all_host_attack_type_pairs(self):
        rows = module.build_plan(11)
        self.assertEqual(Counter(row['label'] for row in rows), {'normal':30, 'attack':30})
        self.assertEqual(len({row['trial_id'] for row in rows}), 60)
        combinations = {(row['host'],row['attack_type']) for row in rows if row['label']=='attack'}
        self.assertEqual(combinations, {(host, attack) for host in module.HOSTS for attack in module.ATTACK_TYPES})
        self.assertEqual(rows, module.build_plan(11))
        self.assertNotEqual(rows, module.build_plan(12))
        self.assertTrue(all('rate_pps' not in row for row in rows))


    def test_populated_plan_has_valid_candidates_and_matches_baseline(self):
        root = PATH.parents[1]
        baseline = json.loads((root/'baseline_stats.json').read_text())
        rows = module.populate_plan(module.build_plan(11), baseline)
        attacks = [row for row in rows if row['label'] == 'attack']
        self.assertEqual(len(attacks), 30)
        for row in attacks:
            self.assertTrue(row['targets'])
            self.assertTrue(row['ports'])
            self.assertGreater(row['rate_pps'], 0)
            self.assertGreater(row['observation_s'], row['traffic_duration_s'])
            self.assertNotIn(f"10.0.0.{row['host'][1:]}", row['targets'].split(';'))
        h5 = {row['intensity_category']: row['rate_pps'] for row in attacks
              if row['host'] == 'h5' and row['attack_type'] == 'PACKET_BURST'}
        packet = baseline['h5']['packet_delta']
        threshold2 = packet['packets_per_second_mean'] + 2*packet['packets_per_second_sd']
        threshold3 = packet['packets_per_second_mean'] + 3*packet['packets_per_second_sd']
        self.assertLess(h5['below_k2'], threshold2)
        self.assertGreater(h5['between_k2_k3'], threshold2)
        self.assertLess(h5['between_k2_k3'], threshold3)
        self.assertGreater(h5['above_k3'], threshold3)



if __name__ == '__main__':
    unittest.main()
