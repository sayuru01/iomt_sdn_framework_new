import contextlib
import importlib.util
import io
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('phase5', ROOT/'experiments/phase5_attack_sim.py')
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)


class FakeClock:
    value = 0.0
    def monotonic(self): return self.value
    def sleep(self, seconds): self.value += seconds
    def time(self): return 1000 + self.value


class FakeSocket:
    def __init__(self): self.sends = []
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def sendto(self, data, target): self.sends.append(target)


class Phase5Tests(unittest.TestCase):
    def test_scheduled_sends_cycle_destinations_and_report(self):
        clock, sock, output = FakeClock(), FakeSocket(), io.StringIO()
        argv = ['phase5','--targets','10.0.0.6','10.0.0.7','--ports','5005','6001','--rate','2','--duration','2']
        with patch.object(sys, 'argv', argv), patch.object(m, 'time', clock), patch.object(m.socket, 'socket', return_value=sock), contextlib.redirect_stdout(output):
            m.main()
        report = json.loads(output.getvalue())
        self.assertEqual(report['send_succeeded'], 4)
        self.assertEqual(sock.sends, [('10.0.0.6',5005),('10.0.0.6',6001),('10.0.0.7',5005),('10.0.0.7',6001)])
        self.assertEqual(report['scheduled_rate_pps'], 2)


if __name__ == '__main__':
    unittest.main()
