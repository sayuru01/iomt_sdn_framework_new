import csv
import io
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import Mock, patch
import ryu_controller_final as c


class HealthTests(unittest.TestCase):
    def app(self):
        app=object.__new__(c.IoMTController)
        app._pending={};app._last_reply_time={};app.latest_summary={};app.latest_detection_events={}
        app._flow_observations=[];app._external_flow_observations=[];app.fast_mode=False
        app._summarize=Mock(return_value={'h5':{'packets':0,'dst_ips':set(),'dst_ports':set()}})
        app._log_summary=Mock();app._flow_log_file=io.StringIO();app._flow_log_writer=csv.writer(app._flow_log_file)
        app._detection_event_log_file=io.StringIO();app._phase11_health_file=io.StringIO()
        app._phase11_health_writer=csv.writer(app._phase11_health_file)
        app._classify_and_log_source=Mock(return_value='internal_known')
        app.detect_module=SimpleNamespace(check=Mock(return_value={'request_fast':False,'events':[]}))
        app.pilot_port_scan=None
        return app

    def test_marker_only_after_successful_detection_processing(self):
        app=self.app();dp=SimpleNamespace(id=2,ofproto=SimpleNamespace(OFPMPF_REPLY_MORE=1))
        event=SimpleNamespace(msg=SimpleNamespace(datapath=dp,body=[],flags=0))
        with patch.object(c,'PHASE11_HEALTH',True),patch.object(c,'FORCE_FAST',False),patch.object(c,'OBSERVATION_ONLY',False),redirect_stdout(io.StringIO()):
            app.flow_stats_reply_handler(event)
            self.assertEqual(len(list(csv.reader(io.StringIO(app._phase11_health_file.getvalue())))),1)
            app.detect_module.check.side_effect=RuntimeError('detection failed')
            # A first-poll interval causes a detector call; clear the interval for this test.
            app._last_reply_time.clear()
            app.flow_stats_reply_handler(event)
            self.assertEqual(len(list(csv.reader(io.StringIO(app._phase11_health_file.getvalue())))),1)
            self.assertEqual(app._detection_event_log_file.getvalue(),'')


if __name__=='__main__':unittest.main()
