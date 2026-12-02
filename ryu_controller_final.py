from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import (
    MAIN_DISPATCHER, CONFIG_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
)
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ether_types, ipv4, tcp, udp
from ryu.lib import hub
from modules.module1_detect import Module1Detector
from modules.module3_contain import Module3Contain, DROP_PRIORITY
from modules.pilot_port_scan import PilotPortScan
from modules.source_classification import classify_source
import csv
import json
import os
import time

NORMAL_INTERVAL = 1.0
# Tolerate scheduling jitter while keeping observations close to baseline duration.
DETECTION_MIN_WINDOW_SECONDS = 0.9
FAST_INTERVAL = 0.1
FAST_MODE_HOLD = 2.5
FORCE_FAST = os.environ.get("FORCE_FAST_BASELINE", "0") == "1"
OBSERVATION_ONLY = os.environ.get("OBSERVATION_ONLY", "0") == "1"
PILOT_H8_PORT_SCAN = os.environ.get("PILOT_H8_PORT_SCAN", "0") == "1"
PHASE11_HEALTH = os.environ.get("PHASE11_HEALTH", "0") == "1"
FLOW_IDLE_TIMEOUT = 600
IP_FLOW_PRIORITY = 10
L2_FLOW_PRIORITY = 1

LOG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'logs')
os.makedirs(LOG_DIR, exist_ok=True)   # create logs/ dir if not present
HOST_BY_MAC = {f"00:00:00:00:00:{i:02d}": f"h{i}" for i in range(1, 11)}
HOST_BY_IP = {f"10.0.0.{i}": f"h{i}" for i in range(1, 11)}
ACCESS_DPID = {"h1": 1, "h2": 1, "h3": 1, "h10": 1, "h4": 2, "h5": 2, "h6": 2, "h7": 3, "h8": 3, "h9": 3}
# Verified against topology.py's link order, Mininet port allocation and PacketIn logs.
ACCESS_PORT = {'h1': 1, 'h2': 2, 'h3': 3, 'h4': 1, 'h5': 2, 'h6': 3, 'h7': 1, 'h8': 2, 'h9': 3, 'h10': 4}
HOSPITAL_HOSTS = {ip: (host, ACCESS_DPID[host], ACCESS_PORT[host])
                  for ip, host in HOST_BY_IP.items() if host != 'h10'}
EXTERNAL_INGRESSES = {(ACCESS_DPID['h10'], ACCESS_PORT['h10'])}


class IoMTController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(IoMTController, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        self.fast_mode = FORCE_FAST
        self._fast_mode_until = 0.0
        self._pending = {}
        self._prev = {}
        self._external_prev = {}
        self._external_flow_observations = []
        self._primed_datapaths = set()
        self._flow_observations = []
        self._packetin_counts = {}
        self._last_reply_time = {}
        self.latest_summary = {}
        self._detection_windows = {}
        self.latest_detection_events = {}
        self.detect_module = None if OBSERVATION_ONLY or PILOT_H8_PORT_SCAN else Module1Detector()
        if self.detect_module is not None:
            self._classification_baseline = self.detect_module.baseline_stats
        else:
            try:
                with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'baseline_stats.json')) as f:
                    self._classification_baseline = json.load(f)
            except (OSError, ValueError):
                self._classification_baseline = {}
        self._seen_source_classes = set()
        self._open_log()
        self.contain_module = (Module3Contain(self.datapaths, LOG_DIR, hub.spawn_after)
                               if os.environ.get("ENABLE_CONTAINMENT", "0") == "1"
                               and not (OBSERVATION_ONLY or PILOT_H8_PORT_SCAN or FORCE_FAST) else None)
        self.pilot_port_scan = PilotPortScan(LOG_DIR) if PILOT_H8_PORT_SCAN and not OBSERVATION_ONLY and not FORCE_FAST else None
        self.monitor_thread = hub.spawn(self._poll_flow_stats)
        print("\n[*] Ryu Controller Ready (FINAL verified version).")
        print(f"[*] Two-tier polling: normal={NORMAL_INTERVAL}s fast={FAST_INTERVAL}s")
        print(f"[*] Raw baseline log: {self._log_path}")
        print("[*] Waiting for switches to connect...")

    def _open_log(self):
        stamp = time.strftime("%Y%m%d_%H%M%S")
        prefix = "fast_baseline_raw_" if FORCE_FAST else "baseline_raw_"
        self._log_path = os.path.join(LOG_DIR, f"{prefix}{stamp}.csv")
        self._log_file = open(self._log_path, "w", newline="")
        self._log_writer = csv.writer(self._log_file)
        self._log_writer.writerow(["timestamp", "datapath_id", "host", "packet_delta", "distinct_dst_ips", "distinct_dst_ports", "fast_mode", "poll_interval_s"])
        self._log_file.flush()
        self._flow_log_path = os.path.join(LOG_DIR, f"flow_observations_{stamp}.csv")
        self._flow_log_file = open(self._flow_log_path, "w", newline="")
        self._flow_log_writer = csv.writer(self._flow_log_file)
        self._flow_log_writer.writerow(["timestamp", "datapath_id", "source_host", "source_ip", "destination_ip", "protocol", "destination_port", "packet_delta", "poll_interval_s", "observation_source"])
        self._flow_log_file.flush()
        self._packetin_log_path = os.path.join(LOG_DIR, f"packetin_diagnostic_{stamp}.csv")
        self._packetin_log_file = open(self._packetin_log_path, "w", newline="")
        self._packetin_log_writer = csv.writer(self._packetin_log_file)
        self._packetin_log_writer.writerow(["timestamp", "datapath_id", "source_host", "source_ip", "destination_ip", "protocol", "destination_port", "in_port", "buffer_id", "flood"])
        self._packetin_log_file.flush()
        self._classification_log_path = os.path.join(LOG_DIR, f"source_classification_{stamp}.csv")
        self._classification_log_file = open(self._classification_log_path, "w", newline="")
        self._classification_log_writer = csv.writer(self._classification_log_file)
        self._classification_log_writer.writerow(['timestamp', 'source_ip', 'host_id', 'dpid', 'ingress_port', 'source_class', 'reason'])
        self._classification_log_file.flush()
        self._detection_event_log_path = os.path.join(LOG_DIR, f'detection_events_{stamp}.jsonl')
        self._detection_event_log_file = open(self._detection_event_log_path, 'w')
        if PHASE11_HEALTH:
            self._phase11_health_path = os.path.join(LOG_DIR, f'phase11_health_{stamp}.csv')
            self._phase11_health_file = open(self._phase11_health_path, 'w', newline='')
            self._phase11_health_writer = csv.writer(self._phase11_health_file)
            self._phase11_health_writer.writerow(['timestamp', 'switch_dpid'])
            self._phase11_health_file.flush()

    def _record_detection_events(self, dpid, events):
        self.latest_detection_events[dpid] = events
        for event in events:
            self._detection_event_log_file.write(json.dumps(event) + '\n')
        if events:
            self._detection_event_log_file.flush()
        contain = getattr(self, 'contain_module', None)
        if contain is not None:
            for event in events:
                try:
                    contain.request(event)
                except Exception as exc:
                    print(f'[!] Containment request failed: {exc}')

    def _classify_and_log_source(self, source_ip, dpid, ingress_port):
        source_class = classify_source(source_ip, dpid, ingress_port, HOSPITAL_HOSTS,
                                       self._classification_baseline, EXTERNAL_INGRESSES)
        if source_class != 'internal_known':
            key = (source_ip, dpid, ingress_port, source_class)
            if key not in self._seen_source_classes:
                reason = 'BASELINE_MISSING' if source_class == 'internal_missing_baseline' else 'SOURCE_CLASSIFIED'
                host = '' if source_class == 'external' and source_ip in HOSPITAL_HOSTS else HOST_BY_IP.get(source_ip, '')
                try:
                    self._classification_log_writer.writerow([f'{time.time():.6f}', source_ip, host, dpid, ingress_port, source_class, reason])
                    self._classification_log_file.flush()
                    self._seen_source_classes.add(key)
                except (OSError, csv.Error) as e:
                    print(f'[!] Source classification logging failed: {e}')
                prefix = '[!]' if source_class == 'internal_missing_baseline' else '[i]'
                print(f'{prefix} {reason}: source={source_ip} host={host} class={source_class} dpid={dpid} port={ingress_port}')
        return source_class

    def _log_summary(self, now, dpid, summary, poll_interval):
        for host in sorted(summary):
            s = summary[host]
            self._log_writer.writerow([f"{now:.3f}", dpid, host, s["packets"], len(s["dst_ips"]), len(s["dst_ports"]), int(self.fast_mode), "" if poll_interval is None else f"{poll_interval:.3f}"])
        self._log_file.flush()

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        print(f"[+] Switch Connected: Datapath ID {datapath.id}")
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
        elif ev.state == DEAD_DISPATCHER:
            contain = getattr(self, "contain_module", None)
            if contain is not None:
                contain.disconnected(dp)
            if self.datapaths.pop(dp.id, None) is not None:
                print(f"[-] Switch Disconnected: Datapath ID {dp.id}")
            self._pending.pop(dp.id, None)
            self._packetin_counts.pop(dp.id, None)
            self._primed_datapaths.discard(dp.id)
            self._last_reply_time.pop(dp.id, None)
            for key in [key for key in self._detection_windows if key[0] == dp.id]:
                del self._detection_windows[key]
            for key in [key for key in self._prev if key[0] == dp.id]:
                del self._prev[key]
            for key in [key for key in self._external_prev if key[0] == dp.id]:
                del self._external_prev[key]

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def containment_barrier_reply(self, ev):
        if self.contain_module is not None:
            self.contain_module.barrier_reply(ev.msg.datapath, ev.msg.xid)

    @set_ev_cls(ofp_event.EventOFPErrorMsg, [CONFIG_DISPATCHER, MAIN_DISPATCHER])
    def containment_error(self, ev):
        if self.contain_module is not None:
            self.contain_module.switch_error(ev.msg.datapath, ev.msg.xid, ev.msg.type, ev.msg.code)

    def add_flow(self, datapath, priority, match, actions, buffer_id=None, idle_timeout=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        kwargs = dict(datapath=datapath, priority=priority, match=match, instructions=inst, idle_timeout=idle_timeout)
        if buffer_id:
            kwargs["buffer_id"] = buffer_id
        datapath.send_msg(parser.OFPFlowMod(**kwargs))

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]
        if eth.ethertype in (ether_types.ETH_TYPE_IPV6, ether_types.ETH_TYPE_LLDP):
            return
        dst = eth.dst
        src = eth.src
        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port
        out_port = self.mac_to_port[dpid][dst] if dst in self.mac_to_port[dpid] else ofproto.OFPP_FLOOD
        actions = [parser.OFPActionOutput(out_port)]

        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt is not None:
            source_class = self._classify_and_log_source(ip_pkt.src, dpid, in_port)
            if source_class == 'external' and self.detect_module is not None and not FORCE_FAST and not OBSERVATION_ONLY:
                try:
                    policy = self.detect_module.check(
                        None if ip_pkt.src in HOSPITAL_HOSTS else HOST_BY_IP.get(ip_pkt.src),
                        {'packets': 1}, self.fast_mode, None,
                        source_ip=ip_pkt.src, source_class=source_class,
                        target_ips=[ip_pkt.dst], switch_dpid=dpid, ingress_port=in_port,
                    )
                    self._record_detection_events(dpid, policy['events'])
                except Exception as e:
                    print(f'[!] External PacketIn policy processing failed: {e}')
            kw = dict(eth_type=ether_types.ETH_TYPE_IP, ipv4_src=ip_pkt.src, ipv4_dst=ip_pkt.dst, ip_proto=ip_pkt.proto)
            t = pkt.get_protocol(tcp.tcp)
            u = pkt.get_protocol(udp.udp)
            if t is not None:
                kw['tcp_dst'] = t.dst_port
            elif u is not None:
                kw['udp_dst'] = u.dst_port
            host = HOST_BY_IP.get(ip_pkt.src)
            if (host is not None and ACCESS_DPID.get(host) == dpid
                    and (source_class == 'internal_known'
                         or (source_class == 'external' and ip_pkt.src not in HOSPITAL_HOSTS))):
                if msg.buffer_id == ofproto.OFP_NO_BUFFER:
                    key = (host, ip_pkt.src, ip_pkt.dst, ip_pkt.proto,
                           kw.get('tcp_dst', kw.get('udp_dst')))
                    counts = self._packetin_counts.setdefault(dpid, {})
                    counts[key] = counts.get(key, 0) + 1
                try:
                    self._packetin_log_writer.writerow([
                        f"{time.time():.6f}", dpid, host, ip_pkt.src, ip_pkt.dst,
                        ip_pkt.proto, kw.get('tcp_dst', kw.get('udp_dst')), in_port,
                        msg.buffer_id, out_port == ofproto.OFPP_FLOOD,
                    ])
                    self._packetin_log_file.flush()
                except (OSError, csv.Error) as e:
                    print(f"[!] PacketIn diagnostic logging failed: {e}")
            match = parser.OFPMatch(in_port=in_port, **kw)
            priority, idle = IP_FLOW_PRIORITY, FLOW_IDLE_TIMEOUT
        else:
            match = parser.OFPMatch(in_port=in_port, eth_type=ether_types.ETH_TYPE_ARP, eth_dst=dst, eth_src=src)
            priority, idle = L2_FLOW_PRIORITY, 0

        if out_port != ofproto.OFPP_FLOOD:
            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                self.add_flow(datapath, priority, match, actions, msg.buffer_id, idle)
                return
            self.add_flow(datapath, priority, match, actions, None, idle)

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data
        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id, in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

    def trigger_fast_mode(self):
        self.fast_mode = True
        self._fast_mode_until = time.time() + FAST_MODE_HOLD

    def _poll_flow_stats(self):
        while True:
            if not FORCE_FAST and self.fast_mode and time.time() >= self._fast_mode_until:
                self.fast_mode = False
                print("[*] Back to NORMAL polling")
            for dp in list(self.datapaths.values()):
                try:
                    dp.send_msg(dp.ofproto_parser.OFPFlowStatsRequest(dp))
                except Exception as e:
                    print(f"[!] stats request failed on dp {dp.id}: {e}")
            hub.sleep(FAST_INTERVAL if FORCE_FAST or self.fast_mode else NORMAL_INTERVAL)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, ev):
        msg = ev.msg
        dpid = msg.datapath.id
        self._pending.setdefault(dpid, []).extend(msg.body)
        if msg.flags & msg.datapath.ofproto.OFPMPF_REPLY_MORE:
            return
        body = self._pending.pop(dpid, [])
        now = time.time()
        last = self._last_reply_time.get(dpid)
        poll_interval = None if last is None else now - last
        self._last_reply_time[dpid] = now
        try:
            summary = self._summarize(dpid, body)
            self.latest_summary[dpid] = summary
            self._log_summary(now, dpid, summary, poll_interval)
            for observation in self._flow_observations:
                self._flow_log_writer.writerow([f"{now:.3f}", dpid, *observation[:6], "" if poll_interval is None else f"{poll_interval:.3f}", observation[6]])
            self._flow_log_file.flush()
            if not FORCE_FAST and not OBSERVATION_ONLY:
                if self.pilot_port_scan is not None:
                    self.pilot_port_scan.check(now, self._flow_observations)
                else:
                    events = []
                    for src_ip, dst_ip, port, count in self._external_flow_observations:
                        policy = self.detect_module.check(
                            None if src_ip in HOSPITAL_HOSTS else HOST_BY_IP.get(src_ip),
                            {'packets': count}, self.fast_mode, poll_interval,
                            source_ip=src_ip, source_class='external',
                            target_ips=[dst_ip] if dst_ip is not None else [],
                            switch_dpid=dpid, ingress_port=port,
                        )
                        events.extend(policy['events'])
                    for host in summary:
                        source_ip = next(ip for ip, name in HOST_BY_IP.items() if name == host)
                        source_class = self._classify_and_log_source(source_ip, dpid, ACCESS_PORT[host])
                        if source_class == 'external':
                            continue
                        has_observations = any(item[0] == host for item in self._flow_observations)
                        sample, elapsed, has_observations = self._detection_sample(
                            dpid, host, summary[host], poll_interval, has_observations,
                            source_class)
                        if sample is None:
                            continue
                        result = self.detect_module.check(
                            host, sample, self.fast_mode, elapsed,
                            source_ip=source_ip, source_class=source_class,
                            target_ips=sorted(ip for ip in sample['dst_ips'] if ip is not None),
                            switch_dpid=dpid,
                            ingress_port=ACCESS_PORT[host] if has_observations else None,
                        )
                        events.extend(result['events'])
                        if result['request_fast']:
                            self.trigger_fast_mode()
                    self._record_detection_events(dpid, events)
                    # Opt-in proof that this detection poll completed successfully.
                    if PHASE11_HEALTH:
                        self._phase11_health_writer.writerow([f'{time.time():.6f}', dpid])
                        self._phase11_health_file.flush()
        except Exception as e:
            print(f"[!] stats processing failed on dp {dpid}: {e}")

    def _detection_sample(self, dpid, host, summary, interval, has_observations, source_class):
        # Missing-baseline reporting and first-poll behavior remain immediate.
        if source_class != 'internal_known' or interval is None or interval <= 0:
            return summary, interval, has_observations
        if not hasattr(self, '_detection_windows'):
            self._detection_windows = {}
        key = (dpid, host)
        window = self._detection_windows.setdefault(key, {
            'elapsed': 0.0, 'packets': 0, 'dst_ips': set(), 'dst_ports': set(),
            'has_observations': False,
        })
        window['elapsed'] += interval
        window['packets'] += summary['packets']
        window['dst_ips'].update(summary['dst_ips'])
        window['dst_ports'].update(summary['dst_ports'])
        window['has_observations'] |= has_observations
        if window['elapsed'] < DETECTION_MIN_WINDOW_SECONDS:
            return None, None, False
        self._detection_windows.pop(key)
        return window, window['elapsed'], window['has_observations']

    def _summarize(self, dpid, body):
        summary = {h: {"packets": 0, "dst_ips": set(), "dst_ports": set()} for h, d in ACCESS_DPID.items() if d == dpid}
        self._flow_observations = []
        self._external_flow_observations = []
        primed = dpid in self._primed_datapaths
        for stat in body:
            # Containment DROP counters measure blocked attempts, not forwarded traffic.
            if getattr(stat, 'priority', None) == DROP_PRIORITY:
                continue
            m = stat.match
            src_ip = m.get('ipv4_src')
            if src_ip is None:
                continue
            source_class = self._classify_and_log_source(src_ip, dpid, m.get('in_port'))
            if source_class == 'external':
                external_key = (dpid, m.get('in_port'), src_ip, m.get('ipv4_dst'),
                                m.get('ip_proto'), m.get('tcp_dst'), m.get('udp_dst'))
                duration = stat.duration_sec + stat.duration_nsec / 1e9
                previous = self._external_prev.get(external_key)
                if previous is None:
                    external_delta = stat.packet_count if primed else 0
                elif stat.packet_count < previous[0] or duration < previous[1]:
                    external_delta = 0
                else:
                    external_delta = stat.packet_count - previous[0]
                self._external_prev[external_key] = (stat.packet_count, duration)
                if external_delta > 0:
                    self._external_flow_observations.append((src_ip, m.get('ipv4_dst'), m.get('in_port'), external_delta))
            host = HOST_BY_IP.get(src_ip)
            if (host is None or ACCESS_DPID.get(host) != dpid
                    or not (source_class == 'internal_known'
                            or (source_class == 'external' and src_ip not in HOSPITAL_HOSTS))):
                continue
            dst_ip = m.get('ipv4_dst')
            proto = m.get('ip_proto')
            dport = m.get('tcp_dst') or m.get('udp_dst')
            key = (dpid, src_ip, dst_ip, proto, dport, m.get('in_port'))
            duration = stat.duration_sec + stat.duration_nsec / 1e9
            prev = self._prev.get(key)
            if prev is None:
                delta = stat.packet_count if primed else 0
            elif stat.packet_count < prev[0] or duration < prev[1]:
                delta = 0
            else:
                delta = stat.packet_count - prev[0]
            self._prev[key] = (stat.packet_count, duration, stat.byte_count)
            if delta > 0:
                self._flow_observations.append((host, src_ip, dst_ip, proto, dport, delta, 'flow_counter'))
                s = summary[host]
                s["packets"] += delta
                s["dst_ips"].add(dst_ip)
                if dport is not None:
                    s["dst_ports"].add(dport)
        for (host, src_ip, dst_ip, proto, dport), count in self._packetin_counts.pop(dpid, {}).items():
            self._flow_observations.append((host, src_ip, dst_ip, proto, dport, count, 'packet_in'))
            s = summary[host]
            s["packets"] += count
            s["dst_ips"].add(dst_ip)
            if dport is not None:
                s["dst_ports"].add(dport)
        self._primed_datapaths.add(dpid)
        return summary
