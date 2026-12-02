"""Sequential, resumable internal trials against an already-running Mininet/Ryu.

Requires explicit controller and Mininet host PIDs; never creates or deletes a
network. Traffic is sent only with --execute. Results require later review.
"""
import argparse
import csv
import fcntl
import ipaddress
import json
import math
import os
import platform
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'experiments'))
from phase11_checkpoint import Checkpoint, make_identity
from phase11_accuracy import score

HOSTS = {f'h{i}' for i in range(1, 10)}
ATTACKS = {'PACKET_BURST', 'PORT_SCAN', 'LATERAL_MOVEMENT'}


def read_plan(path):
    with open(path, newline='', encoding='utf-8') as file:
        rows = list(csv.DictReader(file))
    if len(rows) != 60 or sum(r.get('label') == 'attack' for r in rows) != 30 or sum(r.get('label') == 'normal' for r in rows) != 30:
        raise ValueError('Plan must contain exactly 30 normal and 30 attack trials')
    if len({r.get('trial_id') for r in rows}) != 60 or any(not r.get('trial_id') for r in rows):
        raise ValueError('Trial IDs must be nonempty and unique')
    for r in rows:
        if r.get('host') not in HOSTS:
            raise ValueError('Each trial requires hospital host h1-h9')
        try:
            obs = float(r['observation_s'])
            if not math.isfinite(obs) or obs <= 0:
                raise ValueError()
            if r['label'] == 'attack':
                duration, rate = float(r['traffic_duration_s']), float(r['rate_pps'])
                if r.get('attack_type') not in ATTACKS or not (math.isfinite(duration) and math.isfinite(rate) and 0 < duration < obs and rate > 0):
                    raise ValueError()
                targets = r.get('targets', '').split(';')
                ports = r.get('ports', '').split(';')
                if not targets or not ports:
                    raise ValueError()
                if any(ipaddress.ip_address(x).version != 4 for x in targets):
                    raise ValueError()
                if any(not 1 <= int(port) <= 65535 for port in ports):
                    raise ValueError()
        except (ValueError, KeyError, TypeError):
            raise ValueError(f"Incomplete/invalid parameters for trial {r.get('trial_id')}")
    return rows


def process_environment(pid):
    raw = Path(f'/proc/{pid}/environ').read_bytes().split(b'\0')
    return dict(item.decode().split('=', 1) for item in raw if b'=' in item)


def verify_controller(pid, k, raw_log, flow_log, event_log, health_log):
    os.kill(pid, 0)
    env = process_environment(pid)
    if float(env.get('BASELINE_K', '3')) != k:
        raise ValueError('Controller BASELINE_K differs from requested k')
    if env.get('PHASE11_HEALTH', '0') != '1':
        raise ValueError('Controller must start with PHASE11_HEALTH=1')
    for key in ('ENABLE_CONTAINMENT', 'OBSERVATION_ONLY', 'PILOT_H8_PORT_SCAN', 'FORCE_FAST_BASELINE'):
        if env.get(key, '0') != '0':
            raise ValueError(f'{key} must be 0/unset for detection trials')
    cmdline = Path(f'/proc/{pid}/cmdline').read_bytes().replace(b'\0', b' ')
    if b'ryu-manager' not in cmdline or b'ryu_controller_final.py' not in cmdline:
        raise ValueError('PID is not the requested ryu-manager controller')
    opened = set()
    for fd in Path(f'/proc/{pid}/fd').iterdir():
        try:
            opened.add(os.path.realpath(str(fd)))
        except OSError:
            continue
    if not {str(Path(raw_log).resolve()), str(Path(flow_log).resolve()), str(Path(event_log).resolve()), str(Path(health_log).resolve())}.issubset(opened):
        raise ValueError('Provided logs are not all open by controller PID')


def verify_hosts(pids):
    if set(pids) != HOSTS or len(set(pids.values())) != 9:
        raise ValueError('Provide a unique live Mininet PID for every h1-h9')
    for host, pid in pids.items():
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            raise ValueError(f'Invalid PID for {host}')
        result = subprocess.run(['mnexec', '-a', str(pid), 'ip', '-o', '-4', 'addr', 'show'],
                                text=True, capture_output=True, check=True)
        expected = f'10.0.0.{host[1:]}/'
        if expected not in result.stdout:
            raise ValueError(f'{host} PID does not have expected IPv4 address')


def read_csv_rows(path):
    with open(path, newline='', encoding='utf-8') as file:
        return list(csv.DictReader(file))


def neutral_rows(host, k, baseline, rows, since, now):
    """Conservative check that recent normal-tier samples clear alert/watch state."""
    stats = baseline[host]
    recent = []
    for row in rows:
        try:
            ts, dt = float(row['timestamp']), float(row['poll_interval_s'])
            if row['host'] == host and since <= ts <= now and row.get('fast_mode') == '0' and 0.9 <= dt <= 1.5:
                recent.append((ts, dt, row))
        except (ValueError, KeyError, TypeError):
            continue
    if len(recent) < 3 or now - recent[-1][0] > 3:
        return False
    for _ts, dt, row in recent[-3:]:
        for feature, field in (('packet_delta','packet_delta'),('dst_ips','distinct_dst_ips'),('dst_ports','distinct_dst_ports')):
            f = stats[feature]
            mean = f['packets_per_second_mean'] if feature == 'packet_delta' else f['mean']
            sd = f['packets_per_second_sd'] if feature == 'packet_delta' else f['sd']
            threshold = mean + k*sd
            watch = mean + 0.5*k*sd
            # Jitter hosts require the below-half reset; others must also be below watch.
            limit = threshold*0.5 if host in {'h4','h5','h6','h7','h9'} else min(threshold, watch)
            value = float(row[field]) / dt if feature == 'packet_delta' else float(row[field])
            if not math.isfinite(value) or value >= limit:
                return False
    return True


def wait_for_neutral(host, k, baseline, raw_path, since, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if neutral_rows(host, k, baseline, read_csv_rows(raw_path), since, time.time()):
            return True
        time.sleep(1)
    return False


def wait_for_network_neutral(k, baseline, raw_path, since, timeout=60):
    """Normal trial begins only after all hospital hosts show neutral samples."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rows, now = read_csv_rows(raw_path), time.time()
        if all(neutral_rows(host, k, baseline, rows, since, now) for host in HOSTS):
            return True
        time.sleep(1)
    return False


def collect_trial_evidence(trial, start, end, raw_path, flow_path, event_path):
    host = trial['host']
    raw = []
    for row in read_csv_rows(raw_path):
        try:
            ts = float(row['timestamp'])
            if row['host'] == host and start <= ts <= end:
                raw.append(row)
        except (ValueError, KeyError):
            continue
    events = []
    with open(event_path, encoding='utf-8') as file:
        for line in file:
            if line.strip():
                e = json.loads(line)
                if isinstance(e.get('timestamp'), (int,float)) and start <= e['timestamp'] < end:
                    events.append(e)
    flows = []
    for row in read_csv_rows(flow_path):
        try:
            ts = float(row['timestamp'])
            if row['source_host'] == host and start <= ts <= end:
                flows.append(row)
        except (ValueError, KeyError):
            continue
    return raw, flows, events


def ensure_no_active_generator():
    """Never overlap a prior orphaned generator; do not kill external processes."""
    marker = str(ROOT/'experiments/phase5_attack_sim.py').encode()
    for process in Path('/proc').iterdir():
        if not process.name.isdigit():
            continue
        try:
            cmd = (process/'cmdline').read_bytes().split(b'\0')
        except (OSError, ProcessLookupError):
            continue
        if marker in cmd:
            raise RuntimeError('A Phase 11 traffic generator is still running; wait for it to finish')


def run_sender(command, timeout):
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, start_new_session=True)
    try:
        output, error = process.communicate(timeout=timeout)
    except BaseException:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
        raise
    if process.returncode != 0:
        raise RuntimeError(f'Sender failed: {error.strip()}')
    return json.loads(output.strip().splitlines()[-1])


def health_coverage(host, label, start, end, health_path, max_gap=5.0):
    """Require recent, continuous completed-poll markers on relevant switches."""
    source_dpid = 1 if host in {'h1','h2','h3'} else 2 if host in {'h4','h5','h6'} else 3
    required = {1, 2, 3} if label == 'normal' else {source_dpid}
    timestamps = {dpid: [] for dpid in required}
    with open(health_path, newline='', encoding='utf-8') as file:
        for row in csv.DictReader(file):
            try:
                dpid, ts = int(row['switch_dpid']), float(row['timestamp'])
                if dpid in required and math.isfinite(ts) and start <= ts <= end:
                    timestamps[dpid].append(ts)
            except (KeyError, ValueError):
                continue
    counts = {str(dpid): len(timestamps[dpid]) for dpid in sorted(required)}
    for dpid in required:
        stamps = sorted(timestamps[dpid])
        if len(stamps) < 2 or stamps[0]-start > max_gap or end-stamps[-1] > max_gap:
            return {'ok': False, 'counts': counts, 'reason': f'Insufficient detector coverage on switch {dpid}'}
        if any(b-a > max_gap for a, b in zip(stamps, stamps[1:])):
            return {'ok': False, 'counts': counts, 'reason': f'Detector coverage gap on switch {dpid}'}
    return {'ok': True, 'counts': counts, 'reason': ''}


def validate_baseline(baseline, k):
    for host in HOSTS:
        stats = baseline[host]
        for feature in ('packet_delta','dst_ips','dst_ports'):
            row = stats[feature]
            keys = ('packets_per_second_mean','packets_per_second_sd') if feature == 'packet_delta' else ('mean','sd')
            values = [row[key] for key in keys]
            if any(isinstance(x,bool) or not isinstance(x,(int,float)) or not math.isfinite(x) or x < 0 for x in values):
                raise ValueError(f'Invalid baseline for {host} {feature}')
            if values[0] + k*values[1] <= 0:
                raise ValueError(f'Zero threshold would break detection for {host} {feature}')


def trial_valid(trial, raw, flows, sender, health_polls):
    if not health_polls.get('ok'):
        return False, health_polls.get('reason', 'Detector coverage not verified')
    if not raw or not any(row.get('poll_interval_s') for row in raw):
        return False, 'No poll observations for source host'
    if trial['label'] == 'normal':
        minimum = 20 if trial['host'] in {'h4','h5','h6','h7','h9'} else 0
        if not any(int(r['packet_delta']) > minimum for r in raw):
            return False, 'Expected normal source activity not observed'
        return True, ''
    if not sender or sender.get('send_errors') or sender.get('send_succeeded', 0) <= 0:
        return False, 'Sender failed or no packets sent'
    expected = {(ip, port) for ip in trial['targets'].split(';') for port in trial['ports'].split(';')}
    seen = {(r.get('destination_ip'), r.get('destination_port')) for r in flows if int(r.get('packet_delta') or 0) > 0}
    if not expected.issubset(seen):
        return False, 'Some intended destination/port observations missing'
    return True, ''


def export_reports(checkpoint, session, plan_count, output, k):
    """Update DB matrix and CSVs from latest attempts; incomplete != TN/FN."""
    attempts = checkpoint.latest_attempts(session)
    rows, events = [], []
    invalid = interrupted = running = 0
    for trial_id, status, plan_json, start, end, result_json in attempts:
        if status != 'complete':
            if status == 'invalid': invalid += 1
            elif status == 'interrupted': interrupted += 1
            else: running += 1
            continue
        plan = json.loads(plan_json)
        result = json.loads(result_json)
        rows.append(dict(plan, trial_id=trial_id, start=start, end=end, status='complete'))
        events.extend(result.get('events', []))
    scored, counts = score(rows, events)
    strict = counts.pop('strict')
    counts['invalid'] = invalid
    strict['invalid'] = invalid
    counts.update(k=k, completed=len(rows), planned=plan_count,
                  pending=plan_count-len(attempts), interrupted=interrupted, running=running,
                  all_completed=(len(rows) == plan_count and invalid == 0))
    strict.update({key: counts[key] for key in ('k','completed','planned','pending','interrupted','running','all_completed')})
    checkpoint.save_matrix(session, counts, strict)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    for suffix, columns, values in (
        ('matrix', list(counts), [[counts[key] for key in counts]]),
        ('binary_matrix', list(counts), [[counts[key] for key in counts]]),
        ('strict_matrix', list(strict), [[strict[key] for key in strict]]),
        ('scored_trials', ['trial_id','host','label','attack_type','start','end','outcome','strict_outcome','correct_type','detection_delay_ms','alerts_json','unrelated_alerts_json'],
         [[r['trial_id'],r['host'],r['label'],r.get('attack_type'),r['start'],r['end'],r['outcome'],r['strict_outcome'],r['correct_type'],r['delay'],json.dumps(r['alerts'],sort_keys=True),json.dumps(r['unrelated_alerts'],sort_keys=True)] for r in scored]),
    ):
        final = output / f'checkpoint_{session}_{suffix}.csv'
        temp = output / f'.checkpoint_{session}_{suffix}.{os.getpid()}.tmp'
        try:
            with open(temp, 'w', newline='', encoding='utf-8') as file:
                writer=csv.writer(file); writer.writerow(columns); writer.writerows(values)
                file.flush(); os.fsync(file.fileno())
            os.replace(temp, final)
        finally:
            if temp.exists(): temp.unlink()
    return counts


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--plan', required=True)
    p.add_argument('--k', required=True, type=float, choices=(2,2.5,3))
    p.add_argument('--controller-pid', required=True, type=int)
    p.add_argument('--host-pids', required=True, help='JSON mapping of h1-h9 to Mininet host shell PIDs')
    p.add_argument('--raw-log', required=True)
    p.add_argument('--flow-log', required=True)
    p.add_argument('--events', required=True)
    p.add_argument('--health-log', required=True)
    p.add_argument('--db', default=str(ROOT/'database/iomt_security.db'))
    p.add_argument('--output-dir', default=str(ROOT/'results/phase11'))
    p.add_argument('--resume', type=int, help='checkpoint session ID')
    p.add_argument('--limit', type=int, help='maximum attempts this invocation; useful for a separate pilot')
    p.add_argument('--confirm-normal-timing', action='store_true', help='attest simulators use normal 300s intervals')
    p.add_argument('--confirm-baseline-loaded', action='store_true', help='attest controller loaded current baseline and current code at startup')
    p.add_argument('--execute', action='store_true', help='actually run traffic in existing Mininet')
    args = p.parse_args()
    rows = read_plan(args.plan)
    if args.limit is not None and args.limit < 1:
        p.error('--limit must be at least 1')
    if not args.execute:
        print(f'Validated {len(rows)} planned trials. No traffic sent. Use --execute only after review.')
        return
    if not args.confirm_normal_timing or not args.confirm_baseline_loaded:
        p.error('Verify normal simulator timing and controller baseline, then pass both confirmation flags')
    if os.geteuid() != 0:
        p.error('Executing mnexec requires root')
    with open(args.host_pids, encoding='utf-8') as file:
        host_pids = json.load(file)
    ensure_no_active_generator()
    verify_hosts(host_pids)
    verify_controller(args.controller_pid,args.k,args.raw_log,args.flow_log,args.events,args.health_log)
    output = Path(args.output_dir)
    output.mkdir(parents=True, exist_ok=True)
    config = {'normal_timing_attested': True, 'containment': False, 'neutral_samples': 3, 'neutral_timeout_s': 60,
              'flow_generator': 'UDP', 'matching': 'normal=whole-network;attack=source;binary+strict', 'normal_neutral_scope': 'whole-network', 'phase11_health': True,
              'python_version': platform.python_version()}
    identity = make_identity(args.plan, ROOT/'baseline_stats.json', args.k, config)
    with open(ROOT/'baseline_stats.json', encoding='utf-8') as file:
        baseline = json.load(file)
    validate_baseline(baseline, args.k)
    lock_path = str(Path(args.db).resolve()) + '.phase11.lock'
    lock_file = open(lock_path, 'a')
    try:
        fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock_file.close()
        raise RuntimeError('Another Phase 11 runner already holds this database lock')
    checkpoint = Checkpoint(args.db)
    try:
        if args.resume is not None:
            session = args.resume
            checkpoint.resume(session, identity)
        else:
            session = checkpoint.start_session(identity)
        print('CHECKPOINT SESSION',session,flush=True)
        progress = output/f'checkpoint_{session}.csv'
        checkpoint.export(session, progress)
        export_reports(checkpoint,session,len(rows),output,args.k)
        attempted_this_invocation = 0
        for index, row in enumerate(rows, 1):
            existing = checkpoint.db.execute("SELECT status FROM phase11_attempts WHERE session_id=? AND trial_id=? ORDER BY attempt DESC LIMIT 1",(session,row['trial_id'])).fetchone()
            if existing and existing[0] == 'complete':
                continue
            verify_controller(args.controller_pid,args.k,args.raw_log,args.flow_log,args.events,args.health_log)
            print(f"Trial {index}/{len(rows)} {row['trial_id']} {row['host']} {row['label']}: waiting for neutral source state",flush=True)
            attempt = checkpoint.begin(session,row)
            if attempt is None:
                continue
            checkpoint.export(session,progress)
            attempted_this_invocation += 1
            start = time.time()
            sender = None
            finalized = False
            try:
                neutral = (wait_for_network_neutral(args.k, baseline, args.raw_log, start)
                           if row['label'] == 'normal'
                           else wait_for_neutral(row['host'], args.k, baseline, args.raw_log, start))
                if not neutral:
                    checkpoint.finish(attempt,'invalid',start,time.time(),{'error':'No verified neutral normal-tier window before trial'})
                    finalized = True
                    checkpoint.export(session,progress)
                    export_reports(checkpoint,session,len(rows),output,args.k)
                    print(row['trial_id'],'invalid: source state not verified',flush=True)
                    if args.limit is not None and attempted_this_invocation >= args.limit:
                        break
                    continue
                start = time.time()
                if row['label'] == 'attack':
                    ensure_no_active_generator()
                    command = ['mnexec','-a',str(host_pids[row['host']]), sys.executable,
                               str(ROOT/'experiments/phase5_attack_sim.py'), '--targets', *row['targets'].split(';'),
                               '--ports', *row['ports'].split(';'), '--rate', row['rate_pps'],
                               '--duration', row['traffic_duration_s']]
                    sender = run_sender(command, timeout=float(row['traffic_duration_s'])+15)
                    start = sender['start_epoch']
                remaining = start + float(row['observation_s']) - time.time()
                if remaining > 0:
                    time.sleep(remaining)
                end = time.time()
                verify_controller(args.controller_pid,args.k,args.raw_log,args.flow_log,args.events,args.health_log)
                if make_identity(args.plan,ROOT/'baseline_stats.json',args.k,config) != identity:
                    raise RuntimeError('Plan, baseline or code changed during run')
                raw, flows, events = collect_trial_evidence(row,start,end,args.raw_log,args.flow_log,args.events)
                health = health_coverage(row['host'],row['label'],start,end,args.health_log)
                valid, reason = trial_valid(row,raw,flows,sender,health)
                checkpoint.finish(attempt,'complete' if valid else 'invalid',start,end,
                    {'sender':sender,'events':events,'raw':raw,'flows':flows,'detector_health_polls':health,'invalid_reason':reason,
                     'raw_log':str(Path(args.raw_log).resolve()),'flow_log':str(Path(args.flow_log).resolve()),
                     'event_log':str(Path(args.events).resolve()),'health_log':str(Path(args.health_log).resolve())})
                finalized = True
                print(row['trial_id'],'complete' if valid else 'invalid',reason,flush=True)
            except BaseException as exc:
                if not finalized:
                    checkpoint.finish(attempt,'interrupted',start,time.time(),{'error':str(exc)})
                checkpoint.export(session,progress)
                export_reports(checkpoint,session,len(rows),output,args.k)
                raise
            checkpoint.export(session,progress)
            export_reports(checkpoint,session,len(rows),output,args.k)
            if args.limit is not None and attempted_this_invocation >= args.limit:
                break
        print('Execution finished. Review invalid/pending trials and outputs before treating matrix as final:',progress)
    finally:
        checkpoint.close()
        lock_file.close()


if __name__ == '__main__':
    main()
