"""Print a reviewable 60-trial internal draft plan as CSV to stdout.

Default output is a draft. --populate supplies candidate parameters that must
be reviewed and validated before collection. Use the same frozen plan for k.
"""
import argparse
import csv
import json
import math
import random
import sys

HOSTS = tuple(f'h{i}' for i in range(1, 10))
ATTACK_TYPES = ('PACKET_BURST', 'PORT_SCAN', 'LATERAL_MOVEMENT')
FIELDS = ('trial_id','host','label','attack_type','intensity_category',
          'targets','ports','rate_pps','traffic_duration_s','observation_s','notes')


def build_plan(seed):
    rows = []
    for host in HOSTS:
        for repetition in range(3):
            rows.append({'host': host, 'label': 'normal', 'notes': f'normal observation {repetition+1}'})
        for feature in ATTACK_TYPES:
            rows.append({'host': host, 'label': 'attack', 'attack_type': feature,
                         'intensity_category': 'boundary_review',
                         'notes': 'Define and validate intensity using actual measured traffic'})
    for host in ('h1', 'h5', 'h8'):
        rows.append({'host': host, 'label': 'normal', 'notes': 'additional normal observation'})
    for level in ('below_k2', 'between_k2_k3', 'above_k3'):
        rows.append({'host': 'h5', 'label': 'attack', 'attack_type': 'PACKET_BURST',
                     'intensity_category': level,
                     'notes': 'Observed total rate decides breach; added send rate is not total rate'})
    random.Random(seed).shuffle(rows)
    for index, row in enumerate(rows, 1):
        row['trial_id'] = f'T{index:03d}'
    return rows


# These are simulation targets, not asserted authorization or attack outcomes.
PRIMARY = {'h1':'10.0.0.9', 'h2':'10.0.0.9', 'h3':'10.0.0.9',
           'h4':'10.0.0.6', 'h5':'10.0.0.6', 'h6':'10.0.0.7',
           'h7':'10.0.0.6', 'h8':'10.0.0.9', 'h9':'10.0.0.6'}
SLOW_HOSTS = {'h4','h5','h6','h7','h9'}


def populate_plan(rows, baseline):
    """Prepare candidate inputs only; sent rates do not guarantee observed rates."""
    for row in rows:
        host = row['host']
        if row['label'] == 'normal':
            # Long enough to include at least one nominal slow-device cycle.
            row['observation_s'] = 315 if host in SLOW_HOSTS else (12 if host == 'h3' else 10)
            row['notes'] += '; verify expected normal traffic and trial health'
            continue
        features = baseline[host]
        packet = features['packet_delta']
        mean, sd = packet['packets_per_second_mean'], packet['packets_per_second_sd']
        if not all(isinstance(x, (int, float)) and not isinstance(x, bool)
                   and math.isfinite(x) and x >= 0 for x in (mean, sd)):
            raise ValueError(f'Invalid packet baseline for {host}')
        low, high = mean + 2 * sd, mean + 3 * sd
        attack = row['attack_type']
        row['traffic_duration_s'] = 5
        row['observation_s'] = 8  # includes time after sender ends
        if attack == 'PACKET_BURST':
            level = row['intensity_category']
            rate = low * 0.95 if level == 'below_k2' else high * 1.05 if level == 'above_k3' else (low + high) / 2
            row.update(targets=PRIMARY[host], ports='5005', rate_pps=round(max(rate, 0.1), 3))
            row['notes'] += '; scheduled send rate is not observed total rate'
        elif attack == 'PORT_SCAN':
            row.update(targets=PRIMARY[host], ports='5005;6001', rate_pps=6)
            row['notes'] += '; distinct-port observations may cross windows'
        else:
            target_stats = features['dst_ips']
            mean_ip, sd_ip = target_stats['mean'], target_stats['sd']
            if not all(isinstance(x, (int, float)) and not isinstance(x, bool)
                       and math.isfinite(x) and x >= 0 for x in (mean_ip, sd_ip)):
                raise ValueError(f'Invalid destination baseline for {host}')
            # Enough distinct targets to exceed k=3 if all appear in one window.
            count = max(2, math.floor(mean_ip + 3 * sd_ip) + 1)
            targets = [PRIMARY[host]] + [f'10.0.0.{i}' for i in range(4, 10)
                                        if f'h{i}' != host and f'10.0.0.{i}' != PRIMARY[host]]
            if count > len(targets):
                raise ValueError(f'Not enough available test targets for {host}')
            row.update(targets=';'.join(targets[:count]), ports='5005', rate_pps=6)
            row['notes'] += '; target count is not guaranteed to appear in one window'
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seed', type=int, default=11, help='reproducible plan order')
    parser.add_argument('--populate', action='store_true', help='prepare candidate input values for review, not guaranteed outcomes')
    parser.add_argument('--baseline', default='baseline_stats.json', help='baseline JSON used for candidate parameters')
    args = parser.parse_args()
    rows = build_plan(args.seed)
    if args.populate:
        with open(args.baseline, encoding='utf-8') as file:
            rows = populate_plan(rows, json.load(file))
    writer = csv.DictWriter(sys.stdout, fieldnames=FIELDS)
    writer.writeheader()
    writer.writerows(rows)


if __name__ == '__main__':
    main()
