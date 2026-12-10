#!/usr/bin/env python3
"""Measure wall time and peak RSS without depending on GNU time."""
import argparse
import json
import os
import resource
import subprocess
import time

parser = argparse.ArgumentParser()
parser.add_argument('--output', required=True)
parser.add_argument('--timeout', type=int, default=120)
parser.add_argument('--memory-mib', type=int, default=64)
parser.add_argument('command', nargs=argparse.REMAINDER)
args = parser.parse_args()
command = args.command[1:] if args.command[:1] == ['--'] else args.command
assert command
def limit():
    maximum = args.memory_mib * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (maximum, maximum))
with open(args.output, 'w') as output:
    started = time.monotonic()
    process = subprocess.Popen(command, stdout=output, stderr=output, preexec_fn=limit)
    while True:
        pid, status, usage = os.wait4(process.pid, os.WNOHANG)
        if pid:
            break
        if time.monotonic() - started > args.timeout:
            process.kill()
            _, status, usage = os.wait4(process.pid, 0)
            break
        time.sleep(0.05)
    process.returncode = os.waitstatus_to_exitcode(status)
print(json.dumps({'seconds': round(time.monotonic() - started, 3), 'peak_rss_kib': usage.ru_maxrss,
                  'exit_code': process.returncode, 'address_space_limit_mib': args.memory_mib}))
raise SystemExit(process.returncode)
