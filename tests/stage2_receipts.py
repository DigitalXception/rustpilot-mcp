"""Payload-free Windows observations for the opt-in local gate."""
import json
from ipaddress import ip_address
import os
import time
import unittest
import subprocess
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from test_stage1_desktop_touch import POWERSHELL, SYSTEM32


# Internal runtime ledger, also polled by the watchdog. The independent,
# private reviewer summary (at most 6 KB) is a separate artifact.
RECEIPT_ENV = 'RUSTPILOT_GATE_RECEIPT'
UNVERIFIED = 'unverified'


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds')


def record(kind, **fields):
    path = os.environ.get(RECEIPT_ENV)
    if path:
        try:
            with open(path, 'a', encoding='utf-8') as stream:
                stream.write(json.dumps({'kind': kind, **fields}, separators=(',', ':')) + '\n')
                stream.flush()
        except (OSError, ValueError, TypeError):
            from stage2_live_support import AuditFailure

            raise AuditFailure('Could not write the runtime timing ledger') from None


class TimedResult(unittest.TextTestResult):
    def startTest(self, test):
        super().startTest(test)
        self.started = time.monotonic()
        record('test_start', case=test._testMethodName, tick=self.started, utc_start=utc_now())

    def stopTest(self, test):
        record('test_end', case=test._testMethodName, utc_end=utc_now(),
               wall_ms=round(1000 * (time.monotonic() - self.started)))
        super().stopTest(test)

    def addError(self, test, err):
        from stage2_live_support import safe_test_error

        super().addError(test, safe_test_error(err))

    def addFailure(self, test, err):
        from stage2_live_support import safe_test_error

        super().addFailure(test, safe_test_error(err))


def event_log(start=None):
    from stage2_live_support import AuditFailure, require, strict_json

    # Opening bookmarks pass only through private pipes, never process argv
    # (which can be audited). The closing query returns only counts.
    channels = {'System', 'Application'}
    query_input = None
    script = '$ErrorActionPreference="Stop";'
    if start is not None:
        require(type(start) is dict and start.keys() == channels
                and all(type(value) is int and value > 0 for value in start.values()),
                'Event window start boundary unverified')
        query_input = (json.dumps(start) + '\n').encode('ascii')
        script += '$bookmarks=[Console]::ReadLine() | ConvertFrom-Json;'
    script += '$r=@{}; foreach($log in "System","Application") {'
    if start is not None:
        script += 'try{'
    script += ('$end=(Get-WinEvent -LogName $log -MaxEvents 1).RecordId;'
               'if($null -eq $end){throw "Event boundary unavailable"};')
    if start is None:
        script += '$r[$log]=$end;'
    else:
        coverage = ('$oldest=(Get-WinEvent -LogName $log -Oldest -MaxEvents 1).RecordId;'
                    'if($null -eq $oldest -or $oldest -gt $start){throw "Event window coverage unavailable"};')
        script += ('$start=[long]($bookmarks.$log);'
                   'if($end -lt $start){throw "Event Log record boundary moved backwards"};'
                   + coverage +
                   '$q="*[System[Provider[@Name=\'Application Popup\'] and EventID=26 and EventRecordID > $start and EventRecordID <= $end]]";'
                   '$errors=@(); $events=@(Get-WinEvent -LogName $log -FilterXPath $q -ErrorAction SilentlyContinue -ErrorVariable errors);'
                   'if(@($errors | Where-Object FullyQualifiedErrorId -NotLike "NoMatchingEventsFound,*").Count){throw "Event query failed"};'
                   # Rollover can happen while the count is being queried.
                   + coverage +
                   '$newest=(Get-WinEvent -LogName $log -MaxEvents 1).RecordId;'
                   'if($null -eq $newest -or $newest -lt $end){throw "Event window coverage unavailable"};'
                   '$r[$log]=$events.Count;}catch{$r[$log]=$null;}')
    script += '}; $r | ConvertTo-Json -Compress'
    try:
        result = subprocess.run([POWERSHELL, '-NoProfile', '-NonInteractive', '-Command', script],
                                input=query_input, capture_output=True, timeout=8, check=True,
                                creationflags=subprocess.CREATE_NO_WINDOW)
        values = strict_json(result.stdout)
    except (AuditFailure, OSError, subprocess.SubprocessError, ValueError, RecursionError):
        raise AuditFailure('Event window query unverified') from None
    require(type(values) is dict and values.keys() <= channels, 'Event window query unverified')
    if start is None:
        require(values.keys() == channels and all(type(value) is int and value > 0 for value in values.values()),
                'Event window query unverified')
    else:
        values = {channel: values.get(channel, UNVERIFIED) for channel in channels}
        values = {channel: value if type(value) is int and value >= 0 else UNVERIFIED
                  for channel, value in values.items()}
    return values


@contextmanager
def event_window(label):
    from stage2_live_support import require

    utc_start = utc_now()
    counts = None
    record('event_start', scope=label, utc_start=utc_start)
    try:
        start = event_log()
        try:
            yield
        finally:
            counts = event_log(start)
    finally:
        summary = dict(utc_start=utc_start, utc_end=utc_now(),
                       system_event26=UNVERIFIED if counts is None else counts['System'],
                       application_event26=UNVERIFIED if counts is None else counts['Application'])
        record('event_end', scope=label, **summary)
        print(f'{label} event26 ' + json.dumps(summary, separators=(',', ':')), flush=True)
        if counts is not None:
            require(UNVERIFIED not in counts.values(), 'Event window query unverified')
            require(not any(counts.values()), 'New Application Popup Event 26 in the pinned window')


def listeners(ports):
    from stage2_live_support import AuditFailure, require

    invalid = 'TCP listener sample unverified'
    try:
        output = subprocess.run([str(Path(SYSTEM32) / 'netstat.exe'), '-ano'],
                                capture_output=True, timeout=5, check=True, creationflags=subprocess.CREATE_NO_WINDOW)
        lines = [line.split() for line in output.stdout.decode('ascii').splitlines() if line.strip()]
        # Do not treat failed, localized, or unfamiliar output as an empty table.
        require(lines[:2] == [['Active', 'Connections'],
                              ['Proto', 'Local', 'Address', 'Foreign', 'Address', 'State', 'PID']], invalid)
        matches = []
        for fields in lines[2:]:
            proto = fields[0]
            require((proto == 'TCP' and len(fields) == 5 or proto == 'UDP' and len(fields) == 4)
                    and fields[-1].isdecimal(), invalid)
            host, port = fields[1].rsplit(':', 1)
            require(port.isdecimal() and int(port) <= 65535, invalid)
            ip_address(host[1:-1] if host.startswith('[') and host.endswith(']') else host)
            if proto == 'TCP' and str(int(port)) in ports:
                state = fields[3]
                require(state in {'LISTENING', 'CLOSED', 'CLOSE_WAIT', 'CLOSING', 'ESTABLISHED',
                                  'FIN_WAIT_1', 'FIN_WAIT_2', 'LAST_ACK', 'SYN_RECEIVED', 'SYN_SENT',
                                  'TIME_WAIT', 'DELETE_TCB'}, invalid)
                if state == 'LISTENING':
                    matches.append(fields[1])
    except (OSError, subprocess.SubprocessError, ValueError):
        raise AuditFailure(invalid) from None
    return sorted(matches)
