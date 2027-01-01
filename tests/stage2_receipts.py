"""Payload-free Windows observations for the opt-in local gate."""
import json
from ipaddress import ip_address
import os
import re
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


_STDIO_TOOLS = {
    'T8': (),
    'T9': ('vault_capture_from_clipboard', 'vault_list', 'vault_write_env', 'vault_copy_to_clipboard',
           'vault_delete', 'blind_mode_enter', 'blind_mode_status', 'blind_mode_exit'),
    'T11': ('vault_capture_from_clipboard', 'vault_list', 'vault_write_env', 'desktop_terminal', 'desktop_observe'),
    'T12': ('vault_capture_from_clipboard', 'desktop_windows', 'blind_mode_enter',
            'blind_mode_status', 'vault_paste_into_focused', 'blind_mode_exit'),
}
_HTTP_TOOLS = {'T14 T1': (), 'T14 T2': ('screenshot',), 'T14 T3': ('terminal',),
               'T14 T4': ('run_macro',), 'T14 T5': (), 'T14 T6': ('screenshot',)}
_LEGACY_METHODS = ('initialize', 'notifications/initialized', 'tools/list', 'session-close')


def legacy_correlation(case, ordinal, method):
    if method in ('notifications/initialized', 'session-close'):
        return f'{case} {method}'
    return f'{case} request={ordinal}'


def exchange(case, ordinal, method, tool=None, *, outcome=None, detail=None):
    """Record only harness labels and matched envelopes, not inferred backend dispatch."""
    if case in _STDIO_TOOLS:
        tools, transport = _STDIO_TOOLS[case], 'aggregator-stdio'
        correlation = f'{case}-stdio-request-{ordinal:02d}'
    elif case in _HTTP_TOOLS:
        tools, transport = _HTTP_TOOLS[case], 'loopback-http'
        correlation = legacy_correlation(case, ordinal, method)
    else:
        return
    if not (method == 'tools/call' and tool in tools or
            tool is None and (method in ('initialize', 'tools/list') or
                              case in _HTTP_TOOLS and method in _LEGACY_METHODS)):
        return
    fields = dict(case=case, correlation=correlation, method=method, transport=transport)
    if tool is not None:
        fields['tool'] = tool
    if case in _HTTP_TOOLS and tool == 'screenshot' and detail in ('text', 'image'):
        fields['detail'] = detail
    if outcome is None:
        record('live_request_attempt', **fields)
    elif outcome in ('result', 'rpc-error', 'tool-error', 'accepted', 'not-supported'):
        route = dict(fields, result=outcome)
        record('live_route', **route)
        return route


# Case and assertion select the exact observed transport, method, tool, outcome and tier.
_TOOL_ASSERTIONS = {
    ('T9', 'captured-and-persisted'): ('vault_capture_from_clipboard', 'result'),
    ('T9', 'export-verified-and-unlinked'): ('vault_write_env', 'result'),
    ('T9', 'locked-capture-cleared'): ('vault_capture_from_clipboard', 'tool-error'),
    ('T9', 'copy-and-auto-clear-verified'): ('vault_copy_to_clipboard', 'result'),
    ('T9', 'deleted-list-empty'): ('vault_list', 'result'),
    ('T11', 'export-verified-and-unlinked'): ('vault_write_env', 'result'),
    ('T11', 'terminal-uia-redaction-verified'): ('desktop_terminal', 'result'),
    ('T11', 'fresh-rust-uia-owned-title-redacted'): ('desktop_observe', 'result'),
    ('T12', 'clipboard-locked-failure-preserved-editor'): ('vault_paste_into_focused', 'tool-error'),
    ('T12', 'owned-editor-paste-verified'): ('vault_paste_into_focused', 'result'),
    ('T14 T2', 'owned-uia-text-verified'): ('screenshot', 'result', 'text'),
    ('T14 T3', 'owned-terminal-uia-pattern-verified'): ('terminal', 'result'),
    ('T14 T4', 'ordered-macro-and-owned-editor-verified'): ('run_macro', 'result'),
    ('T14 T6', 'owned-uia-text-verified'): ('screenshot', 'result', 'text'),
    ('T14 T6', 'owned-inline-png-and-budget-verified'): ('screenshot', 'result', 'image'),
}
_DISCOVERY_ASSERTIONS = {('T8', 'public-manifest-and-budget'), ('T14 T1', 'manifest-verified')}


def assertion(case, correlation, result, route):
    from stage2_live_support import require

    key = (case, result)
    expected = {'case': case, 'correlation': correlation}
    if key in _TOOL_ASSERTIONS:
        tool, outcome, *detail = _TOOL_ASSERTIONS[key]
        expected.update(method='tools/call', tool=tool, result=outcome)
        if detail:
            expected['detail'] = detail[0]
    elif key in _DISCOVERY_ASSERTIONS:
        expected.update(method='tools/list', result='result')
    elif key == ('T14 T5', 'native-uia-verdict-verified'):
        expected.update(backend='rust-uia', result='PASS_RUST_UIA')
    else:
        require(False, 'Unexpected live evidence assertion')
    expected['transport'] = ('local-subprocess' if case == 'T14 T5' else
                             'loopback-http' if case in _HTTP_TOOLS else 'aggregator-stdio')
    require(correlation is not None and route == expected, 'Live assertion did not match one current observed route')
    record('live_assertion', case=case, correlation=correlation, result=result)


@contextmanager
def legacy_dispatch(case, ordinal, wire_id, method, tool):
    unnumbered = method in ('notifications/initialized', 'session-close')
    if (not os.environ.get(RECEIPT_ENV) or case not in _HTTP_TOOLS or (wire_id is None) != unnumbered
            or not (method == 'tools/call' and tool in _HTTP_TOOLS[case] or method in _LEGACY_METHODS)):
        yield None
        return
    from secrets import token_bytes
    from rustpilot_mcp import dispatch_audit as audit
    from stage2_dispatch_capture import validate

    operation = tool if method == 'tools/call' else method
    rows = []
    # Notifications and HTTP session close have no JSON-RPC ID. This key is
    # scoped to one HTTP exchange and never projected into the receipt.
    key = method if unnumbered else wire_id
    try:
        with audit.capture(rows.append, key=token_bytes(32), legacy_lab=True), audit.exchange(key, operation):
            with audit.dispatch(audit.Route.LEGACY, operation) as attempt:
                yield attempt
    finally:
        _, legs = validate(rows, operation)
        correlation = legacy_correlation(case, ordinal, method)
        result = {audit.Outcome.ACK: 'result', audit.Outcome.ACK_ERROR: 'matched-error'}.get(legs[0][2], 'unverified')
        dispatch_rows(case, correlation, operation, result, rows)
        if case == 'T14 T3' and operation == 'terminal':
            record('backend_coverage', case=case, correlation=correlation, tool=operation,
                   listener_internal_dispatch=UNVERIFIED)


def dispatch_rows(case, correlation, tool, result, rows):
    """Project validated capture onto the matched harness label, never the join key/ID."""
    for row in rows:
        record('backend_dispatch', case=case, correlation=correlation, tool=tool, result=result,
               exchange=row.exchange, dispatch=row.dispatch, route=row.route.value, role=row.role,
               operation=row.operation, monotonic_ns=row.monotonic_ns, outcome=row.outcome.value)


def observed_revision(root):
    """Identify checkout HEAD only; tracked changes are reported separately."""
    def git(*args):
        return subprocess.run(['git', '--no-optional-locks', '-c', 'core.fsmonitor=false', *args], cwd=root, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True, timeout=2).stdout

    revision = tracked_tree = UNVERIFIED
    try:
        head = git('rev-parse', '--verify', 'HEAD').strip()
        if re.fullmatch(rb'[0-9a-f]{40}|[0-9a-f]{64}', head):
            revision = head.decode('ascii')
            tracked_tree = ('modified' if git('status', '--porcelain=v1', '--untracked-files=no')
                            else 'clean')
    except (OSError, subprocess.SubprocessError):
        pass
    return revision, tracked_tree


_VERDICT_CASES = frozenset({
    'test_both_orders_and_disposable_png', 'test_post_write_timeout_quarantines_until_clean_process_restart',
    'test_png_accounting_is_independent_of_payload_and_never_prints_content',
    'test_t9_and_steady_t13_measure_each_call_not_the_warmup',
    'test_real_backend_and_uia_on_exclusive_test_desktop', 'test_T08_discovery', 'test_T09_capture_file_copy_delete',
    'test_T10_blind_gate', 'test_T11_terminal_redaction', 'test_T12_paste', 'test_T13_proxy_observe_batch',
    'test_T14_regression_and_cleanup', 'test_T1_manifest', 'test_T2_text', 'test_T3_terminal',
    'test_T4_macro', 'test_T5_helium', 'test_T6_payload', 'test_T7_scan',
})


def verdict_case(test):
    name = getattr(test, '_testMethodName', None)
    return name if type(name) is str and name in _VERDICT_CASES else UNVERIFIED


class TimedResult(unittest.TextTestResult):
    captures_failure_site = True

    def _verdict(self, test, outcome, err=None, *, subtest=False):
        from stage2_live_support import failure_site

        record('case_verdict', case=verdict_case(test), outcome=outcome,
               site=failure_site(err) if err is not None else None, subtest=subtest)

    def startTest(self, test):
        super().startTest(test)
        self.started = time.monotonic()
        record('test_start', case=verdict_case(test), tick=self.started, utc_start=utc_now())

    def stopTest(self, test):
        record('test_end', case=verdict_case(test), utc_end=utc_now(),
               wall_ms=round(1000 * (time.monotonic() - self.started)))
        super().stopTest(test)

    def addSuccess(self, test):
        self._verdict(test, 'pass')
        _, _, suffix = verdict_case(test).partition('_')
        case = suffix.partition('_')[0]
        if case in ('T08', 'T09', 'T11', 'T12'):
            record('live_assertion', case=case.replace('T0', 'T'), result='case-passed')
        elif getattr(getattr(test, 'client', None), 'receipt_case', None) in _HTTP_TOOLS:
            record('live_assertion', case=test.client.receipt_case, result='case-passed')
        super().addSuccess(test)

    def addError(self, test, err):
        from stage2_live_support import safe_test_error

        self._verdict(test, 'error', err)
        super().addError(test, safe_test_error(err))

    def addFailure(self, test, err):
        from stage2_live_support import safe_test_error

        self._verdict(test, 'fail', err)
        super().addFailure(test, safe_test_error(err))

    def addSubTest(self, test, subtest, err):
        if err is not None:
            from stage2_live_support import safe_test_error

            outcome = 'fail' if issubclass(err[0], test.failureException) else 'error'
            self._verdict(test, outcome, err, subtest=True)
            target = self.failures if outcome == 'fail' else self.errors
            target.append((test, self._exc_info_to_string(safe_test_error(err), test)))
            self._mirrorOutput = True
            if self.failfast:
                self.stop()

    def addSkip(self, test, reason):
        parent = getattr(test, 'test_case', test)
        self._verdict(parent, 'skip', subtest=parent is not test)
        super().addSkip(parent, 'details suppressed')

    def addExpectedFailure(self, test, err):
        from stage2_live_support import safe_test_error

        self._verdict(test, 'expected-failure', err)
        super().addExpectedFailure(test, safe_test_error(err))

    def addUnexpectedSuccess(self, test):
        self._verdict(test, 'unexpected-success')
        super().addUnexpectedSuccess(test)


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
    failed = False
    record('event_start', scope=label, utc_start=utc_start)
    try:
        start = event_log()
        try:
            yield
        except BaseException:
            failed = True
            raise
        finally:
            try:
                counts = event_log(start)
            except Exception:
                if not failed:
                    raise
    finally:
        summary = dict(utc_start=utc_start, utc_end=utc_now(),
                       system_event26=UNVERIFIED if counts is None else counts['System'],
                       application_event26=UNVERIFIED if counts is None else counts['Application'])
        record('event_end', scope=label, **summary)
        print(f'{label} event26 ' + json.dumps(summary, separators=(',', ':')), flush=True)
        if counts is not None and not failed:
            require(UNVERIFIED not in counts.values(), 'Event window query unverified')
            require(not any(counts.values()), 'New Application Popup Event 26 in the pinned window')


def listeners(ports):
    return sorted(local for local, _, state, _ in tcp_rows(ports) if state == 'LISTENING')


def tcp_rows(ports=frozenset({'23847'})):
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
                matches.append((fields[1], fields[2], state, int(fields[-1])))
    except (OSError, subprocess.SubprocessError, ValueError):
        raise AuditFailure(invalid) from None
    return matches
