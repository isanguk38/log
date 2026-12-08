"""Open large log files instantly and query them in place.

Nothing is copied or parsed up front. A background pass records the byte offset
and time of every 256th line, which is enough to
  * read any line in about a millisecond,
  * turn a time range into a line range by binary search,
  * restrict keyword, severity and flow scans to that range.
"""
from array import array
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta
import math
import os
import re
import threading

STEP = 256
CHUNK = 16 * 1024 * 1024
MAX_LINE = 64 * 1024
MAX_HITS = 200_000
DAY = 86_400_000

LEVEL = re.compile(rb'\b(TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|SEVERE|FATAL|CRITICAL)\b')
ERROR_LEVELS = {b'ERROR', b'SEVERE', b'FATAL', b'CRITICAL'}
WARN_LEVELS = {b'WARN', b'WARNING'}
STAMP = re.compile(rb'\s*\[?(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,6}))?')
TOMCAT = re.compile(rb'\s*(\d{2})-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)-(\d{4}) (\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?')
MONTHS = {m: i for i, m in enumerate((b'Jan', b'Feb', b'Mar', b'Apr', b'May', b'Jun', b'Jul', b'Aug', b'Sep', b'Oct', b'Nov', b'Dec'), 1)}
CLOCK = re.compile(rb'\s*\[?([01]\d|2[0-3]):([0-5]\d):([0-5]\d)(?:([:.,])(\d{1,6}))?(?=[\s\]])')
EXCEPTION_HEAD = re.compile(rb'^\s*(?:Caused by:\s*|Exception in thread "[^"]*"\s*)?(?:[a-z_$][\w$]*\.)+[A-Z][\w$]*(?:Exception|Error)\b')
EXCEPTION_ANY = re.compile(rb'(?:[a-z_$][\w$]*\.)+[A-Z][\w$]*(?:Exception|Error)\b(?::|\s*$)')
LINE_TIME = re.compile(rb'(?m)^\s*\[?(?:(\d{4})-(\d{2})-(\d{2})[T ])?([01]\d|2[0-3]):([0-5]\d):([0-5]\d)')
THROWS = re.compile(rb'throws [\w.$, ]+')
CANDIDATE_WORDS = (b'ERROR', b'FATAL', b'SEVERE', b'CRITICAL', b'WARN', b'Exception', b'Error')
REQUEST_SPRING = re.compile(rb'processing (GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) request for \[([^\]?]+)')
REQUEST_PLAIN = re.compile(rb'"?(GET|POST|PUT|PATCH|DELETE) (/[^\s"?]*)')
REQUEST_WORDS = (b' request for [', b'GET /', b'POST /', b'PUT /', b'PATCH /', b'DELETE /')
IDENTITY = re.compile(rb'(?:^|[\s,{(])"?(userId|user_id|memberId|loginId|bloginId|buserId|bcompId|compId|sessionId|session_id|JSESSIONID|clientIp|remoteAddr)"?\s*(?:=|:+\s*>?)\s*"?([\w.@\-]{1,64})(?=[\s",;&)}\]]|$)')
IDENTITY_WORDS = (b'userId', b'user_id', b'memberId', b'loginId', b'bloginId', b'buserId', b'bcompId', b'compId', b'sessionId', b'session_id', b'JSESSIONID', b'clientIp', b'remoteAddr')
SEVERITY_RANK = {'critical': 0, 'warning': 1}
VARIABLE = re.compile(r'\b[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}\b|\b\d{1,3}(?:\.\d{1,3}){3}\b|@[0-9a-fA-F]{6,}\b|\b0x[0-9a-fA-F]+\b|\[/[^\]\s]*\]|(?<![\w/])\d+(?:\.\d+)?(?![\w/])')


def wall_ms(y, m, d, hh, mm, ss, fraction):
    """Wall-clock milliseconds since 1970 (no time zone: the file's own clock)."""
    days = date(y, m, d).toordinal() - 719163
    return ((days * 24 + hh) * 60 + mm) * 60_000 + ss * 1000 + fraction


def fraction_ms(separator, digits):
    if not digits:
        return 0
    if separator == b':':
        return min(int(digits), 999)        # 23:53:01:89 means 89 ms, not 890 ms
    return int((digits + b'000')[:3])


def parse_time(data, start=0):
    """('abs', wall ms) for full dates, ('clock', ms of day) for clock-only stamps, or None."""
    match = STAMP.match(data, start)
    if match:
        y, m, d, hh, mm, ss = (int(x) for x in match.groups()[:6])
        try:
            return 'abs', wall_ms(y, m, d, hh, mm, ss, fraction_ms(b'.', match.group(7)))
        except ValueError:
            return None
    match = TOMCAT.match(data, start)
    if match:
        dd, mon, y, hh, mm, ss = match.groups()[:6]
        try:
            return 'abs', wall_ms(int(y), MONTHS[mon], int(dd), int(hh), int(mm), int(ss), fraction_ms(b'.', match.group(7)))
        except ValueError:
            return None
    match = CLOCK.match(data, start)
    if match:
        hh, mm, ss = (int(x) for x in match.groups()[:3])
        return 'clock', (hh * 3600 + mm * 60 + ss) * 1000 + fraction_ms(match.group(4), match.group(5))
    return None


def iso(ms):
    if ms is None or (isinstance(ms, float) and math.isnan(ms)):
        return None
    return (datetime(1970, 1, 1) + timedelta(milliseconds=ms)).isoformat(timespec='milliseconds')


def parse_iso(value):
    value = str(value).strip().replace(' ', 'T')
    dt = datetime.fromisoformat(value[:23])
    return int((dt - datetime(1970, 1, 1)).total_seconds() * 1000)


def decode(raw, codec):
    """Logs often mix UTF-8 with CP949 lines; try both before replacing characters."""
    try:
        return raw.decode(codec)
    except UnicodeDecodeError:
        other = 'cp949' if codec == 'utf-8' else 'utf-8'
        try:
            return raw.decode(other)
        except UnicodeDecodeError:
            return raw.decode(codec, errors='replace')


def shape(text):
    return VARIABLE.sub('#', text)[:300]


def classify(data, start, end):
    """Rule severity of one line: 'critical', 'warning' or None."""
    head = data[start:min(end, start + 120)]
    level = LEVEL.search(head)
    word = level.group() if level else None
    if word in ERROR_LEVELS:
        return 'critical'
    if word in WARN_LEVELS:
        return 'warning'
    line = data[start:end]
    if not parse_time(head) and EXCEPTION_HEAD.match(line):
        return 'critical'                    # uncaught stack trace printed without a header
    if EXCEPTION_ANY.search(THROWS.sub(b'', line)):
        return 'warning'                     # exception mentioned in a normal-level line
    return None


class FileIndex:
    def __init__(self, path, encoding='utf-8-sig', name=''):
        if encoding not in ('utf-8-sig', 'cp949'):
            raise ValueError('빠른 보기는 UTF-8·CP949 파일을 지원합니다. UTF-16 파일은 변환 후 여세요.')
        self.path = str(path)
        self.name = name or os.path.basename(self.path)
        self.encoding = encoding
        self.codec = 'utf-8' if encoding == 'utf-8-sig' else encoding
        stat = os.stat(self.path)
        self.size = stat.st_size
        self.mtime = stat.st_mtime
        self.offsets = array('q', [0])
        self.times = array('d')              # relative or absolute wall ms of each block's first timed line
        self.kind = None                     # 'abs' or 'clock'
        self.days = 0
        self.lines = 0
        self.indexed = 0
        self.done = False
        self.error = None
        self.cache = {}
        self.lock = threading.Lock()
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._build, daemon=True)
        self.thread.start()

    # ---- indexing -------------------------------------------------------
    def _time_at(self, data, position, previous):
        found = parse_time(data[position:position + 48])
        if not found:
            return previous
        kind, value = found
        if self.kind is None:
            self.kind = kind
        if kind != self.kind:
            return previous
        if kind == 'clock':
            value += self.days * DAY
            if not math.isnan(previous) and previous - value > DAY / 2:
                self.days += 1               # the clock went back past midnight
                value += DAY
        return float(value)

    def _build(self):
        try:
            previous = float('nan')
            with open(self.path, 'rb') as file:
                head = file.read(4096)
                start = 3 if head.startswith(b'\xef\xbb\xbf') else 0
                previous = self._time_at(head, start, previous)
                self.times.append(previous)
                file.seek(0)
                position = line = 0
                while position < self.size:
                    block = file.read(min(CHUNK, self.size - position))
                    if not block:
                        break
                    offsets, times = [], []
                    cursor = 0
                    while True:
                        index = block.find(b'\n', cursor)
                        if index < 0:
                            break
                        line += 1
                        if line % STEP == 0:
                            offsets.append(position + index + 1)
                            previous = self._time_at(block, index + 1, previous)
                            times.append(previous)
                        cursor = index + 1
                    position += len(block)
                    with self.lock:
                        self.offsets.extend(offsets)
                        self.times.extend(times)
                        self.lines = line
                        self.indexed = position
                last = b''
                if self.size:
                    file.seek(self.size - 1)
                    last = file.read(1)
            # Blocks that start inside a stack trace inherit the next known time backwards.
            following = float('nan')
            for i in range(len(self.times) - 1, -1, -1):
                if math.isnan(self.times[i]):
                    self.times[i] = following
                else:
                    following = self.times[i]
            with self.lock:
                self.lines = line + (1 if self.size and last != b'\n' else 0)
                self.done = True
            self.ready.set()
            self.overview()   # warm the full-range summary for the first screen
            self.flows()      # and the request flows, which take longest
        except OSError as error:
            with self.lock:
                self.error = str(error)
                self.done = True
            self.ready.set()

    # ---- time -----------------------------------------------------------
    def default_base(self):
        """First-line date for clock-only logs: a date in the file name, else counted back from mtime."""
        found = re.search(r'(20\d{2})[-_.]?(\d{2})[-_.]?(\d{2})', self.name)
        if found:
            try:
                return date(*map(int, found.groups())).isoformat()
            except ValueError:
                pass
        modified = datetime.fromtimestamp(self.mtime).date()
        return (modified - timedelta(days=self.days)).isoformat()

    def base_ms(self, base_date):
        if self.kind != 'clock':
            return 0
        day = date.fromisoformat(base_date or self.default_base())
        return (day.toordinal() - 719163) * DAY

    def state(self, base_date=None):
        with self.lock:
            done = self.done
            result = {'name': self.name, 'path': self.path, 'lines': self.lines, 'size': self.size, 'done': done,
                      'error': self.error, 'progress': 100 if done else int(self.indexed * 100 / max(self.size, 1)),
                      'kind': self.kind}
        if done and self.kind:
            base = self.base_ms(base_date)
            known = [t for t in self.times if not math.isnan(t)]
            if known:
                result['first'] = iso(known[0] + base)
                result['last'] = iso(self.time_of_line(self.lines - 1, base) or known[-1] + base)
            result['base_date'] = (base_date or self.default_base()) if self.kind == 'clock' else None
        return result

    def time_of_line(self, number, base):
        """Exact time of a line (or the nearest earlier timed line) in wall ms."""
        block = number // STEP
        with open(self.path, 'rb') as file:
            self._seek_line(file, block * STEP)
            value = self.times[block] if block < len(self.times) else float('nan')
            days = 0 if math.isnan(value) else int(value // DAY)
            last = value
            for _ in range(number - block * STEP + 1):
                raw = file.readline()
                if not raw:
                    break
                found = parse_time(raw[:48])
                if found and found[0] == self.kind:
                    t = found[1] + (days * DAY if self.kind == 'clock' else 0)
                    if self.kind == 'clock' and not math.isnan(last) and last - t > DAY / 2:
                        days += 1
                        t += DAY
                    last = t
        return None if math.isnan(last) else last + base

    def line_at(self, moment, base):
        """First line whose time is >= moment (wall ms)."""
        target = moment - base
        block = max(0, bisect_left(self.times, target) - 1)
        number = block * STEP
        value = self.times[block] if self.times else float('nan')
        days = 0 if math.isnan(value) else int(value // DAY)
        last = value
        with open(self.path, 'rb') as file:
            self._seek_line(file, number)
            for _ in range(STEP * 2 + 1):
                raw = file.readline()
                if not raw:
                    return number
                found = parse_time(raw[:48])
                if found and found[0] == self.kind:
                    t = found[1] + (days * DAY if self.kind == 'clock' else 0)
                    if self.kind == 'clock' and not math.isnan(last) and last - t > DAY / 2:
                        days += 1
                        t += DAY
                    last = t
                    if t >= target:
                        return number
                number += 1
        return number

    def line_range(self, start=None, end=None, base_date=None):
        self.wait()
        if not (start or end):
            return 0, self.lines
        if not self.kind:
            raise ValueError('이 파일에서 시간 값을 찾지 못해 기간으로 거를 수 없습니다.')
        base = self.base_ms(base_date)
        first = self.line_at(parse_iso(start), base) if start else 0
        last = self.line_at(parse_iso(end), base) if end else self.lines
        return first, max(first, last)

    def wait(self):
        self.ready.wait()
        if self.error:
            raise ValueError('파일을 읽지 못했습니다: ' + self.error)

    # ---- reading --------------------------------------------------------
    def _seek_line(self, file, number):
        with self.lock:
            available = len(self.offsets) - 1
            block = min(number // STEP, available)
            offset = self.offsets[block]
        file.seek(offset)
        for _ in range(number - block * STEP):
            if not file.readline():
                return False
        return True

    def offset_of(self, file, number):
        if number <= 0:
            return 0
        if number >= self.lines:
            return self.size
        self._seek_line(file, number)
        return file.tell()

    def read(self, start, count):
        start = max(0, int(start))
        count = max(1, min(1000, int(count)))
        with open(self.path, 'rb') as file:
            if not self._seek_line(file, start):
                return []
            rows = []
            for number in range(start, start + count):
                raw = file.readline()
                if not raw:
                    break
                rows.append(self._row(number, raw))
        return rows

    def pick(self, numbers):
        rows = []
        with open(self.path, 'rb') as file:
            for number in sorted({int(n) for n in numbers})[:1000]:
                if number >= 0 and self._seek_line(file, number):
                    raw = file.readline()
                    if raw:
                        rows.append(self._row(number, raw))
        return rows

    def _row(self, number, raw):
        body = raw[:MAX_LINE * 4].rstrip(b'\r\n')
        text = decode(body, self.codec)
        if number == 0:
            text = text.lstrip('﻿')
        return {'n': number, 'text': text[:MAX_LINE], 'severity': classify(body, 0, len(body)) or '',
                'cut': len(raw) > MAX_LINE * 4 or len(text) > MAX_LINE}

    def chunks(self, first, last):
        """Yield (bytes, line number of the first byte) covering lines [first, last)."""
        with open(self.path, 'rb') as file:
            begin = self.offset_of(file, first)
            stop = self.offset_of(file, last)
            file.seek(begin)
            line = first
            carry = b''
            position = begin
            while position < stop or carry:
                block = file.read(min(CHUNK, stop - position)) if position < stop else b''
                position += len(block)
                data = carry + block
                if block and position < stop:
                    cut = data.rfind(b'\n') + 1
                    if cut == 0:
                        carry = data
                        continue
                    data, carry = data[:cut], data[cut:]
                else:
                    carry = b''
                if data:
                    yield data, line
                    line += data.count(b'\n')
                if not block:
                    break

    # ---- search ---------------------------------------------------------
    def search(self, query='', regex=False, severities=(), start=None, end=None, base_date=None, limit=MAX_HITS):
        first, last = self.line_range(start, end, base_date)
        severities = set(severities) & {'critical', 'warning'}
        needle = pattern = None
        if query:
            if regex:
                try:
                    pattern = re.compile(query.encode(self.codec), re.I)
                except (re.error, UnicodeError) as error:
                    raise ValueError('정규식을 확인하세요: ' + str(error)) from error
            else:
                needle = query.encode(self.codec).lower()
        if not (needle or pattern or severities):
            return {'hits': [], 'total': last - first, 'range': [first, last], 'capped': False, 'all': True}
        if severities and not pattern:
            # The range summary already classified every problem line: answer from it.
            self.overview(start, end, base_date)
            problems = self.cache.get(('problems', first, last, base_date))
            if problems is not None:
                found = [line for line, severity, text in problems
                         if severity in severities and (not needle or needle.decode(self.codec, 'ignore') in text)]
                return {'hits': found[:limit], 'total': len(found), 'range': [first, last], 'capped': len(found) > limit, 'all': False}
        hits = array('q')
        total = 0
        for data, line_base in self.chunks(first, last):
            if severities:
                found = self._candidates(data, line_base)    # few lines: filter text afterwards
            else:
                found = self._find(data, line_base, needle=needle, pattern=pattern)
            for line, start_byte, end_byte in found:
                if severities:
                    if classify(data, start_byte, end_byte) not in severities:
                        continue
                    segment = data[start_byte:end_byte]
                    if needle and needle not in segment.lower():
                        continue
                    if pattern and not pattern.search(segment):
                        continue
                total += 1
                if len(hits) < limit:
                    hits.append(line)
        return {'hits': hits.tolist(), 'total': total, 'range': [first, last], 'capped': total > len(hits), 'all': False}

    def _find(self, data, line_base, needle=None, pattern=None, words=None):
        """Yield (line, start, end) of lines containing the needle, regex or any literal word."""
        if words:
            starts = {}
            for word in words:
                for item in self._find_one(data, line_base, word, None, lower=False):
                    starts[item[1]] = item
            yield from (starts[k] for k in sorted(starts))
            return
        yield from self._find_one(data, line_base, needle, pattern)

    def _find_one(self, data, line_base, needle, pattern, lower=True):
        haystack = data.lower() if needle and lower else data
        position = counted = 0
        line = line_base
        length = len(data)
        while position < length:
            if needle:
                index = haystack.find(needle, position)
            else:
                match = pattern.search(data, position)
                index = match.start() if match else -1
            if index < 0:
                return
            line += data.count(b'\n', counted, index)
            begin = data.rfind(b'\n', 0, index) + 1
            finish = data.find(b'\n', index)
            finish = length if finish < 0 else finish
            counted = finish
            yield line, begin, finish
            position = finish + 1

    def _candidates(self, data, line_base):
        starts = {}
        for word in CANDIDATE_WORDS:
            for item in self._find_one(data, line_base, word, None, lower=False):
                starts[item[1]] = item
        return [starts[k] for k in sorted(starts)]

    # ---- severity overview ----------------------------------------------
    def overview(self, start=None, end=None, base_date=None, buckets=90):
        """Counts, timeline and grouped problems for a time range, most severe first."""
        first, last = self.line_range(start, end, base_date)
        key = ('overview', first, last, base_date)
        if key in self.cache:
            return self.cache[key]
        base = self.base_ms(base_date)
        counts = Counter()
        groups = {}
        problem_blocks = []
        problem_lines = []
        for data, line_base in self.chunks(first, last):
            for line, begin, finish in self._candidates(data, line_base):
                severity = classify(data, begin, finish)
                if not severity:
                    continue
                counts[severity] += 1
                problem_blocks.append((line // STEP, severity))
                text = decode(data[begin:min(finish, begin + 2000)], self.codec).rstrip('\r')
                if len(problem_lines) < MAX_HITS:
                    problem_lines.append((line, severity, text.lower()))
                body = text.split(' - ', 1)[-1] if parse_time(data[begin:begin + 48]) else text
                group = groups.setdefault((severity, shape(body)), {
                    'severity': severity, 'pattern': shape(body), 'sample': text[:500], 'count': 0, 'lines': []})
                group['count'] += 1
                if len(group['lines']) < 500:
                    group['lines'].append(line)
        result = {'range': [first, last], 'lines': last - first, 'counts': dict(counts),
                  'groups': sorted(groups.values(), key=lambda g: (SEVERITY_RANK[g['severity']], -g['count']))[:300],
                  'timeline': self._timeline(first, last, base, problem_blocks, buckets)}
        if len(self.cache) > 32:
            self.cache.clear()
        self.cache[key] = result
        self.cache[('problems', first, last, base_date)] = problem_lines
        return result

    def _timeline(self, first, last, base, problem_blocks, buckets):
        if not self.kind or last <= first:
            return []
        b0, b1 = first // STEP, min((last - 1) // STEP, len(self.times) - 1)
        times = self.times
        known = [times[i] for i in range(b0, b1 + 1) if not math.isnan(times[i])]
        if not known:
            return []
        t0 = self.time_of_line(first, 0) or known[0]
        t1 = self.time_of_line(last - 1, 0) or known[-1]
        span = max(t1 - t0, 1)
        nice = [1000, 5000, 10_000, 30_000, 60_000, 300_000, 600_000, 1_800_000, 3_600_000, 10_800_000, DAY]
        size = next((n for n in nice if span / n <= buckets), DAY)
        start = t0 - t0 % size
        count = int((t1 - start) // size) + 1
        rows = [{'start': iso(start + i * size + base), 'end': iso(start + (i + 1) * size + base), 'lines': 0, 'critical': 0, 'warning': 0} for i in range(count)]

        def slot(value):
            return min(count - 1, max(0, int((value - start) // size)))
        if last - first <= 300_000 and self.kind in ('clock', 'abs'):
            # Small ranges: count every timed line exactly instead of 256-line blocks.
            days = int(known[0] // DAY) if self.kind == 'clock' else 0
            previous = None
            for data, _ in self.chunks(first, last):
                for m in LINE_TIME.finditer(data):
                    y, mo, d, hh, mm, ss = m.groups()
                    if y:
                        if self.kind != 'abs':
                            continue
                        value = wall_ms(int(y), int(mo), int(d), int(hh), int(mm), int(ss), 0)
                    else:
                        if self.kind != 'clock':
                            continue
                        value = (int(hh) * 3600 + int(mm) * 60 + int(ss)) * 1000 + days * DAY
                        if previous is not None and previous - value > DAY / 2:
                            days += 1
                            value += DAY
                        previous = value
                    rows[slot(value)]['lines'] += 1
        else:
            for i in range(b0, b1 + 1):
                if not math.isnan(times[i]):
                    lo, hi = max(first, i * STEP), min(last, (i + 1) * STEP)
                    rows[slot(times[i])]['lines'] += max(0, hi - lo)
        for block, severity in problem_blocks:
            if block < len(times) and not math.isnan(times[block]):
                rows[slot(times[block])][severity] += 1
        return rows

    # ---- API call flows -------------------------------------------------
    def flows(self, start=None, end=None, base_date=None, identity=''):
        """Requests in time order, linked to the identifier logged with them."""
        first, last = self.line_range(start, end, base_date)
        key = ('flows', first, last, base_date)
        if key not in self.cache:
            self.cache[key] = self._requests(first, last, base_date)
        requests, keys = self.cache[key]
        identity = identity if identity in keys else (max(keys, key=keys.get) if keys else '')
        api = Counter(r['api'] for r in requests)
        overall = Counter((a['api'], b['api']) for a, b in zip(requests, requests[1:]))
        sequences = defaultdict(list)
        missing = 0
        for request in requests:
            value = request['ids'].get(identity)
            if value:
                sequences[value].append(request)
            else:
                missing += 1
        linked = Counter()
        flows = []
        for value, items in sequences.items():
            for a, b in zip(items, items[1:]):
                linked[(a['api'], b['api'])] += 1
            flows.append({'identity': value, 'count': len(items), 'first': items[0]['time'], 'last': items[-1]['time'],
                          'problems': sum(bool(i['severity']) for i in items),
                          'steps': [{k: i[k] for k in ('line', 'time', 'method', 'path', 'severity')} for i in items[:300]],
                          'truncated': len(items) > 300})
        flows.sort(key=lambda f: -f['count'])
        return {'range': [first, last], 'requests': len(requests), 'identity': identity,
                'identities': [{'key': k, 'count': n} for k, n in keys.most_common()],
                'missing': missing, 'flows': flows[:200], 'total_flows': len(flows),
                'apis': [{'api': a, 'count': n} for a, n in api.most_common(30)],
                'transitions': [{'from': a, 'to': b, 'count': n} for (a, b), n in linked.most_common(30)],
                'sequence': [{'from': a, 'to': b, 'count': n} for (a, b), n in overall.most_common(15)]}

    def _requests(self, first, last, base_date):
        base = self.base_ms(base_date)
        requests = []
        keys = Counter()
        days = 0
        previous = None
        for data, line_base in self.chunks(first, last):
            marks = []
            for line, begin, finish in self._find(data, line_base, words=REQUEST_WORDS):
                marks.append((begin, 'request', line, finish))
            for line, begin, finish in self._find(data, line_base, words=IDENTITY_WORDS):
                marks.append((begin, 'identity', line, finish))
            for line, begin, finish in self._candidates(data, line_base):
                marks.append((begin, 'problem', line, finish))
            marks.sort()
            for begin, kind, line, finish in marks:
                segment = data[begin:finish]
                if kind == 'request':
                    match = REQUEST_SPRING.search(segment) or REQUEST_PLAIN.search(segment)
                    if not match:
                        continue
                    found = parse_time(segment[:48])
                    moment = None
                    if found:
                        moment = found[1]
                        if found[0] == 'clock':
                            moment += days * DAY
                            if previous is not None and previous - moment > DAY / 2:
                                days += 1
                                moment += DAY
                        previous = moment
                    method = match.group(1).decode()
                    path = decode(match.group(2), self.codec)
                    requests.append({'line': line, 'time': iso(moment + base) if moment is not None else None,
                                     'method': method, 'path': path, 'api': method + ' ' + path, 'ids': {}, 'severity': ''})
                elif requests and kind == 'identity':
                    if b'Preparing:' in segment or b'Parameters:' in segment:
                        continue
                    for match in IDENTITY.finditer(segment):
                        name = match.group(1).decode()
                        value = match.group(2).decode(self.codec, errors='replace')
                        if value and value.lower() not in ('null', 'none', 'undefined') and name not in requests[-1]['ids']:
                            requests[-1]['ids'][name] = value
                            keys[name] += 1
                elif requests and kind == 'problem':
                    severity = classify(data, begin, finish)
                    current = requests[-1]['severity']
                    if severity and (not current or SEVERITY_RANK[severity] < SEVERITY_RANK[current]):
                        requests[-1]['severity'] = severity
        return requests, keys


class FileRegistry:
    """One index per opened file; rebuilt when the file changes on disk."""
    def __init__(self):
        self.items = {}
        self.lock = threading.Lock()

    def get(self, key, path, encoding, name=''):
        with self.lock:
            index = self.items.get(key)
            try:
                stat = os.stat(path)
            except OSError as error:
                raise ValueError('파일을 찾을 수 없습니다. 이동되었거나 삭제되었는지 확인하세요.') from error
            if index is None or index.encoding != encoding or index.size != stat.st_size or index.mtime != stat.st_mtime:
                index = FileIndex(path, encoding, name)
                self.items[key] = index
            return index

    def drop(self, key):
        with self.lock:
            self.items.pop(key, None)
