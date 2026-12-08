"""Turn raw log lines into key-value records for search and training.

Keys the log already has (JSON fields, key=value, `key: value` lines) are kept as
"original". When a log has none, keys are generated from the line header (time,
level, logger), known shapes (HTTP request, SQL, exception) and the message
template, whose variable parts become `param_1..n`.
"""
from collections import Counter
from datetime import date, datetime, time, timedelta
import hashlib
import json
import re

from .parser import ALIASES, DEFAULT_MAPPING, STAMP, CLOCK, redact, template, utc_time

LEVELS = r'TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|SEVERE|FATAL|CRITICAL'
TOMCAT_STAMP = r'\d{2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}:\d{2}(?:\.\d+)?'
HEADER = re.compile(
    r'^\s*\[?(?P<time>' + STAMP.pattern + '|' + TOMCAT_STAMP + '|' + CLOCK.pattern + r')\]?'
    r'(?:\s+\[(?P<thread>[^\]]{1,80})\])?'
    r'\s*(?P<level>' + LEVELS + r')?\b'
    r'(?:\s+\[(?P<thread2>[^\]]{1,80})\])?'
    r'(?:\s+(?P<logger>[A-Za-z_$][\w$]*(?:\.[\w$]+){1,})(?=\s+[-:]\s|\s*$))?'
    r'\s*(?:-\s|:\s)?\s*(?P<message>.*)$', re.S)
LEVEL_WORD = re.compile(r'\b(' + LEVELS + r')\b', re.I)
KEY = r'[A-Za-z_]\w{0,60}(?:[.\-]\w{1,40}){0,4}'   # dots only between word parts: rejects "Cj....."
INLINE_KV = re.compile(r'(?<![\w.])(' + KEY + r')=("[^"]*"|\'[^\']*\'|[^\s,;&\]\)]*)')
LINE_KV = re.compile(r'^\s*(' + KEY + r')\s*(?::+>?|=)\s*(.*?)\s*$')
HTTP_SPRING = re.compile(r'processing (GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) request for \[([^\]]+)\]')
HTTP_PLAIN = re.compile(r'\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s"?]*)(?:\?\S*)?(?:\s+HTTP/[\d.]+)?(?:"?\s+(\d{3})\b)?')
HTTP_STATUS = re.compile(r'\b(?:status|statusCode|status_code|code)\s*[=:]\s*(\d{3})\b', re.I)
SQL_PREPARE = re.compile(r'Preparing:\s*(.+)$', re.S)
SQL_PARAMS = re.compile(r'Parameters:\s*(.*)$', re.S)
SQL_CALL = re.compile(r'\bCALL\s+([\w.]+)', re.I)
SQL_TABLE = re.compile(r'\b(?:FROM|INTO|UPDATE|JOIN)\s+([\w.`"]+)', re.I)
EXCEPTION = re.compile(r'\b((?:[a-z]\w*\.)+(?:[A-Z]\w*)?(?:Exception|Error))(?::\s*([^\n]*))?')
DURATION = re.compile(r'\b(\d+(?:\.\d+)?)\s?(ms|s)\b')
VARIABLE = re.compile(
    r'(?P<uuid>\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b)'
    r'|(?P<ip>\b\d{1,3}(?:\.\d{1,3}){3}\b)'
    r'|(?P<hex>@[0-9a-fA-F]{6,}\b|\b0x[0-9a-fA-F]+\b)'
    r'|(?P<num>(?<![\w/])-?\d+(?:\.\d+)?(?![\w/]))')
LABEL_VALUES = {
    'normal': 'normal', 'ok': 'normal', 'info': 'normal', 'debug': 'normal', '정상': 'normal', 'low': 'normal',
    'warning': 'warning', 'warn': 'warning', '경고': 'warning', 'medium': 'warning', 'error': 'warning',
    'critical': 'critical', 'fatal': 'critical', 'severe': 'critical', '심각': 'critical', 'high': 'critical',
}
# Canonical fields used by search, flows and the model.
CANONICAL = ('user', 'session', 'trace', 'request', 'ip', 'path', 'method', 'status', 'duration')


def label_value(value):
    return LABEL_VALUES.get(str(value or '').strip().casefold())


def flatten(node, prefix='', out=None):
    out = {} if out is None else out
    for key, value in node.items():
        name = prefix + str(key)
        if isinstance(value, dict):
            flatten(value, name + '.', out)
        elif isinstance(value, list):
            out[name] = json.dumps(value, ensure_ascii=False)[:2000]
        else:
            out[name] = '' if value is None else value
    return out


def masked(message):
    """Template with variable parts replaced, plus the values in order."""
    params = []

    def swap(match):
        kind = match.lastgroup
        params.append(match.group())
        return {'uuid': '<id>', 'ip': '<ip>', 'hex': '<hex>', 'num': '<n>'}[kind]

    text = STAMP.sub('<time>', message.split('\n', 1)[0])
    text = re.sub(r'\[(/[^\]\s]*)\]', lambda m: (params.append(m.group(1)), '[<path>]')[1], text)
    text = INLINE_KV.sub(lambda m: (params.append(m.group(2)), m.group(1) + '=<v>')[1], text)
    text = VARIABLE.sub(swap, text)
    return text.strip()[:2000], params[:20]


def detect_style(lines):
    """True when most non-empty lines start with a time stamp, so other lines continue an event."""
    sample = [line for line in lines[:400] if line.strip()]
    if not sample:
        return False
    stamped = sum(bool(HEADER.match(line) and HEADER.match(line).group('time')) for line in sample)
    return stamped >= max(3, len(sample) * 0.3)


def group_events(lines, header_style):
    group = None
    for line_no, line in enumerate(lines, 1):
        line = line.rstrip('\r\n')
        if not line.strip():
            continue
        stripped = line.lstrip()
        if stripped.startswith('{'):
            starts = True
        elif header_style:
            starts = bool(STAMP.match(stripped.lstrip('[')) or re.match(TOMCAT_STAMP, stripped) or re.match(r'\[?' + CLOCK.pattern + r'(?=\s|\]|$)', stripped))
        else:
            starts = not (line.startswith((' ', '\t', 'Caused by:', '...')) or re.match(r'^[\w.]+(?:Exception|Error):', line))
        if group and not starts:
            group[1].append(line)
            if sum(map(len, group[1])) > 1024 * 1024:
                raise ValueError('단일 로그 이벤트는 최대 1MiB입니다.')
            continue
        if group:
            yield group[0], '\n'.join(group[1])
        group = [line_no, [line]]
    if group:
        yield group[0], '\n'.join(group[1])


class Preprocessor:
    """Stateful because clock-only stamps borrow the date from previous lines."""

    def __init__(self, mapping=None, offset=540, base_date=None, label=None):
        self.mapping = {**DEFAULT_MAPPING, **(mapping or {})}
        self.offset = offset
        self.current_date = date.fromisoformat(base_date) if base_date else None
        self.previous_clock = None
        self.label = label or {'mode': 'none'}

    def lines(self, lines, header_style=None):
        if header_style is None:
            lines = list(lines)
            header_style = detect_style(lines)
        for line_no, raw in group_events(lines, header_style):
            yield self.event(line_no, raw)

    # ---- one event ------------------------------------------------------
    def event(self, line_no, raw):
        raw = redact(raw)
        fields, origins = {}, {}
        problem = stamp = clock = None
        derived = False
        time_value = None

        def put(key, value, origin):
            if value is None or key in fields:
                return
            fields[key] = value
            origins[key] = origin

        first, _, rest = raw.partition('\n')
        try:
            if first.lstrip().startswith('{'):
                obj = json.loads(raw)
                if not isinstance(obj, dict):
                    raise ValueError('JSON 객체가 아님')
                for key, value in flatten(obj).items():
                    put(key, value, 'original')
                time_value = self._mapped(fields, 'time')
                level = str(self._mapped(fields, 'level') or '')
                message = str(self._mapped(fields, 'message') or '')
            else:
                header = HEADER.match(first)
                if header and header.group('time'):
                    time_value = header.group('time')
                    put('time', time_value, 'generated')
                    level = (header.group('level') or '').upper()
                    thread = header.group('thread') or header.group('thread2')
                    if thread:
                        put('thread', thread, 'generated')
                    if header.group('logger'):
                        put('logger', header.group('logger'), 'generated')
                    message = header.group('message').strip()
                else:
                    found = LEVEL_WORD.search(first[:120])
                    level = found.group().upper() if found else ''
                    message = first[found.end():].strip(' :-') if found else first.strip()
                if level:
                    put('level', level, 'generated')
                # Keys written in the log itself.
                for key, value in INLINE_KV.findall(raw):
                    put(key, value.strip('"\''), 'original')
                for line in [message, *rest.split('\n')] if rest else [message]:
                    kv = LINE_KV.match(line)
                    if kv and not line.lstrip().startswith(('at ', 'Caused by')):
                        put(kv.group(1), kv.group(2), 'original')
                self._extract(first, raw, message, put)
                if rest:
                    put('detail', rest[:8000], 'generated')
            if level and 'level' not in fields:
                put('level', level, 'generated')
            stamp, clock, derived = self._time(time_value)
        except (ValueError, TypeError, OverflowError) as error:
            problem = str(error)
            level = locals().get('level', '') or ''
            message = locals().get('message', '') or ''

        message = str(message or first)
        shape, params = masked(message)
        template_id = hashlib.sha1(shape.encode()).hexdigest()[:10]
        put('message', message[:8000], 'generated' if 'message' not in fields else origins.get('message'))
        put('template_id', template_id, 'generated')
        for index, value in enumerate(params, 1):
            put(f'param_{index}', value, 'generated')

        canonical = {key: self._canonical(fields, key) for key in CANONICAL}
        label = self._label(fields)
        return {
            'line': line_no, 'raw': raw, 'ts': stamp, 'clock': clock, 'derived_time': derived, 'error': problem,
            'level': str(level or '').upper(), 'message': message, 'template': template(message),
            'template_id': template_id, 'shape': shape,
            **canonical, 'fields': {k: (v if isinstance(v, (int, float, bool)) else str(v)[:8000]) for k, v in fields.items()},
            'origins': origins, 'answer': label,
        }

    def _extract(self, first, raw, message, put):
        http = HTTP_SPRING.search(first) or HTTP_PLAIN.search(first)
        if http:
            put('http.method', http.group(1), 'generated')
            put('http.path', http.group(2), 'generated')
            if http.re is HTTP_PLAIN and http.group(3):
                put('http.status', http.group(3), 'generated')
        status = HTTP_STATUS.search(first)
        if status:
            put('http.status', status.group(1), 'generated')
        sql = SQL_PREPARE.search(message)
        if sql:
            statement = ' '.join(sql.group(1).split())
            put('sql.statement', statement[:4000], 'generated')
            call = SQL_CALL.search(statement)
            if call:
                put('sql.procedure', call.group(1), 'generated')
            table = SQL_TABLE.search(statement)
            if table:
                put('sql.table', table.group(1).strip('`"'), 'generated')
        params = SQL_PARAMS.search(message)
        if params and message.lstrip('=> ').startswith('Parameters'):
            put('sql.parameters', params.group(1)[:4000], 'generated')
        error = EXCEPTION.search(re.sub(r'throws [\w.$, ]+', '', raw))   # a method signature is not an error
        if error:
            put('exception.class', error.group(1), 'generated')
            if error.group(2):
                put('exception.message', error.group(2).strip()[:2000], 'generated')
        duration = DURATION.search(message)
        if duration and re.search(r'(?i)took|elapsed|duration|time|소요', message):
            put('duration', duration.group(1) + duration.group(2), 'generated')

    def _mapped(self, fields, key):
        name = self.mapping.get(key, '')
        if name and name in fields:
            return fields[name]
        for alias in ALIASES.get(key, []):
            if alias != 'uuid' and alias in fields:
                return fields[alias]
        return None

    def _canonical(self, fields, key):
        value = self._mapped(fields, key)
        if value in (None, ''):
            value = fields.get({'path': 'http.path', 'method': 'http.method', 'status': 'http.status'}.get(key, ''), '')
        return '' if value is None else str(value).strip('"')

    def _label(self, fields):
        mode = self.label.get('mode')
        if mode == 'field':
            return label_value(fields.get(self.label.get('field', '')))
        return None

    def _time(self, value):
        if value is None or str(value).strip() == '':
            return None, None, False
        value = str(value).strip()
        if CLOCK.fullmatch(value):
            fraction = value[9:]
            if fraction and value[8] == ':':
                fraction = f'{min(int(fraction), 999):03d}'   # 23:53:01:89 means 89 ms
            clock = value[:8] + ('.' + fraction if fraction else '')
            if not self.current_date:
                return None, clock, False
            parsed = time.fromisoformat(clock[:15])
            seconds = parsed.hour * 3600 + parsed.minute * 60 + parsed.second
            if self.previous_clock is not None and self.previous_clock - seconds > 12 * 3600:
                self.current_date += timedelta(days=1)
            self.previous_clock = seconds
            return utc_time(f'{self.current_date}T{clock[:15]}', self.offset), clock, True
        if re.fullmatch(TOMCAT_STAMP, value):
            parsed = datetime.strptime(value.split('.')[0], '%d-%b-%Y %H:%M:%S')
            fraction = '.' + value.split('.')[1] if '.' in value else ''
            return utc_time(parsed.isoformat() + fraction, self.offset), None, False
        if 'T' in value or ' ' in value:
            return utc_time(value, self.offset), None, False
        raise ValueError('지원하지 않는 날짜·시간 형식')


def summarize(rows, limit=60):
    """Describe the keys found in a sample: origin, how often filled, example values."""
    keys = {}
    for row in rows:
        for key, value in row['fields'].items():
            info = keys.setdefault(key, {'key': key, 'origin': row['origins'].get(key, 'generated'), 'filled': 0, 'examples': Counter()})
            if value not in ('', None):
                info['filled'] += 1
                if len(info['examples']) < 50:
                    info['examples'][str(value)[:80]] += 1
    order = {'time': 0, 'level': 1, 'message': 2, 'template_id': 99}
    result = []
    for info in sorted(keys.values(), key=lambda i: (order.get(i['key'], 50 if not i['key'].startswith('param_') else 90), -i['filled'], i['key'])):
        result.append({'key': info['key'], 'origin': info['origin'], 'coverage': round(info['filled'] / max(len(rows), 1), 3),
                       'examples': [value for value, _ in info['examples'].most_common(3)]})
    return result[:limit]
