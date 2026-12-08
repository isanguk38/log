import json
import re
from datetime import date, datetime, time, timezone, timedelta

DEFAULT_MAPPING = {'time': 'timestamp', 'level': 'level', 'message': 'message', 'user': 'userId', 'session': 'sessionId', 'trace': 'traceId', 'request': 'requestId', 'ip': 'ip', 'path': 'path', 'method': 'method', 'status': 'status', 'duration': 'durationMs'}
ALIASES = {'time': ['timestamp', 'time', '@timestamp', 'date'], 'level': ['level', 'severity', 'logLevel'], 'message': ['message', 'msg', 'log'], 'user': ['userId', 'user_id', 'memberId', 'uuid'], 'session': ['sessionId', 'session_id'], 'trace': ['traceId', 'trace_id'], 'request': ['requestId', 'request_id'], 'ip': ['ip', 'clientIp', 'remote_addr'], 'path': ['path', 'url', 'uri', 'endpoint'], 'method': ['method', 'httpMethod'], 'status': ['status', 'statusCode', 'status_code'], 'duration': ['durationMs', 'duration', 'responseTime']}
STAMP = re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?')
CLOCK = re.compile(r'(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:[:.,]\d{1,9})?')
CLOCK_PREFIX = re.compile(r'^\s*\[?(' + CLOCK.pattern + r')(?=\s|\]|$)')
SECRETS = re.compile(r'(?i)(["\']?(?:password|passwd|token|access_token|authorization|secret|api_key)["\']?\s*[:=]\s*)(?:"[^"\n]*"|\'[^\'\n]*\'|[^\s,}]+)')

def redact(text):
    text = re.sub(r'(?i)(authorization\s*[:=]\s*)Bearer\s+[^\s,}]+', r'\1[REDACTED]', text)
    return SECRETS.sub(r'\1"[REDACTED]"', text)

def template(message):
    value = STAMP.sub('<time>', message)
    value = re.sub(r'\b[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}\b', '<id>', value)
    value = re.sub(r'\b\d{1,3}(?:\.\d{1,3}){3}\b', '<ip>', value)
    value = re.sub(r'(?i)\b(userId|user_id|sessionId|session_id|requestId|traceId|uuid|memberId)\s*[:=]\s*[^\s,}]+', r'\1=<id>', value)
    return re.sub(r'\b\d+(?:\.\d+)?\b', '<n>', value).strip()[:4000]

def utc_time(value, offset):
    if value is None or str(value).strip() == '':
        raise ValueError('시간 필드 없음')
    # Explicit ISO timestamps only: epoch units are not guessed.
    dt = datetime.fromisoformat(str(value).replace(',', '.').replace('Z', '+00:00'))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone(timedelta(minutes=int(offset))))
    return dt.astimezone(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')

def get_field(obj, name):
    if name in obj:
        return obj[name]
    node = obj
    for part in name.split('.'):
        if not isinstance(node, dict): return None
        node = node.get(part)
    return node

def event_groups(lines):
    group = None
    for line_no, line in enumerate(lines, 1):
        line = line.rstrip("\r\n")
        if not line.strip():
            continue
        starts_event = line.lstrip().startswith('{') or STAMP.match(line.lstrip(' [')) or CLOCK_PREFIX.match(line)
        continuation = line.startswith((' ', '\t', 'Caused by:', 'Traceback', '...')) or re.match(r'^[\w.]+(?:Exception|Error):', line)
        if group and not starts_event and continuation:
            group[1] += '\n' + line
        else:
            if group:
                yield group
            group = [line_no, line]
        if len(group[1]) > 1024 * 1024:
            raise ValueError('단일 로그 이벤트는 최대 1MiB입니다.')
    if group:
        yield group

def parse(text, mapping=None, offset=540, limit=100000, base_date=None):
    rows = []
    for event in parse_lines(text.splitlines(), mapping, offset, base_date):
        if len(rows) >= limit:
            raise ValueError(f'이벤트는 최대 {limit:,}개까지 지원합니다.')
        rows.append(event)
    return rows

def parse_lines(lines, mapping=None, offset=540, base_date=None):
    mapping = mapping or DEFAULT_MAPPING
    current_date = date.fromisoformat(base_date) if base_date else None
    previous_clock = None
    for line_no, raw in event_groups(lines):
        raw = redact(raw)
        fields, problem, stamp, clock = {}, None, None, None
        derived_time = False
        try:
            if raw.lstrip().startswith('{'):
                obj = json.loads(raw)
                if not isinstance(obj, dict): raise ValueError('JSON 객체가 아님')
                fields = {key: get_field(obj, name) for key, name in mapping.items() if name}
            else:
                match = STAMP.search(raw)
                clock_match = CLOCK_PREFIX.match(raw)
                fields['time'] = match.group() if match else clock_match.group(1) if clock_match else None
                lv = re.search(r'\b(TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|FATAL|CRITICAL)\b', raw, re.I)
                fields['level'] = lv.group().upper() if lv else ''
                fields['message'] = raw[lv.end():].strip(' :-') if lv else raw
                pairs = dict(re.findall(r'([\w.]+)\s*=\s*("[^"]*"|[^\s,]+)', raw))
                for key in DEFAULT_MAPPING:
                    if key in ('time', 'level', 'message'): continue
                    name = mapping.get(key, '')
                    fields[key] = pairs.get(name, '')
                http = re.search(r'\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+([^\s]+)', raw)
                if http:
                    fields['method'] = fields.get('method') or http.group(1)
                    fields['path'] = fields.get('path') or http.group(2)
            time_value = fields.get('time')
            if time_value is not None and str(time_value).strip():
                value = str(time_value).strip()
                if CLOCK.fullmatch(value):
                    clock = value[:8] + ('.' + value[9:] if len(value) > 8 else '')
                    if current_date:
                        parsed_clock = time.fromisoformat(clock)
                        seconds = parsed_clock.hour * 3600 + parsed_clock.minute * 60 + parsed_clock.second
                        if previous_clock is not None and previous_clock - seconds > 12 * 3600:
                            current_date += timedelta(days=1)
                        previous_clock = seconds
                        stamp = utc_time(f'{current_date}T{clock}', offset)
                        derived_time = True
                elif 'T' in value or ' ' in value:
                    stamp = utc_time(value, offset)
                else:
                    raise ValueError('지원하지 않는 날짜·시간 형식')
        except (ValueError, TypeError, OverflowError) as error:
            stamp = None; problem = str(error)
        def val(key):
            value = fields.get(key)
            return str(value).strip('"') if value is not None else ''
        message = val('message') or raw
        yield {'line': line_no, 'raw': raw, 'ts': stamp, 'clock': clock, 'derived_time': derived_time, 'error': problem,
                       'level': val('level').upper(), 'message': message, 'template': template(message),
                       **{key: val(key) for key in ('user', 'session', 'trace', 'request', 'ip', 'path', 'method', 'status', 'duration')}}

def suggest(text, preferred=None):
    preferred = preferred or DEFAULT_MAPPING
    candidates = set()
    for line in text.splitlines()[:200]:
        try:
            obj = json.loads(line)
            if not isinstance(obj, dict): continue
            flat = {}
            def flatten(node, prefix=''):
                for key, value in node.items():
                    name = prefix + key
                    if isinstance(value, dict): flatten(value, name + '.')
                    else: flat[name] = value
            flatten(obj)
            candidates.update(flat)
        except (ValueError, TypeError):
            candidates.update(re.findall(r'([\w.]+)\s*=', line))
    mapping = {}
    for key, aliases in ALIASES.items():
        saved = preferred.get(key, '')
        if saved in candidates:
            mapping[key] = saved
        else:
            mapping[key] = next((name for alias in aliases if alias != 'uuid'
                                 for name in sorted(candidates, key=lambda n: (n.count('.'), n))
                                 if name.rsplit('.', 1)[-1].casefold() == alias.casefold()), '')
    return mapping

def rule(event):
    if event.get('error'): return 'unknown', '시간·형식 해석 실패: ' + event['error']
    try: status = int(event.get('status') or 0)
    except ValueError: status = 0
    level = event.get('level', '')
    if level in ('FATAL', 'CRITICAL', 'SEVERE', 'ERROR') or status >= 500:
        return 'critical', '기본 규칙: ERROR 이상 레벨 또는 HTTP 5xx. 실제 업무 영향 검토 필요'
    if level in ('WARN', 'WARNING') or 400 <= status < 500:
        return 'warning', '기본 규칙: WARN 또는 HTTP 4xx. 서비스 기준에 맞게 정정하세요'
    if level in ('INFO', 'DEBUG', 'TRACE', 'NOTICE') or 200 <= status < 400:
        return 'normal', '기본 규칙: 일반 레벨 또는 HTTP 2xx/3xx'
    return 'unknown', '판단 근거 부족: 검토 필요'
