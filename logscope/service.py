import tempfile
import io
import os
import stat
from threading import Lock
from contextlib import nullcontext
import base64
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import uuid
from .parser import parse, parse_lines, redact, suggest, DEFAULT_MAPPING, rule
from .model import train, predict, evaluate, LABELS

def uid(): return uuid.uuid4().hex
def now(): return datetime.now(timezone.utc).isoformat()
def dump(value): return json.dumps(value, ensure_ascii=False)

class FilePrefix(io.RawIOBase):
    """Read only bytes present when the file was opened, even as it grows."""
    def __init__(self, file, size):
        self.file = file
        self.remaining = size
        self.digest = hashlib.sha256()

    def readable(self):
        return True

    def tell(self):
        return self.file.tell()

    def readinto(self, target):
        if not self.remaining:
            return 0
        data = self.file.read(min(len(target), self.remaining))
        if not data:
            raise ValueError('읽는 동안 로그 파일이 잘렸습니다.')
        target[:len(data)] = data
        self.remaining -= len(data)
        self.digest.update(data)
        return len(data)


class Service:
    def __init__(self, directory):
        self.directory = Path(directory); self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / 'logscope.sqlite3'
        self.live_progress = {}
        self.progress_lock = Lock()
        self.pool = ThreadPoolExecutor(max_workers=1)
        with self.db() as db:
            db.executescript('''
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS profiles(id TEXT PRIMARY KEY,name TEXT NOT NULL,config TEXT NOT NULL,active_model TEXT,active_run TEXT,created TEXT);
            CREATE TABLE IF NOT EXISTS uploads(id TEXT PRIMARY KEY,profile TEXT,name TEXT,hash TEXT,source TEXT,role TEXT,created TEXT,count INTEGER DEFAULT 0,errors INTEGER DEFAULT 0,config TEXT, UNIQUE(profile,hash));
            CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY,profile TEXT,upload TEXT,ts TEXT,line INTEGER,template TEXT,body TEXT);
            CREATE INDEX IF NOT EXISTS event_time ON events(profile,ts);
            CREATE INDEX IF NOT EXISTS event_upload ON events(upload,line);
            CREATE TABLE IF NOT EXISTS labels(event TEXT PRIMARY KEY,profile TEXT,label TEXT,updated TEXT);
            CREATE TABLE IF NOT EXISTS label_audit(id TEXT PRIMARY KEY,event TEXT,profile TEXT,label TEXT,updated TEXT);
            CREATE TABLE IF NOT EXISTS models(id TEXT PRIMARY KEY,profile TEXT,created TEXT,artifact TEXT,metrics TEXT,snapshot TEXT,signature TEXT);
            CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY,profile TEXT,model TEXT,created TEXT,count INTEGER);
            CREATE TABLE IF NOT EXISTS predictions(run TEXT,event TEXT,severity TEXT,score REAL,reason TEXT,PRIMARY KEY(run,event));
            CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,profile TEXT,kind TEXT,status TEXT,progress INTEGER,result TEXT,error TEXT,created TEXT);
            ''')
            db.execute("UPDATE jobs SET status='failed',error='서버가 종료되어 중단되었습니다. 다시 실행하세요.' WHERE status IN ('queued','running')")

    @contextmanager
    def db(self):
        db = sqlite3.connect(self.path, timeout=30); db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def profile(self, profile):
        with self.db() as db: row = db.execute('SELECT * FROM profiles WHERE id=?', (profile,)).fetchone()
        if not row: raise ValueError('프로필을 찾을 수 없습니다.')
        return dict(row)

    def create_profile(self, data):
        name = str(data.get('name', '')).strip()[:80]
        if not name: raise ValueError('프로필 이름을 입력하세요.')
        profile = uid()
        config = {'mapping': DEFAULT_MAPPING, 'offset': 540, 'encoding': 'utf-8-sig', 'identity': 'user'}
        with self.db() as db: db.execute('INSERT INTO profiles VALUES(?,?,?,?,?,?)', (profile, name, dump(config), None, None, now()))
        return {'id': profile}

    def delete_profile(self, profile):
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            if not db.execute('SELECT 1 FROM profiles WHERE id=?', (profile,)).fetchone():
                raise ValueError('프로필을 찾을 수 없습니다.')
            if db.execute("SELECT 1 FROM jobs WHERE profile=? AND status IN ('queued','running')", (profile,)).fetchone():
                raise ValueError('실행 중인 작업이 끝난 뒤 삭제하세요.')
            db.execute('DELETE FROM predictions WHERE run IN (SELECT id FROM runs WHERE profile=?)', (profile,))
            db.execute('DELETE FROM labels WHERE profile=?', (profile,))
            db.execute('DELETE FROM label_audit WHERE profile=?', (profile,))
            db.execute('DELETE FROM events WHERE profile=?', (profile,))
            db.execute('DELETE FROM uploads WHERE profile=?', (profile,))
            db.execute('DELETE FROM models WHERE profile=?', (profile,))
            db.execute('DELETE FROM runs WHERE profile=?', (profile,))
            db.execute('DELETE FROM jobs WHERE profile=?', (profile,))
            db.execute('DELETE FROM profiles WHERE id=?', (profile,))
        return {'id': profile}

    def profiles(self):
        with self.db() as db:
            return [dict(r) for r in db.execute('''SELECT p.*,(SELECT count(*) FROM events WHERE profile=p.id) event_count,
              (SELECT count(*) FROM labels WHERE profile=p.id) label_count,(SELECT count(*) FROM uploads WHERE profile=p.id) upload_count FROM profiles p ORDER BY created''')]

    def validate_config(self, config):
        if not isinstance(config, dict): raise ValueError('로그 해석 설정이 필요합니다.')
        mapping = config.get('mapping', DEFAULT_MAPPING)
        if not isinstance(mapping, dict) or any(k not in DEFAULT_MAPPING or not isinstance(v, str) or len(v) > 100 for k, v in mapping.items()):
            raise ValueError('필드 매핑이 올바르지 않습니다.')
        offset = int(config.get('offset', 540))
        if not -720 <= offset <= 840: raise ValueError('타임존 범위가 올바르지 않습니다.')
        encoding = config.get('encoding', 'utf-8-sig')
        if encoding not in ('utf-8-sig', 'cp949', 'utf-16'): raise ValueError('지원하지 않는 인코딩입니다.')
        base_date = config.get('base_date') or None
        if base_date:
            base_date = date.fromisoformat(base_date).isoformat()
        return {'base_date': base_date, 'mapping': {**DEFAULT_MAPPING, **mapping}, 'offset': offset, 'encoding': encoding, 'identity': config.get('identity', 'user')}

    def config(self, profile, config):
        self.profile(profile)
        result = self.validate_config(config)
        with self.db() as db: db.execute('UPDATE profiles SET config=? WHERE id=?', (dump(result), profile))
        return result

    def decode(self, data):
        try:
            content = base64.b64decode(data['content'], validate=True)
            if len(content) > 20 * 1024 * 1024: raise ValueError('파일당 최대 20MB입니다.')
            config = self.validate_config(data['config'])
            return content, content.decode(config.get('encoding', 'utf-8-sig'))
        except (UnicodeError, KeyError) as e: raise ValueError('파일이나 인코딩 설정을 확인하세요.') from e

    def preview(self, profile, data):
        self.profile(profile)
        _, text = self.decode(data)
        return self.preview_text(text, data)

    def preview_text(self, text, data):
        config = self.validate_config(data['config'])
        mapping = suggest(text, config['mapping']) if data.get('suggest') else config['mapping']
        rows = parse(text, mapping, config['offset'], base_date=config['base_date'])
        return {'mapping': mapping, 'base_date': config['base_date'], 'derived': sum(e['derived_time'] for e in rows), 'count': len(rows), 'errors': sum(bool(e['error']) for e in rows), 'undated': sum(not e['ts'] and not e['error'] for e in rows), 'rows': rows[:60]}

    @contextmanager
    def local_file(self, data):
        path = Path(str(data.get('path', '')).strip().strip('"'))
        if not path.is_absolute() or path.suffix.lower() not in ('.log', '.out', '.txt', '.jsonl', '.ndjson', '.json'):
            raise ValueError('지원하는 로그 파일의 전체 경로를 입력하세요.')
        if str(path).startswith(('\\\\', '//')) or not path.is_file():
            raise ValueError('이 PC의 로그 파일을 찾을 수 없습니다.')
        with path.open('rb') as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 2 * 1024**3:
                raise ValueError('1바이트~2GiB의 일반 파일을 선택하세요.')
            yield path, file, info.st_size

    def with_local_date(self, config, file):
        if config['base_date']:
            return config
        zone = timezone(timedelta(minutes=config['offset']))
        modified = datetime.fromtimestamp(os.fstat(file.fileno()).st_mtime, zone)
        return config | {'base_date': modified.date().isoformat()}

    def preview_local(self, profile, data):
        self.profile(profile)
        config = self.validate_config(data['config'])
        with self.local_file(data) as (_, file, size):
            config = self.with_local_date(config, file)
            cap = 256 * 1024
            # Incremental decoding ignores an incomplete character at the sample boundary.
            import codecs
            decoder = codecs.getincrementaldecoder(config['encoding'])()
            text = decoder.decode(file.read(cap), final=size <= cap)
            if size > cap:
                text = text.rpartition('\n')[0]
        return self.preview_text(text, data | {'config': config}) | {'sampled': size > cap}

    def search_local(self, profile, data):
        self.profile(profile)
        config = self.validate_config(data['config'])
        query = str(data.get('query', '')).strip().casefold()
        if not query or len(query) > 512:
            raise ValueError('1~512자의 검색어를 입력하세요.')
        results = []
        with self.local_file(data) as (_, file, size):
            with io.TextIOWrapper(io.BufferedReader(FilePrefix(file, size)), encoding=config['encoding']) as text:
                for number, line in enumerate(iter(lambda: text.readline(1024 * 1024 + 1), ''), 1):
                    if len(line) > 1024 * 1024:
                        raise ValueError('1MiB를 넘는 단일 로그 줄이 있습니다.')
                    if query not in line.casefold():
                        continue
                    results.append({'line': number, 'text': redact(line.rstrip())[:4000]})
                    if len(results) > 100:
                        break
        return {'rows': results[:100], 'more': len(results) > 100}

    def import_local(self, profile, data):
        config = self.validate_config(data['config'])
        with self.local_file(data):
            pass

        def task(job):
            self.report_progress(job, 1, "로컬 파일 확인 중", 0)
            with self.local_file(data) as (path, file, size):
                effective_config = self.with_local_date(config, file)
                prefix = FilePrefix(file, size)
                with io.BufferedReader(prefix) as reader:
                    while reader.read(1024 * 1024):
                        percent = min(9, 1 + 8 * file.tell() // size)
                        self.report_progress(job, percent, "로컬 파일 확인 중", 0)
                digest = prefix.digest.hexdigest()
                file.seek(0)

                @contextmanager
                def open_lines():
                    parsed = FilePrefix(file, size)
                    with io.TextIOWrapper(io.BufferedReader(parsed), encoding=config['encoding']) as lines:
                        yield lines
                        if parsed.digest.hexdigest() != digest:
                            raise ValueError('읽는 동안 파일 내용이 바뀌었습니다. 다시 불러오세요.')

                return self.import_events(profile, data | {'name': path.name}, effective_config,
                                          digest, open_lines, size=size, running_job=job)
        return self.job(profile, 'upload', task)

    def job(self, profile, kind, task):
        job = uid()
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            if not db.execute('SELECT 1 FROM profiles WHERE id=?', (profile,)).fetchone():
                raise ValueError('프로필을 찾을 수 없습니다.')
            db.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?)', (job, profile, kind, 'queued', 0, None, None, now()))
        self.pool.submit(self.work, job, task)
        return {'job': job}

    def work(self, job, task):
        try:
            self.progress(job, 1)
            result = task(job)
            with self.db() as db: db.execute("UPDATE jobs SET status='succeeded',progress=100,result=? WHERE id=?", (dump(result), job))
        except Exception as error:
            with self.db() as db: db.execute("UPDATE jobs SET status='failed',error=? WHERE id=?", (str(error)[:1000], job))

        finally:
            with self.progress_lock:
                self.live_progress.pop(job, None)

    def report_progress(self, job, percent, phase, processed):
        if job:
            with self.progress_lock:
                self.live_progress[job] = {'progress': percent, 'phase': phase, 'processed': processed}

    def progress(self, job, percent):
        with self.db() as db: db.execute("UPDATE jobs SET status='running',progress=? WHERE id=?", (percent, job))

    def upload(self, profile, data):
        self.profile(profile)
        content, text = self.decode(data)
        config = self.validate_config(data['config']); digest = hashlib.sha256(content).hexdigest()
        return self.import_events(profile, data, config, digest,
                                  lambda: nullcontext(iter(text.splitlines())))

    def upload_stream(self, profile, data, stream, length):
        self.profile(profile)
        config = self.validate_config(data['config'])
        digest = hashlib.sha256()
        staged = tempfile.TemporaryFile(mode='w+b', dir=self.directory)
        try:
            remaining = length
            while remaining:
                chunk = stream.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise ValueError('파일 전송이 중단되었습니다.')
                staged.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
            staged.seek(0)
            import io
            return self.import_events(profile, data, config, digest.hexdigest(),
                                      lambda: io.TextIOWrapper(staged, encoding=config['encoding']),
                                      cleanup=staged.close, size=length)
        except BaseException:
            staged.close()
            raise

    def import_events(self, profile, data, config, digest, open_lines, cleanup=lambda: None, size=None, running_job=None):
        def task(job):
            try:
                with self.db() as db:
                    duplicate = db.execute('SELECT id FROM uploads WHERE profile=? AND hash=?', (profile, digest)).fetchone()
                    if duplicate:
                        return {'duplicate': True, 'upload': duplicate['id'], 'message': '동일한 파일이 이미 있습니다.'}
                upload = uid()
                count = errors = 0
                start = 10 if running_job else 1
                self.report_progress(job, start, "저장 중", 0)
                with self.db() as db, open_lines() as lines:
                    db.execute('INSERT INTO uploads VALUES(?,?,?,?,?,?,?,?,?,?)',
                               (upload, profile, str(data.get('name', 'logs'))[:200], digest,
                                str(data.get('source', 'server-1'))[:100],
                                'evaluation' if data.get('role') == 'evaluation' else 'training',
                                now(), 0, 0, dump(config)))
                    def records():
                        nonlocal count, errors
                        for event in parse_lines(iter(lambda: lines.readline(1024 * 1024 + 1), '') if hasattr(lines, 'readline') else lines, config['mapping'], config['offset'], config['base_date']):
                            count += 1
                            errors += bool(event['error'])
                            if count % 1024 == 0:
                                percent = min(49, start + (49 - start) * lines.buffer.tell() // size) if size else start
                                self.report_progress(job, percent, "저장 중", count)
                            yield (uid(), profile, upload, event['ts'], event['line'], event['template'], dump(event))
                    db.executemany('INSERT INTO events VALUES(?,?,?,?,?,?,?)', records())
                    if not count:
                        raise ValueError('비어 있는 파일입니다.')
                    db.execute('UPDATE uploads SET count=?, errors=? WHERE id=?', (count, errors, upload))
                    db.execute('UPDATE profiles SET config=? WHERE id=?', (dump({key: value for key, value in config.items() if key != 'base_date'}), profile))
                self.progress(job, 50)
                run = self.analyze(profile, self.profile(profile)['active_model'], job, reuse_predictions=True)
                return {'upload': upload, 'count': count, 'errors': errors, 'run': run}
            finally:
                cleanup()
        return task(running_job) if running_job else self.job(profile, 'upload', task)

    def data(self, profile):
        self.profile(profile)
        with self.db() as db:
            records = db.execute('''SELECT e.*,u.name filename,u.source,u.role,l.label FROM events e JOIN uploads u ON e.upload=u.id
              LEFT JOIN labels l ON e.id=l.event WHERE e.profile=? ORDER BY e.ts,e.upload,e.line''', (profile,)).fetchall()
            return [{**json.loads(row['body']), 'id': row['id'], 'upload': row['upload'], 'filename': row['filename'], 'source': row['source'], 'role': row['role'], 'label': row['label']} for row in records]

    def annotated(self, profile):
        return list(self.iter_annotated(profile))

    def iter_annotated(self, profile):
        run = self.profile(profile)['active_run']
        with self.db() as db:
            records = db.execute("""SELECT e.id, e.upload, e.body, u.name filename, u.source, u.role,
                l.label, p.severity, p.score, p.reason
                FROM events e JOIN uploads u ON e.upload=u.id
                LEFT JOIN labels l ON e.id=l.event
                LEFT JOIN predictions p ON p.event=e.id AND p.run=?
                WHERE e.profile=? ORDER BY e.ts,e.upload,e.line""", (run, profile))
            for record in records:
                row = json.loads(record['body'])
                row.update({key: record[key] for key in ('id','upload','filename','source','role','label','severity','score','reason')})
                if row['severity'] is None:
                    row['severity'], row['reason'] = rule(row)
                yield row

    def events(self, profile, query):
        for key in ('start', 'end'):
            if query.get(key):
                from .parser import utc_time
                query[key] = utc_time(query[key], 0)
        def matches(e):
            return (not query.get('q') or query['q'].lower() in e['raw'].lower()) and (not query.get('exclude') or query['exclude'].lower() not in e['raw'].lower()) and (not query.get('severity') or e['severity'] == query['severity']) and (not query.get('level') or e['level'] == query['level']) and (not query.get('source') or e['source'] == query['source']) and (not query.get('path') or query['path'].lower() in e['path'].lower()) and (not query.get('identity') or any(query['identity'] == e[k] for k in ('user','session','trace','request','ip'))) and (not query.get('status') or e['status'] == query['status']) and (not query.get('review') or (bool(e['label']) if query['review'] == 'done' else not e['label'])) and (not query.get('start') or (e['ts'] and e['ts'] >= query['start'])) and (not query.get('end') or (e['ts'] and e['ts'] < query['end'])) and (not query.get('template') or e['template'] == query['template'])
        buckets = defaultdict(Counter)
        counts = Counter()
        sources = set()
        page = []
        total = 0
        offset = max(0, int(query.get('offset', 0)))
        limit = min(200, max(1, int(query.get('limit', 60))))
        for row in self.iter_annotated(profile):
            sources.add(row['source'])
            if not matches(row):
                continue
            if offset <= total < offset + limit:
                page.append(row)
            total += 1
            counts[row['severity']] += 1
            if row['ts']:
                buckets[row['ts'][:16]][row['severity']] += 1
        return {'total': total, 'rows': page, 'counts': dict(counts),
                'buckets': [{'time': k, **v} for k, v in sorted(buckets.items())],
                'sources': sorted(sources), 'run': self.profile(profile)['active_run']}

    def label(self, profile, data):
        self.profile(profile)
        label = data.get('label')
        if label not in (*LABELS, None): raise ValueError('지원하지 않는 라벨입니다.')
        with self.db() as db:
            event = db.execute('SELECT * FROM events WHERE id=? AND profile=?', (data.get('event'), profile)).fetchone()
            if not event: raise ValueError('이 프로필의 로그가 아닙니다.')
            body = json.loads(event['body'])
            if body['error'] and label: raise ValueError('시간·형식 해석 실패 로그는 학습할 수 없습니다. 설정을 수정해 새 프로필에 업로드하세요.')
            targets = db.execute('SELECT id,body FROM events WHERE profile=? AND template=?', (profile, event['template'])).fetchall() if data.get('scope') == 'template' else [event]
            for target in targets:
                if json.loads(target['body']).get('error'): continue
                db.execute('INSERT INTO label_audit VALUES(?,?,?,?,?)', (uid(), target['id'], profile, label, now()))
                if label: db.execute('INSERT OR REPLACE INTO labels VALUES(?,?,?,?)', (target['id'], profile, label, now()))
                else: db.execute('DELETE FROM labels WHERE event=? AND profile=?', (target['id'], profile))
        return {'updated': len(targets)}

    def train_job(self, profile):
        # Freeze reviewed examples when the request is made, not later in the worker.
        all_rows = [e for e in self.data(profile) if e['label'] and not e['error']]
        groups = {}; evaluation = []
        for e in all_rows:
            if e['role'] == 'evaluation': evaluation.append(e); continue
            key = (e['template'], e['level'], e['status'][:1])
            if key in groups and groups[key]['label'] != e['label']:
                raise ValueError('같은 패턴에 상충하는 정답이 있습니다. 학습 센터에서 정정하세요.')
            groups[key] = e
        examples = list(groups.values())
        # Remove evaluation templates seen during training; never report training-set accuracy.
        train_templates = {e['template'] for e in examples}
        evaluation = [e for e in evaluation if e['template'] not in train_templates]
        snapshot = {'train': examples, 'evaluation': evaluation}
        signature = hashlib.sha256(dump(sorted((e['template'], e['level'], e['status'], e['label']) for e in examples)).encode()).hexdigest()
        def task(job):
            artifact = train([(e, e['label']) for e in examples]); self.progress(job, 60)
            metrics = evaluate(artifact, [(e, e['label']) for e in evaluation])
            metrics['training_counts'] = dict(Counter(e['label'] for e in examples))
            with self.db() as db:
                previous = db.execute('SELECT id FROM models WHERE profile=? AND signature=?', (profile, signature)).fetchone()
                version = uid()
                db.execute('INSERT INTO models VALUES(?,?,?,?,?,?,?)', (version, profile, now(), dump(artifact), dump(metrics), dump(snapshot), signature))
            return {'model': version, 'samples': len(examples), 'repeated': bool(previous), 'message': '동일한 정답 데이터로 재학습했습니다. 반복만으로 성능이 개선되지는 않습니다.' if previous else '새 모델을 만들었습니다. 평가 후 적용하세요.'}
        return self.job(profile, 'training', task)

    def analyze(self, profile, model, job=None, reuse_predictions=False):
        current = self.profile(profile)
        artifact = None
        with self.db() as db:
            if model:
                m = db.execute('SELECT artifact FROM models WHERE profile=? AND id=?', (profile, model)).fetchone()
                if not m: raise ValueError('이 프로필의 모델이 아닙니다.')
                artifact = json.loads(m['artifact'])
        run = uid()
        with self.db() as db:
            count = db.execute('SELECT count(*) FROM events WHERE profile=?', (profile,)).fetchone()[0]
            db.execute('INSERT INTO runs VALUES(?,?,?,?,?)', (run, profile, model, now(), count))
            prior_run = current['active_run'] if reuse_predictions and current['active_model'] == model else None
            if prior_run:
                copied = db.execute(
                    'INSERT INTO predictions SELECT ?,event,severity,score,reason FROM predictions WHERE run=?',
                    (run, prior_run),
                ).rowcount
            else:
                copied = 0
            self.report_progress(job, 50, "분류 중", 0)
            def predictions():
                records = db.execute(
                    '''SELECT e.id,e.body FROM events e WHERE e.profile=? AND NOT EXISTS
                       (SELECT 1 FROM predictions WHERE run=? AND event=e.id)''',
                    (profile, prior_run),
                )
                for index, record in enumerate(records, 1):
                    if index % 1024 == 0:
                        self.report_progress(job, min(99, 50 + 49 * index // (count - copied)), "분류 중", index)
                    row = json.loads(record['body'])
                    if artifact and not row['error']:
                        severity, score, reason = predict(artifact, row)
                        reason = 'CPU 학습 모델 · ' + reason
                    else:
                        severity, reason = rule(row)
                        score = None
                    yield (run, record['id'], severity, score, reason)
            db.executemany('INSERT INTO predictions VALUES(?,?,?,?,?)', predictions())
            db.execute('UPDATE profiles SET active_model=?,active_run=? WHERE id=?', (model, run, profile))
        return run

    def activate(self, profile, model):
        return self.job(profile, 'analysis', lambda job: {'run': self.analyze(profile, model, job)})

    def overview(self, profile):
        self.profile(profile)
        with self.db() as db:
            models = [{k: row[k] for k in ('id','created','signature')} | {'metrics': json.loads(row['metrics'])} for row in db.execute('SELECT id,created,signature,metrics FROM models WHERE profile=? ORDER BY created DESC', (profile,))]
            uploads = [dict(r) for r in db.execute('SELECT * FROM uploads WHERE profile=? ORDER BY created DESC', (profile,))]
            jobs = [dict(r) for r in db.execute('SELECT * FROM jobs WHERE profile=? ORDER BY created DESC LIMIT 15', (profile,))]
            runs = [dict(r) for r in db.execute('SELECT * FROM runs WHERE profile=? ORDER BY created DESC LIMIT 20', (profile,))]
        with self.progress_lock:
            for job in jobs:
                if job['status'] == 'running':
                    job.update(self.live_progress.get(job['id'], {}))
        return {'models': models, 'uploads': uploads, 'jobs': jobs, 'runs': runs}

    def patterns(self, profile):
        groups = {}
        for e in self.iter_annotated(profile):
            key = (e['template'], e['severity'])
            group = groups.setdefault(key, {'template': e['template'], 'severity': e['severity'], 'count': 0, 'first': e['ts'], 'last': e['ts'], 'event': e, 'reviewed': 0})
            group['count'] += 1; group['reviewed'] += bool(e['label'])
            if e['ts']:
                group['first'] = min(group['first'] or e['ts'], e['ts']); group['last'] = max(group['last'] or e['ts'], e['ts'])
        return sorted(groups.values(), key=lambda g: ({'critical':0,'warning':1,'unknown':2,'normal':3}[g['severity']], -g['count']))[:500]

    def flows(self, profile, identity):
        if identity not in ('user','session','trace','request','ip'): raise ValueError('식별 기준을 선택하세요.')
        rows = self.annotated(profile); groups = defaultdict(list); missing = 0
        for row in rows:
            if not row[identity] or not row['ts']: missing += 1; continue
            groups[row[identity]].append(row)
        result = []; transitions = Counter()
        for value, items in groups.items():
            # Split guessed user/IP sessions after 30 minutes; explicit session/trace IDs are not guessed.
            sessions = [[]]
            for item in items:
                if sessions[-1] and identity in ('user','ip'):
                    gap = (datetime.fromisoformat(item['ts'].replace('Z','+00:00')) - datetime.fromisoformat(sessions[-1][-1]['ts'].replace('Z','+00:00'))).total_seconds()
                    if gap > 1800: sessions.append([])
                sessions[-1].append(item)
            for index, events in enumerate(sessions):
                api = [e for e in events if e['path']]
                for a,b in zip(api,api[1:]): transitions[(a['method']+' '+a['path'], b['method']+' '+b['path'])] += 1
                result.append({'identity': value, 'part': index + 1, 'count': len(events), 'first': events[0]['ts'], 'last': events[-1]['ts'], 'critical': sum(e['severity']=='critical' for e in events), 'events': events[:200], 'truncated': len(events)>200})
        return {'groups': sorted(result, key=lambda g:g['first'], reverse=True)[:200], 'total_groups': len(result), 'missing': missing, 'identity': identity, 'transitions': [{'from':a,'to':b,'count':n} for (a,b),n in transitions.most_common(30)]}

    def context(self, profile, event):
        run = self.profile(profile)['active_run']
        with self.db() as db:
            target = db.execute('SELECT upload,line FROM events WHERE id=? AND profile=?', (event, profile)).fetchone()
            if target is None:
                raise ValueError('이 프로필의 로그가 아닙니다.')
            result = []
            for comparison, order, size in (('<', 'DESC', 3), ('>=', 'ASC', 4)):
                rows = db.execute(f"""SELECT e.id,e.body,u.name filename,u.source,u.role,l.label,p.severity,p.score,p.reason
                    FROM events e JOIN uploads u ON e.upload=u.id LEFT JOIN labels l ON l.event=e.id
                    LEFT JOIN predictions p ON p.event=e.id AND p.run=?
                    WHERE e.upload=? AND e.line {comparison} ? ORDER BY e.line {order} LIMIT ?""",
                    (run, target['upload'], target['line'], size)).fetchall()
                for row in reversed(rows) if order == 'DESC' else rows:
                    result.append(json.loads(row['body']) | {key: row[key] for key in row.keys() if key != 'body'} | {'upload': target['upload']})
            return result
