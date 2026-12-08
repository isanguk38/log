import re
import tempfile
import io
import os
import stat
from threading import Lock
from contextlib import nullcontext
import base64
from collections import Counter, OrderedDict, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import uuid
from .parser import parse, parse_lines, redact, suggest, DEFAULT_MAPPING, rule, utc_time
from .preprocess import Preprocessor, summarize, detect_style
from .viewer import FileRegistry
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
        self.pattern_cache = {}
        self.event_cache = OrderedDict(); self.cache_lock = Lock()
        self.progress_lock = Lock()
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.registry = FileRegistry()
        self.prediction_cache = {}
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
            CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY,profile TEXT,path TEXT,name TEXT,encoding TEXT,stored INTEGER DEFAULT 0,opened TEXT);
            CREATE INDEX IF NOT EXISTS label_profile ON labels(profile);
            CREATE INDEX IF NOT EXISTS event_template ON events(profile,template);
            CREATE INDEX IF NOT EXISTS event_profile_order ON events(profile,ts,upload,line,id);
            CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,profile TEXT,kind TEXT,status TEXT,progress INTEGER,result TEXT,error TEXT,created TEXT);
            ''')
            if 'file' not in [r[1] for r in db.execute('PRAGMA table_info(uploads)')]:
                db.execute('ALTER TABLE uploads ADD COLUMN file TEXT')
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
            stored = [r['path'] for r in db.execute('SELECT path FROM files WHERE profile=? AND stored=1', (profile,))]
            db.execute('DELETE FROM files WHERE profile=?', (profile,))
            db.execute('DELETE FROM profiles WHERE id=?', (profile,))
        for path in stored:
            Path(path).unlink(missing_ok=True)
        return {'id': profile}

    # ---- opened files: view and query in place ---------------------------
    def file_row(self, profile, file_id):
        with self.db() as db:
            row = db.execute('SELECT * FROM files WHERE id=? AND profile=?', (file_id, profile)).fetchone()
        if not row:
            raise ValueError('열린 파일을 찾을 수 없습니다.')
        return dict(row)

    def file_index(self, profile, file_id):
        row = self.file_row(profile, file_id)
        return row, self.registry.get(row['id'], row['path'], row['encoding'], row['name'])

    def open_file(self, profile, data):
        self.profile(profile)
        encoding = data.get('encoding') or 'utf-8-sig'
        with self.local_file(data) as (path, _, _):
            resolved = str(path.resolve())
        with self.db() as db:
            row = db.execute('SELECT id FROM files WHERE profile=? AND path=?', (profile, resolved)).fetchone()
            file_id = row['id'] if row else uid()
            if row:
                db.execute('UPDATE files SET encoding=?, opened=? WHERE id=?', (encoding, now(), file_id))
            else:
                db.execute('INSERT INTO files VALUES(?,?,?,?,?,?,?)', (file_id, profile, resolved, path.name, encoding, 0, now()))
        return self.file_info(profile, file_id)

    def open_stream(self, profile, data, stream, length):
        """A file picked in the browser is copied once into the data folder, then viewed like a path."""
        self.profile(profile)
        folder = self.directory / 'files'
        folder.mkdir(exist_ok=True)
        file_id = uid()
        name = Path(str(data.get('name') or 'log.txt')).name[:200]
        target = folder / (file_id + '.log')
        with target.open('wb') as out:
            remaining = length
            while remaining:
                chunk = stream.read(min(1024 * 1024, remaining))
                if not chunk:
                    out.close(); target.unlink(missing_ok=True)
                    raise ValueError('파일 전송이 중단되었습니다.')
                out.write(chunk); remaining -= len(chunk)
        with self.db() as db:
            db.execute('INSERT INTO files VALUES(?,?,?,?,?,?,?)', (file_id, profile, str(target), name, data.get('encoding') or 'utf-8-sig', 1, now()))
        return self.file_info(profile, file_id)

    def file_info(self, profile, file_id, base_date=None):
        row, index = self.file_index(profile, file_id)
        with self.db() as db:
            processed = db.execute('SELECT id,count,created FROM uploads WHERE profile=? AND file=? ORDER BY created DESC', (profile, file_id)).fetchone()
        return {'id': row['id'], 'name': row['name'], 'encoding': row['encoding'], 'stored': bool(row['stored']),
                'processed': dict(processed) if processed else None, **index.state(base_date)}

    def files(self, profile):
        self.profile(profile)
        with self.db() as db:
            ids = [r['id'] for r in db.execute('SELECT id FROM files WHERE profile=? ORDER BY opened DESC', (profile,))]
        result = []
        for file_id in ids:
            try:
                result.append(self.file_info(profile, file_id))
            except ValueError as error:
                row = self.file_row(profile, file_id)
                result.append({'id': file_id, 'name': row['name'], 'missing': True, 'error': str(error)})
        return result

    def close_file(self, profile, file_id):
        row = self.file_row(profile, file_id)
        with self.db() as db:
            db.execute('DELETE FROM files WHERE id=?', (file_id,))
        self.registry.drop(file_id)
        if row['stored']:
            Path(row['path']).unlink(missing_ok=True)
        return {'id': file_id}

    def file_query(self, profile, file_id, action, query):
        _, index = self.file_index(profile, file_id)
        base = query.get('base_date') or None
        if base:
            base = date.fromisoformat(base).isoformat()
        start, end = query.get('start') or None, query.get('end') or None
        if action == 'lines':
            return {'rows': index.read(query.get('from', 0), query.get('count', 200))}
        if action == 'pick':
            numbers = [int(n) for n in str(query.get('lines', '')).split(',') if n.strip().isdigit()]
            return {'rows': index.pick(numbers)}
        if action == 'search':
            severities = [v for v in str(query.get('severity', '')).split(',') if v]
            return index.search(str(query.get('q', ''))[:512], query.get('regex') == '1', severities, start, end, base)
        if action == 'range':
            first, last = index.line_range(start, end, base)
            return {'range': [first, last]}
        if action == 'overview':
            return index.overview(start, end, base)
        if action == 'flows':
            return index.flows(start, end, base, query.get('identity', ''))
        if action == 'state':
            return self.file_info(profile, file_id, base)
        raise ValueError('지원하지 않는 API입니다.')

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
        label = self.label_option(data.get('label'))
        rows = list(Preprocessor(mapping, config['offset'], config['base_date'], label).lines(text.splitlines()))
        answers = Counter(e['answer'] for e in rows if e['answer'])
        return {'mapping': mapping, 'base_date': config['base_date'], 'derived': sum(e['derived_time'] for e in rows), 'count': len(rows), 'errors': sum(bool(e['error']) for e in rows), 'undated': sum(not e['ts'] and not e['error'] for e in rows),
                'keys': summarize(rows), 'templates': len({e['template_id'] for e in rows}), 'answers': dict(answers), 'rows': rows[:60]}

    def label_option(self, value):
        value = value if isinstance(value, dict) else {}
        mode = value.get('mode', 'none')
        if mode not in ('none', 'field', 'level'):
            raise ValueError('정답 설정이 올바르지 않습니다.')
        field = str(value.get('field', ''))[:100]
        if mode == 'field' and not field:
            raise ValueError('정답이 들어 있는 키를 선택하세요.')
        return {'mode': mode, 'field': field}

    @contextmanager
    def local_file(self, data):
        path = Path(str(data.get('path', '')).strip().strip('"'))
        allowed = ('.log', '.out', '.txt', '.jsonl', '.ndjson', '.json')
        # Rotated logs keep their type before a date or counter: catalina.out.2026120623, app.log.1
        rotated = any(s.lower() in allowed for s in path.suffixes) and path.suffix.lower() not in ('.gz', '.zip', '.bz2')
        if not path.is_absolute() or not (path.suffix.lower() in allowed or rotated):
            raise ValueError('로그 파일의 전체 경로를 입력하세요. 예: C:\logs\catalina.out')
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
            decoder = codecs.getincrementaldecoder(config['encoding'])(errors='replace')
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
            with io.TextIOWrapper(io.BufferedReader(FilePrefix(file, size)), encoding=config['encoding'], errors='replace') as text:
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
                    with io.TextIOWrapper(io.BufferedReader(parsed), encoding=config['encoding'], errors='replace') as lines:
                        yield lines
                        if parsed.digest.hexdigest() != digest:
                            raise ValueError('읽는 동안 파일 내용이 바뀌었습니다. 다시 불러오세요.')

                return self.import_events(profile, data | {'name': data.get('name') or path.name}, effective_config,
                                          digest, open_lines, size=size, running_job=job)
        return self.job(profile, 'upload', task)

    def file_request(self, profile, data):
        """Fill path and first-line date for an opened file, so preprocessing matches the viewer."""
        row, index = self.file_index(profile, data.get('file'))
        config = dict(data.get('config') or {})
        config.setdefault('encoding', row['encoding'])
        if not config.get('base_date'):
            index.wait()
            config['base_date'] = index.default_base() if index.kind == 'clock' else None
        return data | {'path': row['path'], 'file': row['id'], 'name': row['name'], 'config': config}

    def preview_file(self, profile, data):
        return self.preview_local(profile, self.file_request(profile, data))

    def preprocess_file(self, profile, data):
        return self.import_local(profile, self.file_request(profile, data))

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
                label = self.label_option(data.get('label'))
                groups = {}
                with self.db() as db, open_lines() as lines:
                    db.execute('INSERT INTO uploads(id,profile,name,hash,source,role,created,count,errors,config,file) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                               (upload, profile, str(data.get('name', 'logs'))[:200], digest,
                                str(data.get('source', 'server-1'))[:100],
                                'evaluation' if data.get('role') == 'evaluation' else 'training',
                                now(), 0, 0, dump(config | {'label': label}), data.get('file')))
                    source = iter(lambda: lines.readline(1024 * 1024 + 1), '') if hasattr(lines, 'readline') else iter(lines)
                    head = [line for _, line in zip(range(400), source)]
                    header_style = detect_style(head)
                    from itertools import chain
                    processor = Preprocessor(config['mapping'], config['offset'], config['base_date'], label)
                    def records():
                        nonlocal count, errors
                        for event in processor.lines(chain(head, source), header_style):
                            count += 1
                            errors += bool(event['error'])
                            if count % 1024 == 0:
                                percent = min(49, start + (49 - start) * lines.buffer.tell() // size) if size and hasattr(lines, 'buffer') else start
                                self.report_progress(job, percent, "전처리 중", count)
                            event_id = uid()
                            if label['mode'] != 'none' and not event['error']:
                                key = (event['template'], event['level'], event['status'][:1])
                                group = groups.setdefault(key, {'id': event_id, 'event': event, 'answers': Counter()})
                                if label['mode'] == 'field' and event['answer']:
                                    group['answers'][event['answer']] += 1
                            yield (event_id, profile, upload, event['ts'], event['line'], event['template'], dump(event))
                    db.executemany('INSERT INTO events VALUES(?,?,?,?,?,?,?)', records())
                    if not count:
                        raise ValueError('비어 있는 파일입니다.')
                    labeled = 0
                    for group in groups.values():
                        # One answer per pattern: what training uses, without a row per event.
                        if label['mode'] == 'field':
                            answer = group['answers'].most_common(1)[0][0] if group['answers'] else None
                        else:
                            answer = rule(group['event'])[0]
                        if answer in LABELS:
                            db.execute('INSERT OR REPLACE INTO labels VALUES(?,?,?,?)', (group['id'], profile, answer, now()))
                            db.execute('INSERT INTO label_audit VALUES(?,?,?,?,?)', (uid(), group['id'], profile, answer, now()))
                            labeled += 1
                    db.execute('UPDATE uploads SET count=?, errors=? WHERE id=?', (count, errors, upload))
                    db.execute('UPDATE profiles SET config=? WHERE id=?', (dump({key: value for key, value in config.items() if key != 'base_date'}), profile))
                self.progress(job, 50)
                run = self.analyze(profile, self.profile(profile)['active_model'], job, reuse_predictions=True)
                return {'upload': upload, 'count': count, 'errors': errors, 'run': run, 'labeled': labeled if label['mode'] != 'none' else None,
                        'message': f'전처리 완료 · {count:,}건' + (f' · 정답 패턴 {labeled}개' if label['mode'] != 'none' else '')}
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

    ANNOTATED = """SELECT e.id, e.upload, e.body, u.name filename, u.source, u.role,
                l.label, p.severity, p.score, p.reason
                FROM events e JOIN uploads u ON e.upload=u.id
                LEFT JOIN labels l ON e.id=l.event
                LEFT JOIN predictions p ON p.event=e.id AND p.run=?"""

    def annotate(self, record):
        row = json.loads(record['body'])
        row.update({key: record[key] for key in ('id','upload','filename','source','role','label','severity','score','reason')})
        if row['severity'] is None:
            row['severity'], row['reason'] = rule(row)
        return row

    def iter_annotated(self, profile, where='', params=()):
        run = self.profile(profile)['active_run']
        with self.db() as db:
            records = db.execute(self.ANNOTATED + ' WHERE e.profile=? ' + where + ' ORDER BY e.ts,e.upload,e.line', (run, profile, *params))
            for record in records:
                yield self.annotate(record)

    def rows_by_ids(self, profile, ids):
        run = self.profile(profile)['active_run']
        rows = {}
        ids = list(ids)
        with self.db() as db:
            for i in range(0, len(ids), 500):
                part = ids[i:i + 500]
                for record in db.execute(self.ANNOTATED + f" WHERE e.profile=? AND e.id IN ({','.join('?' * len(part))})", (run, profile, *part)):
                    rows[record['id']] = self.annotate(record)
        return rows

    def events(self, profile, query):
        """Search processed events in SQLite; filters and counts run in the database."""
        run = self.profile(profile)['active_run']
        where, params = ['e.profile=?'], [profile]
        for key, op in (('start', '>='), ('end', '<')):
            if query.get(key):
                where.append(f'e.ts {op} ?'); params.append(utc_time(query[key], 0))
        raw = "json_extract(e.body,'$.raw')"
        if query.get('q'):
            needle = str(query['q']).lower()
            if not any(c in needle for c in '"\\') and needle.isascii():
                where.append('instr(lower(e.body), ?) > 0'); params.append(needle)  # cheap prefilter
            where.append(f'instr(lower({raw}), ?) > 0'); params.append(needle)
        if query.get('exclude'):
            where.append(f'instr(lower({raw}), ?) = 0'); params.append(str(query['exclude']).lower())
        if query.get('severity'):
            severities = [v for v in str(query['severity']).split(',') if v]
            where.append(f"COALESCE(p.severity,'unknown') IN ({','.join('?' * len(severities))})"); params += severities
        for key in ('level', 'status'):
            if query.get(key):
                where.append(f"json_extract(e.body,'$.{key}') = ?"); params.append(str(query[key]))
        if query.get('source'):
            where.append('u.source = ?'); params.append(query['source'])
        if query.get('upload'):
            where.append('e.upload = ?'); params.append(query['upload'])
        if query.get('path'):
            where.append("instr(lower(json_extract(e.body,'$.path')), ?) > 0"); params.append(str(query['path']).lower())
        if query.get('identity'):
            where.append("? IN (" + ','.join(f"json_extract(e.body,'$.{k}')" for k in ('user','session','trace','request','ip')) + ')'); params.append(query['identity'])
        if query.get('kv'):
            key, _, value = str(query['kv']).partition('=')
            if not re.fullmatch(r'[\w.\-]{1,100}', key.strip()):
                raise ValueError('키 조건은 key=value 형식으로 입력하세요.')
            where.append('json_extract(e.body, ?) = ?'); params += [f'$.fields."{key.strip()}"', value.strip()]
        if query.get('review'):
            where.append('l.label IS NOT NULL' if query['review'] == 'done' else 'l.label IS NULL')
        if query.get('template'):
            where.append('e.template = ?'); params.append(query['template'])
        # Only join what a filter needs: each join is one lookup per event on large profiles.
        joins = 'FROM events e' + (' JOIN uploads u ON e.upload=u.id' if query.get('source') else '')             + (' LEFT JOIN labels l ON e.id=l.event' if query.get('review') else '')             + ' LEFT JOIN predictions p ON p.event=e.id AND p.run=?'
        clause = ' WHERE ' + ' AND '.join(where)
        args = (run, *params)
        offset = max(0, int(query.get('offset', 0)))
        limit = min(200, max(1, int(query.get('limit', 60))))
        # Severity first: problems surface before routine logs when asked.
        order = "CASE COALESCE(p.severity,'unknown') WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 WHEN 'unknown' THEN 2 ELSE 3 END," if query.get('sort') == 'severity' else ''
        with self.db() as db:
            # One ordered pass gives both the counts and every page; paging through it afterwards is instant.
            key = (profile, self.stamp(db, profile, run), tuple(sorted((k, str(v)) for k, v in query.items() if k not in ('offset', 'limit'))))
            with self.cache_lock:
                cached = self.event_cache.get(key)
                if cached: self.event_cache.move_to_end(key)
            if not cached:
                ordered, counts = [], Counter()
                for event_id, severity in db.execute(f"SELECT e.id, COALESCE(p.severity,'unknown') {joins}{clause} ORDER BY {order} e.ts,e.upload,e.line", args):
                    ordered.append(event_id); counts[severity] += 1
                buckets = defaultdict(Counter)
                for t, severity, n in db.execute(f"SELECT substr(e.ts,1,16), COALESCE(p.severity,'unknown'), count(*) {joins}{clause} AND e.ts IS NOT NULL GROUP BY 1,2", args):
                    buckets[t][severity] = n
                sources = [r[0] for r in db.execute('SELECT DISTINCT source FROM uploads WHERE profile=? ORDER BY 1', (profile,))]
                cached = (ordered, dict(counts), [{'time': k, **v} for k, v in sorted(buckets.items())], sources)
                with self.cache_lock:
                    self.event_cache[key] = cached
                    while len(self.event_cache) > 3: self.event_cache.popitem(last=False)
        ordered, counts, buckets, sources = cached
        ids = ordered[offset:offset + limit]
        found = self.rows_by_ids(profile, ids)
        return {'total': len(ordered), 'rows': [found[i] for i in ids if i in found], 'counts': counts,
                'buckets': buckets, 'sources': sources, 'run': run}

    def label(self, profile, data):
        self.profile(profile)
        label = data.get('label')
        if label not in (*LABELS, None): raise ValueError('지원하지 않는 라벨입니다.')
        with self.db() as db:
            event = db.execute('SELECT * FROM events WHERE id=? AND profile=?', (data.get('event'), profile)).fetchone()
            if not event: raise ValueError('이 프로필의 로그가 아닙니다.')
            body = json.loads(event['body'])
            if body['error'] and label: raise ValueError('시간·형식 해석 실패 로그는 학습할 수 없습니다. 설정을 수정해 새 프로필에 업로드하세요.')
            if data.get('scope') == 'template':
                # Set-based so a pattern with 500k events is still one statement.
                scope = "FROM events WHERE profile=? AND template=? AND json_extract(body,'$.error') IS NULL"
                args = (profile, event['template'])
                updated = db.execute('SELECT count(*) ' + scope, args).fetchone()[0]
                db.execute(f'INSERT INTO label_audit SELECT lower(hex(randomblob(16))), id, profile, ?, ? {scope}', (label, now(), *args))
                if label:
                    db.execute(f'INSERT OR REPLACE INTO labels SELECT id, profile, ?, ? {scope}', (label, now(), *args))
                else:
                    db.execute(f'DELETE FROM labels WHERE event IN (SELECT id {scope})', args)
                return {'updated': updated}
            db.execute('INSERT INTO label_audit VALUES(?,?,?,?,?)', (uid(), event['id'], profile, label, now()))
            if label: db.execute('INSERT OR REPLACE INTO labels VALUES(?,?,?,?)', (event['id'], profile, label, now()))
            else: db.execute('DELETE FROM labels WHERE event=? AND profile=?', (event['id'], profile))
        return {'updated': 1}

    def train_job(self, profile):
        # Freeze reviewed examples when the request is made: one example per pattern, grouped in SQL.
        self.profile(profile)
        with self.db() as db:
            groups = db.execute("""SELECT u.role, e.template, json_extract(e.body,'$.level') level,
                  substr(COALESCE(json_extract(e.body,'$.status'),''),1,1) status,
                  GROUP_CONCAT(DISTINCT l.label) labels, MIN(e.id) id
                FROM labels l JOIN events e ON e.id=l.event JOIN uploads u ON u.id=e.upload
                WHERE l.profile=? AND json_extract(e.body,'$.error') IS NULL
                GROUP BY u.role, e.template, level, status""", (profile,)).fetchall()
        if any(',' in g['labels'] for g in groups if g['role'] != 'evaluation'):
            raise ValueError('같은 패턴에 상충하는 정답이 있습니다. 학습 센터에서 정정하세요.')
        rows = self.rows_by_ids(profile, [g['id'] for g in groups])
        examples, evaluation = [], []
        for g in groups:
            event = rows[g['id']] | {'label': g['labels'].split(',')[0]}
            (evaluation if g['role'] == 'evaluation' else examples).append(event)
        # Remove evaluation templates seen during training; never report training-set accuracy.
        train_templates = {e['template'] for e in examples}
        evaluation = [e for e in evaluation if e['template'] not in train_templates]
        snapshot = {'train': [self.slim(e) for e in examples], 'evaluation': [self.slim(e) for e in evaluation]}
        signature = hashlib.sha256(dump(sorted((e['template'], e['level'], e['status'], e['label']) for e in examples)).encode()).hexdigest()
        def task(job):
            self.report_progress(job, 20, '학습 중', len(examples))
            artifact = train([(e, e['label']) for e in examples]); self.progress(job, 50)
            self.report_progress(job, 55, '평가 중', len(evaluation))
            metrics = evaluate(artifact, [(e, e['label']) for e in evaluation])
            metrics['training_counts'] = dict(Counter(e['label'] for e in examples))
            self.report_progress(job, 70, '후처리 중', 0)
            metrics['post'] = self.postprocess(profile, artifact)
            self.report_progress(job, 95, '모델 저장 중', 0)
            with self.db() as db:
                previous = db.execute('SELECT id FROM models WHERE profile=? AND signature=?', (profile, signature)).fetchone()
                version = uid()
                db.execute('INSERT INTO models VALUES(?,?,?,?,?,?,?)', (version, profile, now(), dump(artifact), dump(metrics), dump(snapshot), signature))
            return {'model': version, 'samples': len(examples), 'repeated': bool(previous), 'message': '동일한 정답 데이터로 재학습했습니다. 반복만으로 성능이 개선되지는 않습니다.' if previous else '새 모델을 만들었습니다. 결과를 확인하고 적용하세요.'}
        return self.job(profile, 'training', task)

    @staticmethod
    def slim(event):
        return {k: event.get(k) for k in ('id', 'template', 'level', 'status', 'message', 'label', 'role')}

    def postprocess(self, profile, artifact):
        """Predict every distinct pattern once: expected severity mix and how much stays uncertain."""
        with self.db() as db:
            patterns = db.execute("""SELECT e.template, json_extract(e.body,'$.level') level,
                  COALESCE(json_extract(e.body,'$.status'),'') status, json_extract(e.body,'$.message') message, count(*) n
                FROM events e WHERE e.profile=? AND json_extract(e.body,'$.error') IS NULL
                GROUP BY e.template, level, substr(status,1,1) ORDER BY n DESC LIMIT 20000""", (profile,)).fetchall()
        events, patterns_by = Counter(), Counter()
        critical = []
        for p in patterns:
            severity, score, _ = predict(artifact, {'message': p['message'] or '', 'level': p['level'] or '', 'status': p['status'] or ''})
            events[severity] += p['n']; patterns_by[severity] += 1
            if severity == 'critical' and len(critical) < 10:
                critical.append({'template': p['template'][:300], 'count': p['n']})
        total = sum(events.values()) or 1
        return {'events': dict(events), 'patterns': dict(patterns_by), 'uncertain_ratio': round(events['unknown'] / total, 4), 'critical_patterns': critical}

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
            cache = {}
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
                        # Same pattern, level and status class -> same features -> same prediction.
                        key = (row['template'], row.get('level', ''), str(row.get('status', ''))[:1])
                        if key not in cache:
                            severity, score, reason = predict(artifact, row)
                            cache[key] = (severity, score, 'CPU 학습 모델 · ' + reason)
                        severity, score, reason = cache[key]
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

    @staticmethod
    def stamp(db, profile, run):
        # Changes whenever events, labels or the active run change, so cached query results can be reused safely.
        return (run,) + tuple(db.execute('SELECT (SELECT count(*) FROM events WHERE profile=?), count(*), MAX(updated) FROM labels WHERE profile=?', (profile, profile)).fetchone())

    def warm(self):
        # Prepare the default results list and patterns at startup so the first visit is not a long wait.
        for p in self.profiles():
            for task in (lambda: self.events(p['id'], {'sort': 'severity'}), lambda: self.patterns(p['id'])):
                try: task()
                except Exception: pass

    def patterns(self, profile):
        run = self.profile(profile)['active_run']
        with self.db() as db:
            # Grouping every event takes seconds on large profiles: reuse it until events, labels or the run change.
            stamp = self.stamp(db, profile, run)
            cached = self.pattern_cache.get(profile)
            if cached and cached[0] == stamp: return cached[1]
            groups = db.execute("""SELECT e.template, COALESCE(p.severity,'unknown') severity, count(*) count,
                  MIN(e.ts) first, MAX(e.ts) last, count(l.label) reviewed,
                  MIN(printf('%s|%s|%09d', COALESCE(e.ts,''), e.upload, e.line)) k, e.id rep
                FROM events e LEFT JOIN predictions p ON p.event=e.id AND p.run=? LEFT JOIN labels l ON l.event=e.id
                WHERE e.profile=? GROUP BY e.template, severity
                ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 WHEN 'unknown' THEN 2 ELSE 3 END, count DESC
                LIMIT 500""", (run, profile)).fetchall()
        rows = self.rows_by_ids(profile, [g['rep'] for g in groups])
        result = []
        for g in groups:
            event = rows.get(g['rep'])
            if event:
                result.append({'template': g['template'], 'severity': g['severity'], 'count': g['count'], 'first': g['first'], 'last': g['last'], 'event': event, 'reviewed': g['reviewed']})
        self.pattern_cache[profile] = (stamp, result)
        return result

    def flows(self, profile, identity):
        if identity not in ('user','session','trace','request','ip'): raise ValueError('식별 기준을 선택하세요.')
        with self.db() as db:
            total = db.execute('SELECT count(*) FROM events WHERE profile=?', (profile,)).fetchone()[0]
        rows = self.iter_annotated(profile, f"AND COALESCE(json_extract(e.body,'$.{identity}'),'') <> '' AND e.ts IS NOT NULL")
        groups = defaultdict(list); missing = 0; seen = 0
        for row in rows:
            seen += 1
            groups[row[identity]].append(row)
        missing = total - seen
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
