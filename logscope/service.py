import base64
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import uuid
from .parser import parse, suggest, DEFAULT_MAPPING, rule
from .model import train, predict, evaluate, LABELS

def uid(): return uuid.uuid4().hex
def now(): return datetime.now(timezone.utc).isoformat()
def dump(value): return json.dumps(value, ensure_ascii=False)

class Service:
    def __init__(self, directory):
        self.directory = Path(directory); self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / 'logscope.sqlite3'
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
        return {'mapping': {**DEFAULT_MAPPING, **mapping}, 'offset': offset, 'encoding': encoding, 'identity': config.get('identity', 'user')}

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
        config = self.validate_config(data['config'])
        mapping = suggest(text, config['mapping']) if data.get('suggest') else config['mapping']
        rows = parse(text, mapping, config.get('offset', 540))
        return {'mapping': mapping, 'count': len(rows), 'errors': sum(bool(e['error']) for e in rows), 'rows': rows[:8]}

    def job(self, profile, kind, task):
        self.profile(profile); job = uid()
        with self.db() as db: db.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?)', (job, profile, kind, 'queued', 0, None, None, now()))
        self.pool.submit(self.work, job, task)
        return {'job': job}

    def work(self, job, task):
        try:
            self.progress(job, 1)
            result = task(job)
            with self.db() as db: db.execute("UPDATE jobs SET status='succeeded',progress=100,result=? WHERE id=?", (dump(result), job))
        except Exception as error:
            with self.db() as db: db.execute("UPDATE jobs SET status='failed',error=? WHERE id=?", (str(error)[:1000], job))

    def progress(self, job, percent):
        with self.db() as db: db.execute("UPDATE jobs SET status='running',progress=? WHERE id=?", (percent, job))

    def upload(self, profile, data):
        self.profile(profile)
        content, text = self.decode(data)
        config = self.validate_config(data['config']); digest = hashlib.sha256(content).hexdigest()
        def task(job):
            with self.db() as db: duplicate = db.execute('SELECT id FROM uploads WHERE profile=? AND hash=?', (profile, digest)).fetchone()
            if duplicate: return {'duplicate': True, 'upload': duplicate['id'], 'message': '동일한 파일이 이미 있습니다. 중복 저장하지 않았습니다.'}
            rows = parse(text, config.get('mapping'), config.get('offset', 540))
            if not rows: raise ValueError('비어 있는 파일입니다.')
            upload = uid(); errors = sum(bool(e['error']) for e in rows)
            with self.db() as db:
                db.execute('INSERT INTO uploads VALUES(?,?,?,?,?,?,?,?,?,?)', (upload, profile, str(data.get('name', 'logs'))[:200], digest, str(data.get('source', 'server-1'))[:100], 'evaluation' if data.get('role') == 'evaluation' else 'training', now(), len(rows), errors, dump(config)))
                for i, event in enumerate(rows):
                    db.execute('INSERT INTO events VALUES(?,?,?,?,?,?,?)', (uid(), profile, upload, event['ts'], event['line'], event['template'], dump(event)))
            self.config(profile, config)
            self.progress(job, 50)
            p = self.profile(profile)
            run = self.analyze(profile, p['active_model'], job)
            return {'upload': upload, 'count': len(rows), 'errors': errors, 'run': run}
        return self.job(profile, 'upload', task)

    def data(self, profile):
        self.profile(profile)
        with self.db() as db:
            records = db.execute('''SELECT e.*,u.name filename,u.source,u.role,l.label FROM events e JOIN uploads u ON e.upload=u.id
              LEFT JOIN labels l ON e.id=l.event WHERE e.profile=? ORDER BY e.ts,e.upload,e.line''', (profile,)).fetchall()
            return [{**json.loads(row['body']), 'id': row['id'], 'upload': row['upload'], 'filename': row['filename'], 'source': row['source'], 'role': row['role'], 'label': row['label']} for row in records]

    def annotated(self, profile):
        rows = self.data(profile); p = self.profile(profile)
        with self.db() as db: predictions = {r['event']: dict(r) for r in db.execute('SELECT * FROM predictions WHERE run=?', (p['active_run'],))}
        for row in rows:
            pred = predictions.get(row['id'])
            if pred: row.update({k: pred[k] for k in ('severity', 'score', 'reason')})
            else:
                severity, reason = rule(row); row.update(severity=severity, reason=reason, score=None)
        return rows

    def events(self, profile, query):
        rows = self.annotated(profile)
        for key in ('start', 'end'):
            if query.get(key):
                from .parser import utc_time
                query[key] = utc_time(query[key], 0)
        def matches(e):
            return (not query.get('q') or query['q'].lower() in e['raw'].lower()) and (not query.get('exclude') or query['exclude'].lower() not in e['raw'].lower()) and (not query.get('severity') or e['severity'] == query['severity']) and (not query.get('level') or e['level'] == query['level']) and (not query.get('source') or e['source'] == query['source']) and (not query.get('path') or query['path'].lower() in e['path'].lower()) and (not query.get('identity') or any(query['identity'] == e[k] for k in ('user','session','trace','request','ip'))) and (not query.get('status') or e['status'] == query['status']) and (not query.get('review') or (bool(e['label']) if query['review'] == 'done' else not e['label'])) and (not query.get('start') or (e['ts'] and e['ts'] >= query['start'])) and (not query.get('end') or (e['ts'] and e['ts'] < query['end'])) and (not query.get('template') or e['template'] == query['template'])
        filtered = [r for r in rows if matches(r)]
        buckets = defaultdict(Counter)
        for row in filtered:
            if row['ts']: buckets[row['ts'][:16]][row['severity']] += 1
        counts = Counter(r['severity'] for r in filtered)
        offset = max(0, int(query.get('offset', 0))); limit = min(200, max(1, int(query.get('limit', 60))))
        return {'total': len(filtered), 'rows': filtered[offset:offset + limit], 'counts': dict(counts), 'buckets': [{'time': k, **v} for k, v in sorted(buckets.items())], 'sources': sorted(set(r['source'] for r in rows)), 'run': self.profile(profile)['active_run']}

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

    def analyze(self, profile, model, job=None):
        p = self.profile(profile); artifact = None
        with self.db() as db:
            if model:
                m = db.execute('SELECT artifact FROM models WHERE profile=? AND id=?', (profile, model)).fetchone()
                if not m: raise ValueError('이 프로필의 모델이 아닙니다.')
                artifact = json.loads(m['artifact'])
        rows = self.data(profile); run = uid(); output = []
        for row in rows:
            if artifact and not row['error']:
                severity, score, reason = predict(artifact, row)
                reason = 'CPU 학습 모델 · ' + reason
            else: severity, reason = rule(row); score = None
            output.append((run, row['id'], severity, score, reason))
        # Atomic activation: existing result remains visible until all predictions are stored.
        with self.db() as db:
            db.execute('INSERT INTO runs VALUES(?,?,?,?,?)', (run, profile, model, now(), len(rows)))
            db.executemany('INSERT INTO predictions VALUES(?,?,?,?,?)', output)
            db.execute('UPDATE profiles SET active_model=?,active_run=? WHERE id=?', (model, run, profile))
        return run

    def activate(self, profile, model):
        return self.job(profile, 'analysis', lambda job: {'run': self.analyze(profile, model, job)})

    def overview(self, profile):
        self.profile(profile)
        with self.db() as db:
            models = [{k: row[k] for k in ('id','created','signature')} | {'metrics': json.loads(row['metrics'])} for row in db.execute('SELECT * FROM models WHERE profile=? ORDER BY created DESC', (profile,))]
            uploads = [dict(r) for r in db.execute('SELECT * FROM uploads WHERE profile=? ORDER BY created DESC', (profile,))]
            jobs = [dict(r) for r in db.execute('SELECT * FROM jobs WHERE profile=? ORDER BY created DESC LIMIT 15', (profile,))]
            runs = [dict(r) for r in db.execute('SELECT * FROM runs WHERE profile=? ORDER BY created DESC LIMIT 20', (profile,))]
        return {'models': models, 'uploads': uploads, 'jobs': jobs, 'runs': runs}

    def patterns(self, profile):
        groups = {}
        for e in self.annotated(profile):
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
        rows = self.annotated(profile)
        index = next((i for i,e in enumerate(rows) if e['id']==event), None)
        if index is None: raise ValueError('이 프로필의 로그가 아닙니다.')
        target = rows[index]
        same = sorted((e for e in rows if e['upload']==target['upload']), key=lambda e:e['line'])
        index = next(i for i,e in enumerate(same) if e['id']==event)
        return same[max(0,index-3):index+4]
