"""Run with Python 3.10+: python server.py. No third-party dependencies."""
import argparse
import threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
import json
import mimetypes
from pathlib import Path
from urllib.parse import urlparse, parse_qs
from logscope.service import Service

ROOT = Path(__file__).resolve().parent

def handler(service):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            # Do not print query contents, which may contain user identifiers.
            pass

        def send_json(self, value, status=200):
            body = json.dumps(value, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers(); self.wfile.write(body)

        def do_GET(self):
            self.dispatch('GET')

        def do_POST(self):
            # Local tool: reject cross-site state changes and DNS-rebinding hostnames.
            origin = self.headers.get('Origin')
            host = self.headers.get('Host', '')
            if host.split(':')[0] not in ('localhost', '127.0.0.1') or (origin and urlparse(origin).netloc != host):
                return self.send_json({'error': '다른 출처의 요청은 허용하지 않습니다.'}, 403)
            self.dispatch('POST')

        def dispatch(self, method):
            try:
                parsed = urlparse(self.path)
                if not parsed.path.startswith('/api/'):
                    if method != 'GET': return self.send_json({'error': 'Not found'}, 404)
                    path = (ROOT / 'public' / (parsed.path.lstrip('/') or 'index.html')).resolve()
                    if not path.is_relative_to(ROOT / 'public') or not path.is_file():
                        return self.send_json({'error': 'Not found'}, 404)
                    body = path.read_bytes()
                    self.send_response(200)
                    content_type = {'.js':'text/javascript','.css':'text/css','.html':'text/html'}.get(path.suffix, mimetypes.guess_type(path.name)[0] or 'application/octet-stream')
                    self.send_header('Content-Type', content_type + '; charset=utf-8')
                    self.send_header('Content-Length', str(len(body)))
                    self.send_header('X-Content-Type-Options', 'nosniff')
                    self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
                    self.end_headers(); self.wfile.write(body); return
                parts = parsed.path.strip('/').split('/')
                if method == 'POST' and len(parts) == 4 and parts[:2] == ['api', 'profiles'] and parts[3] in ('upload-stream', 'open-stream'):
                    length = int(self.headers.get('Content-Length', 0))
                    if not 0 < length <= 2 * 1024**3:
                        return self.send_json({'error': '파일 크기는 1바이트에서 2GiB까지 지원합니다.'}, 413)
                    if self.headers.get('Content-Type') != 'application/octet-stream':
                        return self.send_json({'error': '바이너리 파일이 필요합니다.'}, 415)
                    metadata = json.loads(self.headers.get('X-Upload-Metadata', '{}'))
                    target = service.upload_stream if parts[3] == 'upload-stream' else service.open_stream
                    return self.send_json(target(parts[2], metadata, self.rfile, length))
                body = {}
                if method == 'POST':
                    size = int(self.headers.get('Content-Length', 0))
                    if size > 29 * 1024 * 1024: return self.send_json({'error':'파일이 너무 큽니다. 최대 20MB입니다.'}, 413)
                    if not self.headers.get('Content-Type', '').startswith('application/json'): return self.send_json({'error':'JSON 요청이 필요합니다.'}, 415)
                    body = json.loads(self.rfile.read(size))
                    if not isinstance(body, dict): raise ValueError('잘못된 요청입니다.')
                query = {k:v[0] for k,v in parse_qs(parsed.query).items()}
                parts = parsed.path.strip('/').split('/')
                if parts == ['api','health']: result = {'ok': True, 'app': 'LOGSCOPE'}
                elif parts == ['api','profiles']:
                    result = service.profiles() if method == 'GET' else service.create_profile(body)
                elif len(parts) >= 3 and parts[1] == 'profiles':
                    profile = parts[2]
                    service.profile(profile)
                    action = parts[3] if len(parts)>3 else ''
                    if method == 'GET':
                        if action == 'events': result = service.events(profile, query)
                        elif action == 'files': result = service.files(profile)
                        elif action == 'file' and len(parts) == 6: result = service.file_query(profile, parts[4], parts[5], query)
                        elif action == 'overview': result = service.overview(profile)
                        elif action == 'patterns': result = service.patterns(profile)
                        elif action == 'flows': result = service.flows(profile, query.get('identity','user'))
                        elif action == 'context': result = service.context(profile, query.get('event'))
                        elif action == 'history':
                            run = query.get('run')
                            with service.db() as db:
                                result = [dict(r) for r in db.execute('SELECT p.*,e.body FROM predictions p JOIN events e ON p.event=e.id JOIN runs r ON r.id=p.run WHERE r.profile=? AND p.run=? LIMIT 200', (profile,run))]
                        else: raise ValueError('지원하지 않는 API입니다.')
                    else:
                        if action == 'delete': result = service.delete_profile(profile)
                        elif action == 'preview-local': result = service.preview_local(profile,body)
                        elif action == 'open': result = service.open_file(profile,body)
                        elif action == 'close-file': result = service.close_file(profile,body.get('file'))
                        elif action == 'preview-file': result = service.preview_file(profile,body)
                        elif action == 'preprocess-file': result = service.preprocess_file(profile,body)
                        elif action == 'search-local': result = service.search_local(profile,body)
                        elif action == 'import-local': result = service.import_local(profile,body)
                        elif action == 'preview': result = service.preview(profile,body)
                        elif action == 'upload': result = service.upload(profile,body)
                        elif action == 'config': result = service.config(profile,body)
                        elif action == 'label': result = service.label(profile,body)
                        elif action == 'train': result = service.train_job(profile)
                        elif action == 'activate': result = service.activate(profile,body.get('model'))
                        else: raise ValueError('지원하지 않는 API입니다.')
                else: return self.send_json({'error':'Not found'},404)
                self.send_json(result)
            except (ValueError, TypeError, KeyError, UnicodeError) as error:
                self.send_json({'error':str(error)},400)
            except Exception:
                self.send_json({'error':'서버 처리 중 오류가 발생했습니다. 입력과 실행 환경을 확인하세요.'},500)
    return Handler

if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--port', type=int, default=3000)
    cli.add_argument('--data', default=str(ROOT / 'data'))
    args = cli.parse_args()
    service = Service(args.data)
    threading.Thread(target=service.warm, daemon=True).start()
    server = ThreadingHTTPServer(('127.0.0.1',args.port),handler(service))
    print(f'LOGSCOPE ready: http://127.0.0.1:{args.port}',flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally:
        server.server_close(); service.pool.shutdown(wait=True)
