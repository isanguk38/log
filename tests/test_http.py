"""Exercise real route dispatch without requiring sandbox network permissions."""
from email.message import Message
from io import BytesIO
import json
import tempfile
import unittest
from server import handler
from logscope.service import Service

class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.service=Service(self.tmp.name)
        base=handler(self.service)
        class Request(base):
            def send_json(self,value,status=200):self.result=value;self.status=status
            def send_response(self,status):self.status=status
            def send_header(self,*args):pass
            def end_headers(self):pass
        self.request_class=Request

    def tearDown(self):
        self.service.pool.shutdown(wait=True);self.tmp.cleanup()

    def request(self,method,path,data=None,origin=None):
        req=self.request_class.__new__(self.request_class)
        req.path=path;req.headers=Message();req.headers['Host']='127.0.0.1:3000'
        raw=json.dumps(data or {}).encode();req.headers['Content-Length']=str(len(raw));req.headers['Content-Type']='application/json'
        if origin:req.headers['Origin']=origin
        req.rfile=BytesIO(raw);req.wfile=BytesIO()
        req.do_GET() if method=='GET' else req.do_POST()
        return req

    def test_health_static_and_profile_routes(self):
        self.assertTrue(self.request('GET','/api/health').result['ok'])
        static=self.request('GET','/')
        self.assertEqual(static.status,200);self.assertIn(b'LOGSCOPE',static.wfile.getvalue())
        result=self.request('POST','/api/profiles',{'name':'Store'})
        self.assertEqual(result.status,200)
        profiles=self.request('GET','/api/profiles').result
        self.assertEqual(profiles[0]['id'],result.result['id'])
        self.assertEqual(self.request('GET','/api/profiles/missing/events').status,400)

    def test_path_traversal_and_cross_origin_posts_rejected(self):
        self.assertEqual(self.request('GET','/../server.py').status,404)
        self.assertEqual(self.request('POST','/api/profiles',{'name':'bad'},'https://unrelated.example').status,403)
        self.assertEqual(self.request('GET','/api/profiles').result,[])

if __name__=='__main__':unittest.main()
