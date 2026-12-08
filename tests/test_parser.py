import unittest
import json
from logscope.parser import parse, suggest, template, redact, rule

class ParserTests(unittest.TestCase):
    def test_json_nested_mapping_timezone_and_secret_redaction(self):
        raw=json.dumps({'timestamp':'2026-12-08 09:00:00','level':'INFO','message':'ok','account':{'id':'42'},'token':'private'})
        event=parse(raw,{'time':'timestamp','message':'message','level':'level','user':'account.id'})[0]
        self.assertEqual(event['ts'],'2026-12-08T00:00:00.000Z')
        self.assertEqual(event['user'],'42')
        self.assertNotIn('private',event['raw'])

    def test_multiline_error_and_failed_lines_preserved(self):
        rows=parse('2026-12-08 09:10:00 ERROR userId=42 POST /api/orders status=500 Failed\n    at Service.run(x:2)\nnot a timestamp\n2026-12-08 09:11:00 INFO done')
        self.assertEqual(len(rows),3)
        self.assertIn('at Service',rows[0]['raw'])
        self.assertEqual(rows[0]['user'],'42')
        self.assertEqual(rows[0]['path'],'/api/orders')
        self.assertEqual(rule(rows[0])[0],'critical')
        self.assertTrue(rows[1]['error'])
        self.assertEqual(rule(rows[1])[0],'unknown')

    def test_explicit_timezone_and_offset(self):
        event=parse('{"timestamp":"2026-12-08T09:00:00+09:00","message":"ok"}',offset=0)[0]
        self.assertEqual(event['ts'],'2026-12-08T00:00:00.000Z')
        self.assertEqual(template('Request 123 userId=abc'),'Request <n> userId=<id>')

    def test_field_suggestions_and_limits(self):
        self.assertEqual(suggest('{"time":"x","user_id":5}')['user'],'user_id')
        with self.assertRaises(ValueError): parse('a\nb',limit=1)
        self.assertNotIn('abcd',redact('authorization=Bearer abcd'))

if __name__=='__main__': unittest.main()
