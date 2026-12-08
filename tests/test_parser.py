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
        self.assertIsNone(rows[1]['error'])
        self.assertIsNone(rows[1]['ts'])
        self.assertEqual(rule(rows[1])[0],'unknown')

    def test_clock_only_text_and_json_keep_original_clock_without_date(self):
        rows = parse('DEBUG previous\n  23:53:01:097 DEBUG Creating a new SqlSession\n{"timestamp":"00:01:02,123","level":"WARN","message":"next"}')
        self.assertEqual(len(rows), 3)
        self.assertEqual([row['clock'] for row in rows], [None, '23:53:01.097', '00:01:02.123'])
        self.assertTrue(all(row['ts'] is None and row['error'] is None for row in rows))
        self.assertEqual(rule(rows[1])[0], 'normal')
        self.assertTrue(parse('{"timestamp":"invalid","message":"bad"}')[0]['error'])

    def test_clock_only_derives_searchable_time_and_rolls_over_midnight(self):
        rows = parse('23:53:01:097 DEBUG session\n00:01:00 INFO next\nNo time', base_date='2026-12-08')
        self.assertEqual([row['ts'] for row in rows], [
            '2026-12-08T14:53:01.097Z', '2026-12-08T15:01:00.000Z', None,
        ])
        self.assertEqual([row['derived_time'] for row in rows], [True, True, False])

    def test_explicit_timezone_and_offset(self):
        event=parse('{"timestamp":"2026-12-08T09:00:00+09:00","message":"ok"}',offset=0)[0]
        self.assertEqual(event['ts'],'2026-12-08T00:00:00.000Z')
        self.assertEqual(template('Request 123 userId=abc'),'Request <n> userId=<id>')

    def test_field_suggestions_and_limits(self):
        self.assertEqual(suggest('{"time":"x","user_id":5}')['user'],'user_id')
        with self.assertRaises(ValueError): parse('a\nb',limit=1)
        self.assertNotIn('abcd',redact('authorization=Bearer abcd'))

if __name__=='__main__': unittest.main()
