from pathlib import Path
import tempfile
import unittest

from logscope.preprocess import Preprocessor, detect_style
from logscope.viewer import FileIndex, STEP

LINES = [
    "23:59:58:10 DEBUG - DispatcherServlet with name 'action' processing GET request for [/commerce/login.do]",
    "bloginId: kim01",
    "23:59:59:89 WARN - Request method 'POST' not supported",
    "00:00:01:5 DEBUG - DispatcherServlet with name 'action' processing GET request for [/commerce/main.do]",
    "bloginId: kim01",
    "00:00:02:100 ERROR - Exception class: java.lang.Exception",
    "java.lang.NullPointerException: boom",
    "\tat kr.Service.run(Service.java:1)",
    "00:00:03:1 DEBUG - Returning handler method [public X kr.C.m(H) throws java.sql.SQLException]",
]


class ViewerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / 'catalina.out.20261207'
        # Pad past one index block so the time index has more than one entry.
        filler = [f"00:00:03:{i % 999} DEBUG - filler {i}" for i in range(STEP * 2)]
        self.path.write_text('\n'.join(LINES + filler) + '\n', encoding='utf-8')
        self.index = FileIndex(self.path)
        self.index.wait()

    def tearDown(self):
        self.tmp.cleanup()

    def test_reads_lines_and_crosses_midnight(self):
        state = self.index.state()
        self.assertEqual(state['lines'], len(LINES) + STEP * 2)
        self.assertEqual(state['base_date'], '2026-12-07')       # from the file name
        self.assertEqual(state['first'], '2026-12-07T23:59:58.010')  # ":10" means 10 ms
        self.assertEqual(self.index.read(2, 1)[0]['severity'], 'warning')
        first, last = self.index.line_range('2026-12-08T00:00:00', '2026-12-08T00:00:03')
        self.assertEqual((first, last), (3, 8))

    def test_severity_rules_and_search(self):
        summary = self.index.overview()
        self.assertEqual(summary['counts'], {'warning': 1, 'critical': 2})
        self.assertEqual(summary['groups'][0]['severity'], 'critical')
        # "throws SQLException" in a method signature is not a problem.
        self.assertEqual(self.index.search(severities=['critical'])['hits'], [5, 6])
        self.assertEqual(self.index.search('MAIN.DO')['hits'], [3])
        self.assertEqual(self.index.search('filler', start='2026-12-08T00:00:03')['total'], STEP * 2)

    def test_flows_link_requests_to_identifiers(self):
        flows = self.index.flows()
        self.assertEqual(flows['requests'], 2)
        self.assertEqual(flows['identity'], 'bloginId')
        self.assertEqual(flows['transitions'][0], {'from': 'GET /commerce/login.do', 'to': 'GET /commerce/main.do', 'count': 1})
        self.assertEqual(flows['flows'][0]['steps'][1]['severity'], 'critical')


class PreprocessTests(unittest.TestCase):
    def test_generates_and_maps_keys(self):
        self.assertTrue(detect_style(LINES))
        rows = list(Preprocessor(base_date='2026-12-07').lines(LINES))
        request = rows[0]
        self.assertEqual(request['fields']['http.path'], '/commerce/login.do')
        self.assertEqual(request['origins']['http.path'], 'generated')
        self.assertEqual(request['fields']['bloginId'], 'kim01')       # continuation line joined
        self.assertEqual(request['origins']['bloginId'], 'original')
        self.assertEqual(request['path'], '/commerce/login.do')
        error = rows[3]
        self.assertEqual(error['level'], 'ERROR')
        self.assertEqual(error['fields']['exception.class'], 'java.lang.Exception')
        self.assertEqual(rows[2]['ts'][:10], '2026-12-07')            # 00:00:01 rolled to the next day in UTC
        self.assertEqual(rows[0]['clock'], '23:59:58.010')

    def test_answers_from_a_field(self):
        rows = list(Preprocessor(label={'mode': 'field', 'field': 'verdict'}).lines(
            ['{"timestamp":"2026-12-08T00:00:00Z","message":"x","verdict":"심각"}']))
        self.assertEqual(rows[0]['answer'], 'critical')


if __name__ == '__main__':
    unittest.main()
