import base64
import json
from pathlib import Path
import tempfile
import time
import unittest
from logscope.service import Service
from logscope.parser import DEFAULT_MAPPING

class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.service=Service(self.tmp.name)
        self.profile=self.service.create_profile({'name':'Store'})['id']
        self.other=self.service.create_profile({'name':'Admin'})['id']

    def tearDown(self):
        self.service.pool.shutdown(wait=True);self.tmp.cleanup()

    def wait(self,result,failed=False):
        for _ in range(200):
            job=next(j for j in self.service.overview(self.profile)['jobs'] if j['id']==result['job'])
            if job['status'] in ('failed','succeeded'):
                if failed:self.assertEqual(job['status'],'failed');return job
                self.assertEqual(job['status'],'succeeded',job['error']);return json.loads(job['result'])
            time.sleep(.01)
        self.fail('Job timed out')

    def upload(self,text,name='test.jsonl',role='training'):
        return self.wait(self.service.upload(self.profile,{'content':base64.b64encode(text.encode()).decode(),'name':name,'source':'api-1','role':role,'config':{'mapping':DEFAULT_MAPPING,'offset':540,'encoding':'utf-8-sig'}}))

    def demo(self):
        sample=json.loads((Path(__file__).parents[1]/'public'/'demo.json').read_text(encoding='utf-8'))
        self.upload('\n'.join(json.dumps(e) for e in sample['events']))
        lookup={e['message']:e['label'] for e in sample['examples']}
        for p in self.service.patterns(self.profile):self.service.label(self.profile,{'event':p['event']['id'],'label':lookup[p['event']['message']],'scope':'template'})

    def test_upload_isolation_duplicate_search_context_and_flows(self):
        raw='\n'.join(json.dumps({'timestamp':f'2026-12-08T09:0{i}:00+09:00','level':'INFO','message':'Catalog loaded','userId':'42','path':'/products','method':'GET','status':200}) for i in range(3))
        self.upload(raw)
        self.assertTrue(self.upload(raw)['duplicate'])
        self.assertEqual(self.service.events(self.other,{})['total'],0)
        rows=self.service.events(self.profile,{'start':'2026-12-08T00:01:00Z','end':'2026-12-08T00:02:00Z'})
        self.assertEqual(rows['total'],1)
        self.assertEqual(self.service.events(self.profile,{'q':'absent'})['total'],0)
        self.assertEqual(self.service.events(self.profile,{'identity':'42'})['total'],3)
        event=rows['rows'][0]
        self.assertEqual(len(self.service.context(self.profile,event['id'])),3)
        with self.assertRaises(ValueError):self.service.label(self.other,{'event':event['id'],'label':'critical'})
        flows=self.service.flows(self.profile,'user')
        self.assertEqual(flows['groups'][0]['count'],3)
        self.assertEqual(flows['transitions'][0]['count'],2)

    def test_training_activation_retraining_rollback_and_history(self):
        self.demo()
        first=self.wait(self.service.train_job(self.profile))
        self.assertEqual(first['samples'],12)
        self.assertIsNone(self.service.profile(self.profile)['active_model'])
        model=first['model']
        self.wait(self.service.activate(self.profile,model))
        old_run=self.service.profile(self.profile)['active_run']
        self.assertEqual(self.service.profile(self.profile)['active_model'],model)
        second=self.wait(self.service.train_job(self.profile))
        self.assertTrue(second['repeated'])
        self.wait(self.service.activate(self.profile,second['model']))
        self.wait(self.service.activate(self.profile,model))
        self.assertEqual(self.service.profile(self.profile)['active_model'],model)
        with self.service.db() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM predictions WHERE run=?',(old_run,)).fetchone()[0],180)
        self.assertEqual(len(self.service.overview(self.other)['models']),0)
        self.wait(self.service.activate(self.profile,'nonexistent'),failed=True)
        self.assertEqual(self.service.profile(self.profile)['active_model'],model)

    def test_no_training_on_predictions_or_evaluation_data(self):
        self.upload('{"timestamp":"2026-12-08T00:00:00Z","level":"ERROR","message":"failed"}')
        self.wait(self.service.train_job(self.profile),failed=True)
        self.assertEqual(self.service.profiles()[0]['label_count'],0)

    def test_missing_time_searchable_and_reviewable(self):
        self.upload('{"message":"unknown record","password":"private"}')
        e=self.service.events(self.profile,{})['rows'][0]
        self.assertNotIn('private',e['raw'])
        self.assertEqual(e['severity'],'unknown')
        self.assertIsNone(e['ts'])
        self.assertIsNone(e['error'])
        self.assertEqual(self.service.events(self.profile, {'start':'2026-12-08T00:00:00Z'})['total'], 0)
        self.service.label(self.profile, {'event':e['id'],'label':'normal'})
        self.assertEqual(self.service.events(self.profile, {})['rows'][0]['label'], 'normal')

    def test_evaluation_upload_is_excluded_from_training(self):
        self.demo()
        events=[]
        for i,(label,message,level,status) in enumerate([
            ('normal','Periodic housekeeping completed','INFO',200),
            ('warning','External provider throttled request','WARN',429),
            ('critical','Primary database unreachable','ERROR',503),
        ]):
            events.append({'timestamp':f'2026-12-09T00:0{i}:00Z','message':message,'level':level,'status':status,'expected':label})
        self.upload('\n'.join(json.dumps(e) for e in events),name='evaluation.jsonl',role='evaluation')
        for event in self.service.data(self.profile):
            if event['role']=='evaluation':
                label=next(e['expected'] for e in events if e['message']==event['message'])
                self.service.label(self.profile,{'event':event['id'],'label':label})
        result=self.wait(self.service.train_job(self.profile))
        self.assertEqual(result['samples'],12)
        self.assertEqual(self.service.overview(self.profile)['models'][0]['metrics']['samples'],3)

    def test_delete_removes_profile_models_and_runs_without_touching_other_profiles(self):
        self.demo()
        model = self.wait(self.service.train_job(self.profile))['model']
        self.wait(self.service.activate(self.profile, model))
        self.service.delete_profile(self.profile)
        self.assertEqual([p['id'] for p in self.service.profiles()], [self.other])
        with self.service.db() as db:
            for table in ('uploads', 'events', 'models', 'runs', 'predictions', 'labels', 'label_audit', 'jobs'):
                self.assertEqual(db.execute(f'SELECT count(*) FROM {table}').fetchone()[0], 0)

    def test_local_file_preview_import_and_duplicate(self):
        path = Path(self.tmp.name) / 'sample.out'
        path.write_text('23:53:01:097 DEBUG local file example\n', encoding='utf-8')
        metadata = {'path': str(path), 'config': {'encoding': 'utf-8-sig'}}
        preview = self.service.preview_local(self.profile, metadata)
        self.assertEqual(preview['rows'][0]['clock'], '23:53:01.097')
        self.assertEqual(self.service.search_local(self.profile, metadata | {'query': 'LOCAL FILE'})['rows'][0]['line'], 1)
        self.assertEqual(self.service.events(self.profile, {})['total'], 0)
        self.assertEqual(self.wait(self.service.import_local(self.profile, metadata))['count'], 1)
        self.assertTrue(self.wait(self.service.import_local(self.profile, metadata))['duplicate'])
        self.assertEqual(self.service.events(self.profile, {'q': 'local file'})['total'], 1)
        self.assertEqual(self.service.events(self.profile, {'start': preview['rows'][0]['ts']})['total'], 1)

    def test_user_gap_split_and_request_not_user(self):
        raw='\n'.join(json.dumps({'timestamp':t,'message':'ok','level':'INFO','userId':'42','requestId':r,'path':'/api/check'}) for t,r in [('2026-12-08T00:00:00Z','a'),('2026-12-08T00:31:00Z','b')])
        self.upload(raw)
        self.assertEqual(self.service.flows(self.profile,'user')['total_groups'],2)
        self.assertEqual(self.service.flows(self.profile,'request')['total_groups'],2)

if __name__=='__main__':unittest.main()
