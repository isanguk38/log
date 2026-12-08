"""Generate deterministic fictional API logs and separately reviewed demo labels."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

examples = [
    ('normal','INFO','User authenticated successfully','POST','/api/login',200),
    ('normal','INFO','Product catalog loaded successfully','GET','/api/products',200),
    ('normal','INFO','Shopping cart updated successfully','POST','/api/cart',200),
    ('normal','INFO','Order payment completed successfully','POST','/api/payments',200),
    ('warning','WARN','Session token expired; login required','GET','/api/account',401),
    ('warning','WARN','Request rate limit exceeded; retry later','GET','/api/products',429),
    ('warning','WARN','Inventory below requested quantity','POST','/api/cart',409),
    ('warning','WARN','Slow upstream response detected','GET','/api/search',200),
    ('critical','ERROR','Database connection refused; order creation failed','POST','/api/orders',500),
    ('critical','ERROR','Payment gateway unavailable; transaction aborted','POST','/api/payments',503),
    ('critical','FATAL','Database disk capacity exhausted; write rejected','POST','/api/orders',500),
    ('critical','ERROR','Upstream timeout; checkout failed','POST','/api/checkout',504),
]
events=[]
start=datetime(2026,12,8,9,0,tzinfo=timezone(timedelta(hours=9)))
for i in range(180):
    user=i//6
    # Common login/catalog/cart/order path interspersed with failure sessions.
    index=([0,1,2,3,1,3] if user%3==0 else [0,1,4,0,8,11] if user%3==1 else [0,5,6,7,9,10])[i%6]
    label,level,message,method,path,status=examples[index]
    events.append({'timestamp':(start+timedelta(seconds=i*15)).isoformat(),'level':level,'message':message,'userId':f'U{user:03}', 'sessionId':f'S{user:03}', 'requestId':f'R{i:04}', 'ip':f'192.0.2.{user+1}', 'method':method,'path':path,'status':status,'durationMs':3000 if index==7 else 20+i%190})
root=Path(__file__).resolve().parents[1]
(root/'public'/'demo.json').write_text(json.dumps({'events':events,'examples':[{'message':e[2],'label':e[0]} for e in examples]},ensure_ascii=False,indent=2),encoding='utf-8')
(root/'samples').mkdir(exist_ok=True)
(root/'samples'/'store-demo.jsonl').write_text('\n'.join(json.dumps(e,ensure_ascii=False) for e in events),encoding='utf-8')
(root/'samples'/'api-text.log').write_text('''2026-12-08 09:10:00 INFO userId=42 sessionId=S1 GET /api/products status=200 Catalog loaded
2026-12-08 09:10:05 ERROR userId=42 sessionId=S1 POST /api/orders status=500 Database connection failed
    at OrderService.create(OrderService.java:42)
    at OrderController.post(OrderController.java:18)
2026-12-08 09:10:12 WARN userId=42 sessionId=S1 POST /api/orders status=409 Retry detected
2026-12-08 09:10:18 INFO userId=42 sessionId=S1 POST /api/orders status=201 Order created
''',encoding='utf-8')
print('Demo generated: 180 events, 12 reviewed patterns')
