"""Pure isolated HTTP-level consent transition, not production BRDG state."""
import base64, json, pathlib, tempfile, threading, urllib.request
from http.server import ThreadingHTTPServer
from service import Enrollment, handler

KEY='ssh-ed25519 '+base64.b64encode(b'\0\0\0\x0bssh-ed25519\0\0\0\x20'+bytes(range(32))).decode()
with tempfile.TemporaryDirectory(prefix='hermes-mode-change-') as tmp:
    root=pathlib.Path(tmp)
    broker=Enrollment(root/'isolated.sqlite')
    auth=root/'authorized_keys';auth.write_text('')
    web=ThreadingHTTPServer(('127.0.0.1',0),handler(broker,auth))
    thread=threading.Thread(target=web.serve_forever,daemon=True);thread.start()
    endpoint=f'http://127.0.0.1:{web.server_port}'
    def post(path,payload):
        req=urllib.request.Request(endpoint+path,json.dumps(payload).encode('utf-8'),headers={'Content-Type':'application/json'})
        with urllib.request.urlopen(req,timeout=4) as res:return res.status,json.load(res)
    try:
        body=dict(device='CUSTOMER-PC',public_key=KEY,computer_name='CUSTOMER-PC',
                  local_ipv4='192.168.11.20',windows_user='TestUser',windows_domain='CustomerDomain',
                  requested_mode='support',requested_lease_seconds=300)
        status,original=post('/v1/enroll',body)
        assert status==202 and broker.poll(original['ticket'])=={'status':'pending','code':original['code']}
        assert broker.preflight(original['code'],listeners=set())['requested_mode']=='support'
        # The client must CANCEL old pending consent, never silently enlarge scope.
        status,revoked=post('/v1/enroll/revoke',{'ticket':original['ticket']})
        assert status==200 and revoked['status']=='revoked'
        assert broker.poll(original['ticket'])['status']=='revoked'
        new=dict(body,requested_mode='resident',requested_lease_seconds=0)
        status,request=post('/v1/enroll',new)
        assert status==202 and request['ticket']!=original['ticket']
        preview=broker.preflight(request['code'],listeners=set())
        assert preview['status']=='ready'
        assert preview['device']=='CUSTOMER-PC' and preview['requested_mode']=='resident'
        assert preview['requested_lease_seconds']==0
        assert (preview['computer_name'],preview['local_ipv4'],preview['windows_user'],preview['windows_domain'])==('CUSTOMER-PC','192.168.11.20','TestUser','CustomerDomain')
        assert broker.poll(request['ticket'])=={'status':'pending','code':request['code']}
        print('PASS: support pending canceled, fresh indefinite resident request waiting on operator, PC/LAN/user/domain visible')
        assert auth.read_text()==''
    finally:
        web.shutdown();thread.join(timeout=3)
