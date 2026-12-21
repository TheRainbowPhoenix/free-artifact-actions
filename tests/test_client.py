import tempfile, unittest, os, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from client import crypt, upload_parts
from unittest.mock import patch, Mock
class Tests(unittest.TestCase):
 def test_crypto(self):
  with tempfile.TemporaryDirectory() as td:
   a,b,c=[Path(td)/x for x in 'abc']; a.write_bytes(os.urandom(1048581)); crypt(a,b,'long test password'); crypt(b,c,'long test password',True); self.assertEqual(a.read_bytes(),c.read_bytes()); b.write_bytes(b.read_bytes()[:-1]); self.assertRaises(ValueError,crypt,b,c,'long test password',True)
 def test_parts(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/'a'; p.write_bytes(b'abcdefghij'); sent=[]; responses=iter([{'files':[{'parts':[{'partId':1,'partSize':6,'url':'https://example.com/1'}]}]},{'files':[{'parts':[{'partId':2,'partSize':4,'url':'https://example.com/2'}]}]},{'files':[]}])
   def req(s,m,u,**kw):
    r=Mock(); r.headers={'ETag':'test'}
    if m=='GET': r.json.return_value=next(responses)
    if 'data' in kw: sent.append(kw['data'])
    return r
   with patch('client.request',req): upload_parts(Mock(),p,{'transferKey':'a','uploadKey':'b'})
   self.assertEqual(sent,[b'abcdef',b'ghij'])
if __name__=='__main__': unittest.main()
