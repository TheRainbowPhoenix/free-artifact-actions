import tempfile, unittest, os, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from client import crypt, upload_parts
from unittest.mock import patch, Mock

class Tests(unittest.TestCase):
 def test_crypto(self):
  with tempfile.TemporaryDirectory() as td:
   a,b,c=[Path(td)/x for x in 'abc']; a.write_bytes(os.urandom(1048581)); crypt(a,b,'long test password'); crypt(b,c,'long test password',True); self.assertEqual(a.read_bytes(),c.read_bytes()); b.write_bytes(b.read_bytes()[:-1]); self.assertRaises(ValueError,crypt,b,c,'long test password',True)

 def simulate(self, content, batches, error=None):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/'a'; p.write_bytes(content)
   sent=[]; validation=[]
   responses=iter([{'files':[{'parts':[{'partId':n,'partSize':size,'url':f'https://example.com/{n}'} for n,size in batch]}]} for batch in batches]+[{'files':[]}])
   def req(s,m,u,**kw):
    r=Mock(); r.headers={'ETag':'test'}
    if m=='GET': r.json.return_value=next(responses)
    elif 'data' in kw: sent.append(kw['data'])
    else: validation.append(kw['json'])
    return r
   with patch('client.request',req):
    if error:
     with self.assertRaisesRegex(ValueError,error): upload_parts(Mock(),p,{'transferKey':'a','uploadKey':'b'})
    else: upload_parts(Mock(),p,{'transferKey':'a','uploadKey':'b'})
   return sent,validation

 def test_parts(self):
  sent,validated=self.simulate(b'abcdefghij',[[(1,6)],[(2,4)]])
  self.assertEqual(sent,[b'abcdef',b'ghij'])
  self.assertEqual(validated,[{'files':[{'path':'a','parts':[{'PartNumber':n,'ETag':'test'}]}]} for n in (1,2)])

 def test_nominal_final_part(self):
  sent,_=self.simulate(b'abcdefghij',[[(1,6)],[(2,6)]])
  self.assertEqual(sent,[b'abcdef',b'ghij'])

 def test_single_short_part(self):
  sent,_=self.simulate(b'abc',[[(1,1024)]])
  self.assertEqual(sent,[b'abc'])

 def test_multiple_parts_in_one_batch(self):
  sent,validated=self.simulate(b'abcdefghij',[[(2,6),(1,6)]])
  self.assertEqual(sent,[b'abcdef',b'ghij'])
  self.assertEqual(len(validated),1)
  self.assertEqual([x['PartNumber'] for x in validated[0]['files'][0]['parts']],[1,2])

 def test_exact_multiple(self):
  sent,_=self.simulate(b'abcdef',[[(1,3),(2,3)]])
  self.assertEqual(sent,[b'abc',b'def'])

 def test_gap(self):
  sent,_=self.simulate(b'abcdef',[[(1,3),(3,3)]],'expected 2, got 3')
  self.assertEqual(sent,[])

 def test_duplicate(self):
  sent,_=self.simulate(b'abcdef',[[(1,3),(1,3)]],'expected 2, got 1')
  self.assertEqual(sent,[])

 def test_excess_part(self):
  sent,_=self.simulate(b'abc',[[(1,4),(2,4)]],'remaining 0')
  self.assertEqual(sent,[])

 def test_zero_capacity(self):
  sent,_=self.simulate(b'abc',[[(1,0)]],'capacity 0')
  self.assertEqual(sent,[])

 def test_incomplete(self):
  sent,_=self.simulate(b'abcdef',[[(1,3)]],'sent 3 of 6')
  self.assertEqual(sent,[b'abc'])

if __name__=='__main__': unittest.main()
