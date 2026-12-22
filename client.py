import os, sys, json, hashlib, tempfile, time, re, argparse
from pathlib import Path
from urllib.parse import urlparse
import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

BASE='https://api.scw.iliad.fr/freetransfert/v2'
BLOCK=1024*1024
MAGIC=b'FTA1'

def digest(p):
    with open(p,'rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def key(password,salt):
    return Scrypt(salt=salt,length=32,n=2**15,r=8,p=1).derive(password.encode())

def crypt(src,dst,password,decrypt=False):
    # Each record is authenticated; a final empty record prevents truncation.
    with open(src,'rb') as a, open(dst,'wb') as b:
        if decrypt:
            header=a.read(20)
            if len(header)!=20 or header[:4]!=MAGIC: raise ValueError('Invalid encrypted header')
        else:
            header=MAGIC+os.urandom(16); b.write(header)
        cipher=AESGCM(key(password,header[4:])); i=0
        while True:
            nonce=i.to_bytes(12,'big'); aad=header+nonce
            if decrypt:
                raw=a.read(4)
                if len(raw)!=4: raise ValueError('Missing final record')
                n=int.from_bytes(raw,'big')
                if not 16<=n<=BLOCK+16: raise ValueError('Invalid record size')
                data=a.read(n)
                if len(data)!=n: raise ValueError('Truncated record')
                plain=cipher.decrypt(nonce,data,aad)
                if not plain:
                    if a.read(1): raise ValueError('Trailing data')
                    break
                b.write(plain)
            else:
                plain=a.read(BLOCK); data=cipher.encrypt(nonce,plain,aad)
                b.write(len(data).to_bytes(4,'big')); b.write(data)
                if not plain: break
            i+=1

def request(session,method,url, retry=False, **kw):
    if urlparse(url).scheme!='https': raise ValueError('HTTPS required')
    for i in range(4 if retry else 1):
        try:
            r=session.request(method,url,timeout=(15,120),allow_redirects=False,**kw)
            if 200<=r.status_code<300: return r
            status=r.status_code; r.close()
            if status not in (408,429,500,502,503,504) or not retry: raise RuntimeError(f'HTTP {status}')
        except (requests.Timeout,requests.ConnectionError):
            if not retry: raise RuntimeError('Network failure') from None
        if i<3: time.sleep(2**i)
    raise RuntimeError('Retry limit reached')

def upload_parts(session,p,keys):
    url=f"{BASE}/transfers/{keys['transferKey']}/chunk"
    headers={'x-upload-key':keys['uploadKey'],'x-password':''}
    offset=0; expected=1; total=p.stat().st_size
    with p.open('rb') as f, requests.Session() as storage:
        while True:
            info=request(session,'GET',url,retry=True,headers=headers).json()
            files=info.get('files',[])
            if not files or not files[0].get('parts'):
                if offset!=total: raise ValueError(f'Incomplete upload: sent {offset} of {total} bytes')
                return
            if len(files)!=1: raise ValueError('Unexpected file count')
            # partSize can be a nominal chunk capacity, including for the last
            # part. Read only the remaining file bytes, never pad the payload.
            # Preflight the entire batch before performing any storage PUTs.
            plan=[]; next_offset=offset; next_expected=expected
            for part in sorted(files[0]['parts'],key=lambda x:int(x['partId'])):
                number=int(part['partId']); capacity=int(part['partSize'])
                remaining=total-next_offset
                if number!=next_expected:
                    raise ValueError(f'Unexpected part sequence: expected {next_expected}, got {number} (offset {next_offset}, total {total})')
                if capacity<=0 or remaining<=0:
                    raise ValueError(f'Unexpected part size: part {number}, capacity {capacity}, remaining {remaining}')
                size=min(capacity,remaining)
                plan.append((part,number,next_offset,size))
                next_offset+=size; next_expected+=1
            validated=[]
            for part,number,start,size in plan:
                f.seek(start); data=f.read(size)
                if len(data)!=size: raise ValueError(f'Short read for part {number}: expected {size}, got {len(data)}')
                print(f'Uploading part {number}: offset {start}, {size} bytes of {total}',flush=True)
                r=request(storage,'PUT',part['url'],retry=True,data=data,headers={'Content-Type':'application/octet-stream'})
                etag=r.headers.get('ETag'); r.close()
                if not etag: raise ValueError('Missing ETag')
                validated.append({'PartNumber':number,'ETag':etag})
            offset=next_offset; expected=next_expected
            # Do not replay ambiguous state-changing validation requests.
            request(session,'PUT',url,headers=headers,json={'files':[{'path':p.name,'parts':validated}]}).close()

def output(name,value):
    if '\n' in str(value) or '\r' in str(value): raise ValueError('Invalid output')
    if os.getenv('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'],'a') as f: f.write(f'{name}={value}\n')
    else: print(f'{name}={value}')

def main():
    ap=argparse.ArgumentParser(); sub=ap.add_subparsers(dest='mode',required=True)
    u=sub.add_parser('upload'); u.add_argument('path'); u.add_argument('--retention',type=int,choices=[1,2,7],default=1); u.add_argument('--plaintext',action='store_true')
    d=sub.add_parser('download'); d.add_argument('url'); d.add_argument('sha256'); d.add_argument('path'); d.add_argument('--plaintext',action='store_true')
    args=ap.parse_args(); password=os.getenv('ARTIFACT_PASSWORD','')
    if not args.plaintext and len(password)<16: raise ValueError('Set ARTIFACT_PASSWORD (at least 16 characters)')
    with tempfile.TemporaryDirectory() as td, requests.Session() as s:
        p=Path(td)/('artifact.bin' if args.plaintext else 'artifact.fta')
        if args.mode=='upload':
            src=Path(args.path)
            if not src.is_file(): raise ValueError('Provide a single prebuilt archive or file')
            if args.plaintext: p=src
            else: crypt(src,p,password)
            size=p.stat().st_size
            if not 0<size<=10_000_000_000: raise ValueError('Transfer size outside standard tier')
            s.headers.update({'Accept':'application/json','Origin':'https://transfert.free.fr','Referer':'https://transfert.free.fr/'})
            keys=request(s,'POST',BASE+'/transfers',json={'availability':args.retention,'files':[{'path':p.name,'size':size,'mimetype':'application/octet-stream'}]}).json()
            if not re.fullmatch(r'[A-Za-z0-9_-]+',keys['transferKey']): raise ValueError('Invalid transfer key')
            upload_parts(s,p,keys)
            output('transfer-url','https://transfert.free.fr/'+keys['transferKey']); output('sha256',digest(p)); output('size',size)
        else:
            # Direct HTTPS file URL only; share-page resolution is not verified.
            if not re.fullmatch(r'[0-9a-fA-F]{64}',args.sha256): raise ValueError('Invalid SHA256')
            with request(s,'GET',args.url,retry=True,stream=True) as r,p.open('wb') as f:
                if 'text/html' in r.headers.get('Content-Type','').lower(): raise ValueError('Expected direct file URL, not share page')
                size=0
                for chunk in r.iter_content(BLOCK):
                    size+=len(chunk)
                    if size>10_000_000_000: raise ValueError('Download too large')
                    f.write(chunk)
            if digest(p)!=args.sha256.lower(): raise ValueError('SHA256 mismatch')
            dest=Path(args.path); dest.parent.mkdir(parents=True,exist_ok=True)
            import shutil
            fd,tmp=tempfile.mkstemp(dir=dest.parent); os.close(fd)
            try:
                if args.plaintext: shutil.copyfile(p,tmp)
                else: crypt(p,tmp,password,True)
                os.replace(tmp,dest)
            finally:
                if os.path.exists(tmp): os.unlink(tmp)
if __name__=='__main__':
    try: main()
    except Exception as e:
        # Avoid leaking signed URLs, keys, or response bodies.
        print('Artifact operation failed: '+(str(e) if isinstance(e,(ValueError,RuntimeError)) else type(e).__name__),file=sys.stderr); sys.exit(1)
