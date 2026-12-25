import pathlib,zipfile,hashlib,sys,stat,shutil
if len(sys.argv)!=5: raise SystemExit('usage: ZIP SHA256 DEST SUBJECT')
p,expected,dest,subject=sys.argv[1:]; p=pathlib.Path(p); dest=pathlib.Path(dest)
if subject not in ('portal','redis'): raise ValueError('bad subject')
h=hashlib.sha256()
with p.open('rb') as f:
 for block in iter(lambda:f.read(1048576),b''): h.update(block)
if h.hexdigest()!=expected: raise ValueError('artifact digest mismatch')
common={'image.tar.gz','image.tar.gz.sha256','image-inspect.json','source-revision.txt','trivy-db.json','trivy-version.txt',subject+'.trivy.json',subject+'.cdx.json',subject+'.policy.json'}
common |= {'runtime-smoke.json','encrypted-tls-smoke.json'} if subject=='portal' else {'runtime-tests.json'}
with zipfile.ZipFile(p) as z:
 entries=z.infolist(); names=[x.filename for x in entries]
 if len(names)!=len(set(names)) or set(names)!=common or sum(x.file_size for x in entries)>512*1024*1024: raise ValueError('unexpected artifact contents')
 for x in entries:
  mode=(x.external_attr>>16)&0o170000
  if '/' in x.filename or '\\' in x.filename or x.filename in ('.','..') or mode not in (0,stat.S_IFREG): raise ValueError('unsafe artifact member')
 dest.mkdir(mode=0o700,parents=True,exist_ok=False)
 for x in entries:
  with z.open(x) as src,(dest/x.filename).open('xb') as dst: shutil.copyfileobj(src,dst)
print('Verified and extracted artifact:',subject)
