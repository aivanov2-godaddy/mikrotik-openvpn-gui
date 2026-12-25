import sys,json,urllib.request,urllib.parse,base64,os,hashlib,gzip,tempfile
repo,reference,kind,expect=sys.argv[1:]
if kind not in ('image','index'): raise ValueError('unsupported verification mode')
user=os.environ['GITHUB_ACTOR']; password=os.environ['GH_TOKEN']
url='https://ghcr.io/token?'+urllib.parse.urlencode({'service':'ghcr.io','scope':'repository:'+repo+':pull'})
req=urllib.request.Request(url,headers={'Authorization':'Basic '+base64.b64encode((user+':'+password).encode()).decode()})
token=json.load(urllib.request.urlopen(req,timeout=60))['token']
def fetch(path,accept=None):
 h={'Authorization':'Bearer '+token}
 if accept:h['Accept']=accept
 return urllib.request.urlopen(urllib.request.Request('https://ghcr.io/v2/'+repo+'/'+path,headers=h),timeout=120)
def digest(data): return 'sha256:'+hashlib.sha256(data).hexdigest()
accept=', '.join(['application/vnd.oci.image.manifest.v1+json','application/vnd.docker.distribution.manifest.v2+json','application/vnd.oci.image.index.v1+json','application/vnd.docker.distribution.manifest.list.v2+json'])
with fetch('manifests/'+reference,accept) as r: raw=r.read(); announced=r.headers.get('Docker-Content-Digest')
d=digest(raw)
if announced and announced!=d: raise ValueError('registry manifest digest mismatch')
if reference.startswith('sha256:') and reference!=d: raise ValueError('incorrect manifest digest')
m=json.loads(raw)
if m.get('schemaVersion') != 2: raise ValueError('unsupported manifest schema')
if kind=='image':
 if m.get('mediaType') not in ('application/vnd.oci.image.manifest.v1+json','application/vnd.docker.distribution.manifest.v2+json'): raise ValueError('unsupported image manifest')
 cfg=m['config']; expected=json.load(open(expect))[0]
 if cfg['digest']!=expected['Id'] or cfg.get('urls'): raise ValueError('image config mismatch')
 with fetch('blobs/'+cfg['digest']) as r: b=r.read()
 if len(b)!=cfg['size'] or digest(b)!=cfg['digest']: raise ValueError('bad config blob')
 config=json.loads(b); diffs=config['rootfs']['diff_ids']; layers=m['layers']
 if len(layers)!=len(diffs) or diffs!=expected['RootFS']['Layers']: raise ValueError('layer list mismatch')
 for layer,diff in zip(layers,diffs):
  if layer.get('urls') or layer['mediaType'] not in ('application/vnd.oci.image.layer.v1.tar+gzip','application/vnd.docker.image.rootfs.diff.tar.gzip'): raise ValueError('unsupported layer')
  h=hashlib.sha256(); n=0
  with tempfile.TemporaryFile() as f,fetch('blobs/'+layer['digest']) as r:
   for block in iter(lambda:r.read(1048576),b''): h.update(block);n+=len(block);f.write(block)
   if 'sha256:'+h.hexdigest()!=layer['digest'] or n!=layer['size']: raise ValueError('bad compressed layer')
   f.seek(0); u=hashlib.sha256()
   with gzip.GzipFile(fileobj=f) as gz:
    for block in iter(lambda:gz.read(1048576),b''): u.update(block)
   if 'sha256:'+u.hexdigest()!=diff: raise ValueError('bad uncompressed layer')
else:
 if m.get('mediaType') not in ('application/vnd.oci.image.index.v1+json','application/vnd.docker.distribution.manifest.list.v2+json'): raise ValueError('unsupported image index')
 expected=json.loads(expect); got={}
 if len(m['manifests'])!=2: raise ValueError('unexpected index size')
 for item in m['manifests']:
  p=item.get('platform',{}); k=p.get('os','')+'/'+p.get('architecture','')
  if k in got or item.get('urls') or p.get('variant') not in (None,'v8') or (p.get('variant') and k!='linux/arm64'): raise ValueError('duplicate, foreign or unsupported index child')
  if item.get('mediaType') not in ('application/vnd.oci.image.manifest.v1+json','application/vnd.docker.distribution.manifest.v2+json'): raise ValueError('unsupported child manifest')
  with fetch('manifests/'+item['digest'],accept) as r: child=r.read()
  if digest(child)!=item['digest'] or len(child)!=item['size']: raise ValueError('invalid child manifest')
  got[k]=item['digest']
 if got!=expected: raise ValueError('index platform mapping mismatch')
print(d)
