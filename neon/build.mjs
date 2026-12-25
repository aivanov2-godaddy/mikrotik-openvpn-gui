import { build } from 'esbuild'
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'

const outdir = '../static/neon'
mkdirSync(outdir, {recursive:true})
const result = await build({
  entryPoints: ['entry.tsx'], outdir, format: 'esm', splitting: true, bundle: true,
  minify: true, target: 'es2022', legalComments: 'linked', metafile: true,
  chunkNames: '[name]', define: {'process.env.NODE_ENV':'"production"'}
})
// Ship the applicable license texts alongside the same-origin bundles.
const licenses = new Set()
for (const path of Object.keys(result.metafile.inputs)) {
  const match = path.match(/^node_modules\/((?:@[^/]+\/)?[^/]+)/)
  if (!match) continue
  for (const name of ['LICENSE','LICENSE.md','LICENSE.txt','LICENSE-MIT']) {
    try {
      licenses.add(match[1] + '\n' + readFileSync('node_modules/'+match[1]+'/'+name,'utf8').trim())
      break
    } catch { /* check alternate filename */ }
  }
}
for (const name of ['space-grotesk','inter','jetbrains-mono']) {
  const dir = 'node_modules/@fontsource-variable/' + name
  copyFileSync(dir+'/files/'+name+'-latin-wght-normal.woff2', outdir+'/'+name+'.woff2')
  licenses.add(name+'\n'+readFileSync(dir+'/LICENSE','utf8').trim())
}
writeFileSync(outdir+'/licenses.txt', [...licenses].sort().join('\n\n'))
