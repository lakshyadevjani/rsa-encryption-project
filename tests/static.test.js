import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {readdir,readFile} from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
test('static deployment publishes only the original browser assets byte-for-byte',async()=>{
  execFileSync(process.execPath,['scripts/build-static.mjs'],{cwd:root});
  const files=(await readdir(path.join(root,'dist'))).sort();
  assert.deepEqual(files,['index.html','main.js','rsa-crypto.js','style.css']);
  for(const file of files) assert.deepEqual(await readFile(path.join(root,'dist',file)),await readFile(path.join(root,file)));
  const config=await readFile(path.join(root,'render.yaml'),'utf8');
  assert.match(config,/runtime: static/);assert.match(config,/staticPublishPath: \.\/dist/);
  assert.match(config,/connect-src 'none'/);assert.match(config,/frame-ancestors 'none'/);
  assert.match(config,/name: Referrer-Policy\s+value: no-referrer/);
});
