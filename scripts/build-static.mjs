import {mkdir,rm,copyFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import path from 'node:path';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const out=path.join(root,'dist');
// Publish exactly the four browser assets. Never publish a checkout, local
// operator routes, credentials, dependency files, tests or downloaded keys.
await rm(out,{recursive:true,force:true});
await mkdir(out);
for(const file of ['index.html','style.css','main.js','rsa-crypto.js'])await copyFile(path.join(root,file),path.join(out,file));
console.log('Static RSA lab: four browser assets prepared.');
