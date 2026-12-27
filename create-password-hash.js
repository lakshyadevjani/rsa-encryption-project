import {randomBytes,scryptSync} from 'node:crypto';
if(!process.stdin.isTTY||!process.stdin.setRawMode)throw new Error('Use an interactive terminal.');
process.stdout.write('New password (12–256 bytes, not echoed): ');
process.stdin.setRawMode(true);process.stdin.resume();
let input='';
process.stdin.on('data',chunk=>{
 for(const ch of chunk.toString()){
  if(ch==='\u0003'){process.stdin.setRawMode(false);process.exit(1);}
  if(ch==='\r'||ch==='\n'){
   process.stdin.setRawMode(false);process.stdin.pause();process.stdout.write('\n');
   if(input.length<12||Buffer.byteLength(input)>256){console.error('Use 12–256 bytes.');process.exit(1);}
   const salt=randomBytes(16).toString('hex');console.log(salt+':'+scryptSync(input,salt,64).toString('hex'));process.exit(0);
  }
  if(ch==='\x7f'||ch==='\b')input=input.slice(0,-1);
  else if(input.length<256)input+=ch;
 }
});
