'use strict';
const test=require('node:test'),a=require('node:assert/strict'),fs=require('node:fs'),cp=require('node:child_process'),
  {join}=require('node:path'),crypto=require('node:crypto'),M=1048576;
const {run,defaults}=require('./mc0de-duplicate-hunter.cjs');
const write=fs.writeFileSync,read=fs.readFileSync,mkdir=p=>fs.mkdirSync(p,{recursive:true});
function fixture(t,files={}){
  const b=fs.mkdtempSync(join(require('node:os').tmpdir(),'qa-')),s=join(b,'left'),d=join(b,'right'),out=join(b,'report');
  t.after(()=>fs.rmSync(b,{recursive:true,force:true}));
  mkdir(s);mkdir(d);
  for(const [k,v] of Object.entries(files))write(join(s,k),v);
  return {b,s,d,out};
}
async function go(code,args,h={}){
  const x=await run([...args,'--json'],h);
  a.equal(x.code,code,x.text);a.ok(!x.text.includes('\x1b'));
  const r=JSON.parse(x.text);a.equal(r.product,'mc0de-duplicate-hunter');a.equal(r.version,'1.0.0');
  a.equal(r.counts.findings,r.findings.length);a.ok(!/healthy|score/i.test(x.text));
  if(!code)a.equal(r.complete,true);
  if(code===2)a.ok(!r.complete||r.findings.length);
  return r;
}
test('Packaging | metadata, offline imports, shebang, MIT and exact npm file list',()=>{
  const pkg=require('./package.json'),src=read(join(__dirname,pkg.main),'utf8');
  a.equal(pkg.name,'mc0de-duplicate-hunter');a.equal(pkg.version,'1.0.0');a.equal(pkg.main,pkg.name+'.cjs');
  a.equal(pkg.bin[pkg.name],'./'+pkg.main);a.equal(pkg.type,'commonjs');a.equal(pkg.license,'MIT');
  a.equal(pkg.author,'mC0de');a.equal(pkg.homepage,'https://mc0de.com/');a.equal(pkg.engines.node,'>=18');
  a.deepEqual(pkg.dependencies||{},{});a.equal(pkg.scripts.test,'node --test test.cjs');
  a.match(read(join(__dirname,'LICENSE.txt'),'utf8'),/MIT License/i);
  a.ok(src.startsWith('#!/usr/bin/env node'));a.doesNotMatch(src,/net-safety|node:(net|http|dns|tls|child_process)|fetch\(|unlinkSync|truncateSync/);
  const npm=process.env.npm_execpath?[process.execPath,process.env.npm_execpath]:['npm'];
  const pack=JSON.parse(cp.execFileSync(npm[0],[...npm.slice(1),'pack','--dry-run','--offline','--json'],{cwd:__dirname}))[0];
  a.deepEqual(pack.files.map(f=>f.path).sort(),['LICENSE.txt','README.md',pkg.main,'package.json']);
});
test('2 CLI | help, version, invalid flags, missing values and arguments',async()=>{
  for(const [flag,expected] of [['--help',/--json/],['--version',/^1\.0\.0$/]]){
    const x=await run([flag]);a.equal(x.code,0);a.match(x.text,expected);
  }
  for(const args of [['--overwrite'],['--unknown'],['--output'],[],['--json','--json']])
    a.equal((await run(args)).code,1);
});
test('2 CLI | direct quiet JSON, private marker fragments, no implicit file, exclusive matching export',async t=>{
  const marker='QA-MARKER-7f3k9x2p',f=fixture(t),args=clean(f,marker),out=join(f.b,marker);
  const old=fs.readdirSync(f.b);
  function cli(code,...v){
    const x=cp.spawnSync(process.execPath,[join(__dirname,'mc0de-duplicate-hunter.cjs'),...args,...v],{encoding:'utf8'});
    a.equal(x.status,code,x.stdout);a.ok(x.stdout.trim());
    for(const s of [x.stdout,x.stderr,...(fs.existsSync(out)?[read(out,'utf8')]:[])]){
      a.ok(!s.includes(f.b));for(let i=0;i<=marker.length-8;i++)a.ok(!s.includes(marker.slice(i,i+8)));
    }
    return x.stdout;
  }
  cli(0,'--quiet');a.deepEqual(fs.readdirSync(f.b),old);
  const x=JSON.parse(cli(0,'--json','--quiet','--output',out));
  a.deepEqual(JSON.parse(read(out)),x);
  const orig=read(out);cli(1,'--output',out);a.deepEqual(read(out),orig);
});
test('2 CLI | failed export closes descriptor, arbitrary exception hidden',async t=>{
  const f=fixture(t),args=clean(f,'marker');let fd;
  try{
    fs.writeFileSync=x=>{fd=x;throw Error('PRIVATE_MARKER');};
    const r=await go(1,[...args,'--output',f.out]);a.ok(!JSON.stringify(r).includes('PRIVATE_MARKER'));
  }finally{fs.writeFileSync=write;}
  a.throws(()=>fs.fstatSync(fd),{code:'EBADF'});
});
test('2 CLI | existing symlink report and target preserved',async t=>{
  const f=fixture(t),target=join(f.b,'target');write(target,'unchanged');
  try{fs.symlinkSync(target,f.out);}catch(e){if(e.code==='EPERM')return t.skip('Symlink unavailable');throw e;}
  await go(1,[...clean(f,'value'),'--output',f.out]);a.equal(read(target,'utf8'),'unchanged');a.ok(fs.lstatSync(f.out).isSymbolicLink());
});

test('1 Bounds | production defaults, both endpoints and invalid ranges',async t=>{
  a.deepEqual(defaults,{entries:10000,depth:20,elapsed:60000,maxFile:4*1024*M,maxTotal:10*1024*M,timeout:3600});
  const f=fixture(t);
  for(const k of ['--max-file','--max-total','--stream-timeout']){
    const [lo,hi]=k==='--stream-timeout'?[60,86400]:[M,2**40];
    for(const n of [lo,hi])await go(0,[...scan(f),k,String(n)]);
    for(const n of [lo-1,hi+1,'x','1.5'])await go(1,[...scan(f),k,String(n)]);
  }
});
test('1 Streaming | deterministic 9 MiB digest and measured chunk sizes',async t=>{
  const data=Buffer.alloc(9*M,0x5a),f=fixture(t,{a:data}),chunks=[],digests=[];
  const r=await go(bigCode,scan(f),{read:n=>chunks.push(n),digest:d=>digests.push(d)});
  a.equal(r.complete,true);a.equal(digests[0],crypto.createHash('sha256').update(data).digest('hex'));
  a.ok(chunks.length>=9&&Math.max(...chunks)<=M);
});
test('1 Streaming | file and total exhaustion, one second elapsed on throttled read',async t=>{
  const f=fixture(t,{a:'1234',b:'1234'});
  for(const limits of [{maxFile:3},{maxTotal:3},{timeout:1}]){
    let time=0;
    const r=await go(2,scan(f),{limits,now:()=>time,read(){time+=1100;}});
    a.equal(r.complete,false);a.deepEqual(r.findings,[]);
  }
});
test('3 Traversal | depth 20/21, exclusions, entry cap, unreadable file, identity, missing root',async t=>{
  const f=fixture(t,{a:'x'}),args=()=>scan(f);
  await go(1,args().map(v=>v===f.s?join(f.b,'missing'):v));
  for(const name of ['.git','node_modules'])mkdir(join(f.s,name,...Array(22).fill('d')));
  const deep=join(f.s,...Array(20).fill('d'));mkdir(deep);
  for(const h of [{limits:{entries:1}},{probe(){throw Error('permission');}},{probe(x){x.s.ino+=1n;}}])
    a.equal((await go(2,args(),h)).complete,false);
  a.equal((await go(bigCode,args())).complete,true);
  mkdir(join(deep,'d'));a.equal((await go(2,args())).complete,false);
});
test('3 Traversal | external symlink never read',async t=>{
  const f=fixture(t),target=join(f.b,'target');write(target,'secret');
  try{fs.symlinkSync(target,join(f.s,'a'));}catch(e){if(e.code==='EPERM')return t.skip('Symlink unavailable');throw e;}
  let n=0;await go(2,scan(f),{read(){n++;}});a.equal(n,0);
});
test('3 Traversal | FIFO skipped before open',{skip:process.platform==='win32'},async t=>{
  const f=fixture(t);cp.execFileSync('mkfifo',[join(f.s,'fifo')]);await go(2,scan(f));
});

const scan=f=>[f.s],bigCode=0;
function clean(f,k){write(join(f.s,k),k);return scan(f);}
test('1 DH-001 | nested triple, redundant bytes, exact reread budget and one short',async t=>{
  const f=fixture(t,{a:'test',b:'test'});mkdir(join(f.s,'dir'));write(join(f.s,'dir','c'),'test');
  const r=await go(2,scan(f),{limits:{maxTotal:28}});
  a.deepEqual(r.counts,{groups:1,redundantFiles:2,redundantBytes:8,bytesRead:28,findings:1});
  a.deepEqual(r.findings,[{ruleId:'DH-001',id:1}]);a.deepEqual(r.results[0].fileIds,[1,2,3]);a.equal(r.complete,true);
  a.equal((await go(2,scan(f),{limits:{maxTotal:27}})).complete,false);
  write(f.out,'sentinel');await go(1,[f.s,'--output',f.out]);a.equal(read(f.out,'utf8'),'sentinel');
});
test('1 DH-001 | empty files, unequal bytes, synthetic collision and singleton',async t=>{
  const f=fixture(t,{a:'',b:''});
  const x=await go(2,[f.s]);a.equal(x.counts.redundantBytes,0);a.equal(x.counts.groups,1);
  write(join(f.s,'a'),'aa');write(join(f.s,'b'),'ab');
  for(const h of [{},{fakeDigest:'same'}])a.equal((await go(0,[f.s],h)).counts.groups,0);
  await go(0,[fixture(t,{one:'a'}).s]);
});
test('1 DH-001 | hard links count once',async t=>{
  const f=fixture(t,{a:'a'});try{fs.linkSync(join(f.s,'a'),join(f.s,'b'));}catch(e){if(e.code==='EPERM')return t.skip('Hard link unavailable');throw e;}
  a.equal((await go(0,[f.s])).counts.redundantFiles,0);
});

test('1 simulated identical inode excluded',async t=>{const f=fixture(t,{a:'x',b:'x'});a.equal((await go(0,[f.s],{inode:()=>1})).counts.groups,0);});
