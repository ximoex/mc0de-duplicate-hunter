#!/usr/bin/env node
'use strict';
const fs=require('node:fs'), path=require('node:path'), crypto=require('node:crypto');
const {performance}=require('node:perf_hooks');
const product='mc0de-duplicate-hunter', version='1.0.0', MiB=1048576;
const help=product+' ROOT [--max-file BYTES] [--max-total BYTES] [--stream-timeout SECONDS] [--json] [--quiet] [--output PATH]\n--help | --version\nFind groups of byte-identical files without changing originals.';
function requireOK(value){if(!value)throw new Error('Invalid input');}
function parse(args){
  const o={inputs:[]}, seen=new Set();
  for(let i=0;i<args.length;i++){
    const k=args[i];
    if(!k.startsWith('-')){requireOK(k);o.inputs.push(k);continue;}
    requireOK(k.startsWith('--')&&!seen.has(k));seen.add(k);
    const name=k.slice(2);
    if(('json quiet ').trim().split(' ').includes(name))o[name]=true;
    else{
      requireOK(('output max-file max-total stream-timeout').trim().split(' ').includes(name));
      const v=args[++i];requireOK(v&&!v.startsWith('-'));o[name]=v;
    }
  }
  return o;
}
function integer(v,min,max){
  requireOK(/^\d+$/.test(v)&&Number(v)>=min&&Number(v)<=max);
  return Number(v);
}
function fresh(file){
  const f=path.resolve(file);
  requireOK(!fs.lstatSync(f,{throwIfNoEntry:false}) && fs.lstatSync(path.dirname(f)).isDirectory());
  if(process.platform==='win32')requireOK(!path.basename(f).includes(':')&&!/[. ]$/.test(f));
  return path.join(fs.realpathSync.native(path.dirname(f)),path.basename(f));
}
function exportJSON(file,data){
  const fd=fs.openSync(file,'wx',0o600);
  try{fs.writeFileSync(fd,JSON.stringify(data)+'\n');}finally{fs.closeSync(fd);}
}
function finding(r,ruleId,id){r.findings.push({ruleId,id});}

const stat=f=>fs.lstatSync(f,{bigint:true});
const real=f=>fs.realpathSync.native(f);
function root(input,dir=true){
  const absolute=path.resolve(input),s=stat(absolute);
  requireOK(dir?s.isDirectory():s.isFile());
  const p=real(absolute);
  requireOK(identity(s,stat(p)));
  return {p,s,rel:''};
}
function inside(a,b){
  const d=path.relative(a,b);
  return !path.isAbsolute(d)&&d!=='..'&&!d.startsWith('..'+path.sep);
}
function identity(a,b){
  return a.dev===b.dev&&a.ino===b.ino&&a.mode===b.mode&&a.size===b.size&&a.mtimeNs===b.mtimeNs&&a.ctimeNs===b.ctimeNs;
}
function validate(f,fd){
  requireOK(real(f.p)===f.p && identity(f.s,stat(f.p)));
  if(fd!==undefined)requireOK(identity(f.s,fs.fstatSync(fd,{bigint:true})));
}
function opened(f,fn){
  validate(f);requireOK(f.s.isFile());
  const fd=fs.openSync(f.p,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0)|(fs.constants.O_NONBLOCK||0));
  try{
    validate(f,fd);
    const value=fn(fd);
    validate(f,fd);
    return value;
  }finally{fs.closeSync(fd);}
}
function context(o,r,h){
  const c={...defaults,...h.limits,r,h,now:h.now||(()=>performance.now()),used:0,seen:0};
  c.end=c.now()+c.elapsed;
  return c;
}
function walk(top,c,include=()=>true){
  const files=[];
  function visit(dir,depth){
    requireOK(c.now()<c.end);validate(dir);
    const it=fs.opendirSync(dir.p,{bufferSize:1});
    try{
      while(!c.stop){
        if(c.now()>=c.end){c.stop=true;c.r.complete=false;break;}
        const entry=it.readSync();if(!entry)break;
        if(++c.seen>c.entries){c.stop=true;c.r.complete=false;break;}
        const name=entry.name,rel=dir.rel?dir.rel+'/'+name:name;
        if(['.git','node_modules'].includes(name)&&entry.isDirectory())continue;
        if(!include(rel,entry))continue;
        try{
          requireOK(!name.includes('\ufffd'));
          const p=path.join(dir.p,name),s=stat(p),f={p,s,rel};
          requireOK(inside(top.p,p)&&!s.isSymbolicLink());
          if(s.isDirectory()){requireOK(depth<c.depth);visit(f,depth+1);}
          else{requireOK(s.isFile());files.push(f);}
        }catch{c.r.complete=false;}
      }
    }finally{it.closeSync();}
    validate(dir);
  }
  try{visit(top,0);}catch{c.r.complete=false;}
  if(c.now()>=c.end)c.r.complete=false;
  return files.sort((a,b)=>a.rel<b.rel?-1:a.rel>b.rel?1:0);
}

const defaults=Object.freeze({entries:10000,depth:20,elapsed:60000,maxFile:4*1024*MiB,maxTotal:10*1024*MiB,timeout:3600});
function limits(o){
  return {maxFile:integer(o['max-file']??defaults.maxFile,MiB,2**40),
    maxTotal:integer(o['max-total']??defaults.maxTotal,MiB,2**40),
    timeout:integer(o['stream-timeout']??3600,60,86400)};
}
function start(c){
  c.until=c.now()+1000*c.timeout;
  c.buffer=Buffer.allocUnsafe(MiB);
}
function read(c,fd,buf,len){
  if(c.used+len>c.maxTotal)c.exhausted=true; requireOK(!c.exhausted&&c.now()<c.until);
  let n=0;
  while(n<len){
    requireOK(c.now()<c.until);
    const got=fs.readSync(fd,buf,n,len-n,null);
    requireOK(got>0);c.used+=got;n+=got;
    c.h.read?.(got);
    requireOK(c.now()<c.until);
  }
}
function hashFile(f,c){
  requireOK(f.s.size<=BigInt(c.maxFile));
  const size=Number(f.s.size);
  if(size+c.used>c.maxTotal)c.exhausted=true; requireOK(!c.exhausted && c.now()<c.until);
  c.h.probe?.(f);
  return opened(f,fd=>{
    const hash=crypto.createHash('sha256');
    for(let left=size;left>0;left-=MiB){
      const n=Math.min(left,MiB);
      read(c,fd,c.buffer,n);hash.update(c.buffer.subarray(0,n));
    }
    const digest=hash.digest('hex');
    requireOK(c.now()<c.until);
    c.h.digest?.(digest);
    return c.h.fakeDigest||digest;
  });
}
function indexFiles(files,c){
  const map=new Map();
  for(const f of files){
    try{f.hash=hashFile(f,c);map.set(f.rel,f);}
    catch{c.r.complete=false;}
  }
  return map;
}


function equal(a,b,c){
  requireOK(c.now()<c.until);
  if(a.s.size!==b.s.size||a.hash!==b.hash)return false;
  c.other??=Buffer.allocUnsafe(MiB);
  return opened(a,x=>opened(b,y=>{
    for(let left=Number(a.s.size);left>0;left-=MiB){
      const n=Math.min(left,MiB);
      read(c,x,c.buffer,n);read(c,y,c.other,n);
      if(!c.buffer.subarray(0,n).equals(c.other.subarray(0,n)))return false;
    }
    requireOK(c.now()<c.until);
    return true;
  }));
}

async function execute(o,r,h){
  requireOK(o.inputs.length===1);
  const bounds=limits(o),top=root(o.inputs[0]);
  const c=context(o,r,{...h,limits:{...bounds,...h.limits}});
  const files=walk(top,c),seen=new Set(),sizes=new Map();
  for(const [i,f] of files.entries()){
    const key=h.inode?.(f)??f.s.dev+'-'+f.s.ino;
    if(f.s.ino&&seen.has(key))continue;
    seen.add(key);f.id=i+1;
    if(!sizes.has(f.s.size))sizes.set(f.s.size,[]);
    sizes.get(f.s.size).push(f);
  }
  start(c);
  Object.assign(r.counts,{groups:0,redundantFiles:0,redundantBytes:0});
  for(const candidates of sizes.values()){
    const buckets=new Map();
    for(const f of indexFiles(candidates,c).values()){
      try{
        const groups=buckets.get(f.hash)||[];
        let group=groups.find(g=>equal(g[0],f,c));
        if(!group){group=[];groups.push(group);buckets.set(f.hash,groups);}
        group.push(f);
      }catch{r.complete=false;}
    }
    for(const groups of buckets.values())for(const group of groups){
      if(group.length<2)continue;
      const id=++r.counts.groups,size=Number(group[0].s.size);
      finding(r,'DH-001',id);
      r.results.push({id,size,fileIds:group.map(f=>f.id)});
      r.counts.redundantFiles+=group.length-1;
      r.counts.redundantBytes+=size*(group.length-1);
    }
  }
  r.counts.bytesRead=c.used;
}


async function run(args,h={}){
  if(args.length===1&&['--version','--help'].includes(args[0]))
    return {code:0,text:args[0]==='--version'?version:help};
  const r={product,version,complete:true,findings:[],counts:{},results:[]};
  let code=1,error='Check arguments and input. See --help.';
  try{
    const o=parse(args);
    if(o.output){error='Choose a new output file in an existing directory.';o.output=fresh(o.output);}
    error='Check input, options and permissions. See --help.';
    await execute(o,r,h);
    r.counts.findings=r.findings.length;
    if(o.output){
      error='Could not create output. Check the destination.';
      exportJSON(o.output,r);
    }
    code=(!r.complete||r.findings.length)?2:0;
  }catch{
    r.complete=false;r.error=error;r.counts.findings=r.findings.length;
  }
  const lines=[product+' '+version, r.error||(r.complete?'Complete':'Incomplete'),
    ...Object.entries(r.counts).map(([k,v])=>k+' '+v),
    ...r.findings.map(x=>x.ruleId+' | ID '+x.id),
    ...r.results.map(x=>JSON.stringify(x))];
  return {code,text:args.includes('--json')?JSON.stringify(r):lines.join('\n')};
}
module.exports={run,defaults};
if(require.main===module)run(process.argv.slice(2)).then(({code,text})=>{
  process.exitCode=code;console.log(text);
}).catch(()=>{process.exitCode=1;console.error('Operation failed.');});
