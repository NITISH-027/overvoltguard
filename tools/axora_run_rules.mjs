import fs from 'node:fs';
const { ALL_RULES } = await import((process.env.AXORA_DIST || '/tmp/axora/dist') + '/scanner/rules/index.js');
const sets = JSON.parse(fs.readFileSync((process.env.AXEVAL_DIR || '/tmp/axeval') + '/tests.json','utf8'));
function hits(text){
  const out={};
  for(const r of ALL_RULES){
    for(const p of r.patterns){
      p.lastIndex=0; const m=p.exec(text);
      if(m){ let ok=true; try{ if(r.validator) ok = r.validator(text, m[0], undefined)!==false;}catch(e){ok=true}
        if(ok){out[r.id]=1;break;} }
    }
  }
  return Object.keys(out);
}
const res={rules:ALL_RULES.map(r=>r.id)};
for(const [k,v] of Object.entries(sets)) res[k]=v.text.map(hits);
fs.writeFileSync((process.env.AXEVAL_DIR || '/tmp/axeval') + '/hits.json',JSON.stringify(res));
console.log(res.rules.length,'rule objects:',res.rules.join(','));
