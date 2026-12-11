// Usage: npm i --no-save lucide@0.468.0 && node scripts/generate_icons.js name1 name2 ... > icons.json
// then paste the shapes into app/core/icons.py (ICONS).
const L=require('lucide');
const names=process.argv.slice(2);const out={};const toPascal=n=>n.replace(/(^|-)([a-z0-9])/g,(_,a,b)=>b.toUpperCase());
for(const n of names){const node=L.icons[toPascal(n)];if(!node){console.error('MISSING',n);continue;}
 const kids=Array.isArray(node[2])?node[2]:node; // shape
 const children=(node[0]==='svg'?node[2]:node);
 out[n]=children.map(([tag,attrs])=>'<'+tag+' '+Object.entries(attrs).filter(([k])=>k!=='key').map(([k,v])=>`${k}="${v}"`).join(' ')+'/>').join('');}
process.stdout.write(JSON.stringify(out,null,0));
