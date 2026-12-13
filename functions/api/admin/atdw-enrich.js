// Preview-only one-time enrichment of existing linked ATDW accommodation drafts.
// GET: dry-run. POST: apply a limited batch. Requires Cloudflare Access.
import { authorised } from './atdw-import.js';
const reply=(x,s=200)=>new Response(JSON.stringify(x,null,2),{status:s,headers:{'Content-Type':'application/json','Cache-Control':'no-store'}});
function decode(s){return (s||'').replace(/&(#x[\da-f]+|#\d+|amp|lt|gt|quot|apos);/gi,(all,e)=>{
 const names={amp:'&',lt:'<',gt:'>',quot:'"',apos:"'"};if(e[0]!=='#')return names[e.toLowerCase()]||all;
 const n=e[1].toLowerCase()==='x'?parseInt(e.slice(2),16):parseInt(e.slice(1),10);
 return n>=0&&n<=0x10ffff&&!(n>=0xd800&&n<=0xdfff)?String.fromCodePoint(n):all;
});}
function sections(xml,tag){const safe=tag.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');return [...xml.matchAll(new RegExp(`<${safe}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${safe}\\s*>`,'gi'))].map(m=>m[1]);}
function val(xml,tag){const s=sections(xml,tag)[0];return s===undefined?null:decode(s.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g,'$1').replace(/<[^>]+>/g,' ').trim())||null;}
function detail(xml){const record=sections(xml,'product_record')[0]||'';
 const physical=sections(xml,'product_address').flatMap(x=>sections(x,'row')).find(x=>val(x,'attribute_id_address')==='PHYSICAL')||'';
 const address=[val(physical,'address_line_1'),val(physical,'address_line_2'),val(physical,'city_name'),val(physical,'state_name')].filter(Boolean).join(', ');
 const lat=Number(val(physical,'geocode_gda_latitude')),lng=Number(val(physical,'geocode_gda_longitude'));
 const coords=Number.isFinite(lat)&&Number.isFinite(lng)&&lat>=-90&&lat<=90&&lng>=-180&&lng<=180&&val(physical,'geocode_gda_latitude')&&val(physical,'geocode_gda_longitude');
 return {description:val(record,'product_description'),address:address||null,latitude:coords?lat:null,longitude:coords?lng:null};}
async function handle({request,env}){
 if(!(await authorised(request,env)))return reply({error:'Unauthorised'},401);
 if(!env.DB)return reply({error:'D1 binding DB unavailable'},500);
 const u=new URL(request.url),apply=request.method==='POST';
 if(!['GET','POST'].includes(request.method))return reply({error:'Method not allowed'},405);
 const offset=Number(u.searchParams.get('offset')||0);
 if(!Number.isSafeInteger(offset)||offset<0||offset>1000)return reply({error:'Invalid offset'},400);
 const rows=await env.DB.prepare(`SELECT p.atdw_id,p.product_name,p.raw_data,p.listing_id,l.status,l.name,l.description,l.address,l.latitude,l.longitude FROM atdw_products p JOIN listings l ON l.id=p.listing_id WHERE p.category='ACCOMM' AND p.sync_status='matched' AND l.category_id=15 AND l.status='draft' ORDER BY p.product_name LIMIT 10 OFFSET ?`).bind(offset).all();
 const results=[];
 for(const row of rows.results||[]){
  const d=detail(row.raw_data||'');
  // Only fill blanks; no overwrites, no publishing.
  const changes={description:row.description||d.description||null,address:row.address||d.address||null,latitude:row.latitude??d.latitude,longitude:row.longitude??d.longitude};
  const changed=(!row.description&&!!d.description)||(!row.address&&!!d.address)||(row.latitude==null&&row.longitude==null&&d.latitude!=null&&d.longitude!=null);
  if(apply&&changed){await env.DB.prepare(`UPDATE listings SET description=CASE WHEN description IS NULL OR TRIM(description)='' THEN ? ELSE description END,address=CASE WHEN address IS NULL OR TRIM(address)='' THEN ? ELSE address END,latitude=COALESCE(latitude,?),longitude=COALESCE(longitude,?),updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='draft' AND category_id=15`).bind(d.description,d.address,d.latitude,d.longitude,row.listing_id).run();}
  results.push({id:row.listing_id,name:row.product_name,hasDescription:!!d.description,hasAddress:!!d.address,hasCoordinates:d.latitude!=null,changed,applied:apply&&changed});
 }
 return reply({mode:apply?'applied':'preview',offset,batchSize:10,count:results.length,nextOffset:results.length===10?offset+10:null,results,note:'Only accommodation drafts. Existing nonempty fields preserved. No images or contact fields are changed.'});
}
export const onRequestGet=handle;
export const onRequestPost=handle;
