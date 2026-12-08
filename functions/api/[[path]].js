const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store',...headers}});
const error=(message,status=400)=>json({error:message},status);
const cents=v=>Number(v)/100;
const hash=async s=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s)))).map(x=>x.toString(16).padStart(2,'0')).join('');
const random=()=>Array.from(crypto.getRandomValues(new Uint8Array(32))).map(x=>x.toString(16).padStart(2,'0')).join('');
const getCookie=(request,key)=>request.headers.get('cookie')?.split(';').map(x=>x.trim()).find(x=>x.startsWith(key+'='))?.slice(key.length+1)||'';
const clean=s=>String(s??'').trim();
async function authed(request,db){const t=getCookie(request,'elx_admin');if(!t)return false;const session=await db.prepare('SELECT token_hash FROM admin_sessions WHERE token_hash=? AND expires_at>?').bind(await hash(t),Date.now()).first();return !!session}
const getSettings=async db=>Object.fromEntries((await db.prepare('SELECT key,value FROM settings').all()).results.map(x=>[x.key,x.value]));
async function log(db,action,detail=''){await db.prepare('INSERT INTO audit_logs(action,detail) VALUES(?,?)').bind(action,detail).run()}
const arrayJSON=(v)=>{try{const a=JSON.parse(v||'[]');return Array.isArray(a)?a:[]}catch{return []}};
const heroDefaults={eyebrow:'A whole new snack experience',title:'Big crunch.\nLittle bites.',text:'Crispy like a chip, flaky like a croissant.',cta:'Explore the crunch',image:'',mobile:'',overlay:35};
function heroValue(v){try{return {...heroDefaults,...JSON.parse(v||'{}')}}catch{return {...heroDefaults}}}
const productMap=p=>({...p,price:cents(p.price_cents),compare_at:cents(p.compare_at_cents||0),components:arrayJSON(p.components),gallery:arrayJSON(p.gallery).filter(x=>typeof x==='string')});
async function catalogue(db,admin=false){const rows=(await db.prepare('SELECT * FROM products ORDER BY id').all()).results;const by=new Map(rows.map(p=>[p.id,p]));return rows.filter(p=>p.active!==-1&&(admin||p.active===1)).map(p=>{const c=arrayJSON(p.components);const stock=c.length?Math.min(...c.map(x=>{const q=by.get(x.id);return q?.active===1?Math.floor(q.stock/x.qty):0})):p.stock;return {...productMap(p),stock,own_stock:p.stock};});}
export async function onRequest({request,env,params}){
 if(request.method==='POST'&&request.headers.get('origin')&&request.headers.get('origin')!==new URL(request.url).origin)return error('Invalid origin',403); const db=env.DB;if(!db)return error('D1 binding DB is missing. See README.',503);
 const method=request.method;const path='/'+(params.path||[]).join('/');
 try{
  if(path==='/resend/webhook'&&method==='POST'){
   if(!env.RESEND_WEBHOOK_SECRET)return error('Webhook not configured',503);
   const id=request.headers.get('svix-id'),ts=request.headers.get('svix-timestamp'),sig=request.headers.get('svix-signature');if(!id||!ts||!sig||!Number.isFinite(Number(ts))||Math.abs(Date.now()/1000-Number(ts))>300)return error('Invalid webhook',403);
   const raw=await request.text();const secret=Uint8Array.from(atob(env.RESEND_WEBHOOK_SECRET.replace(/^whsec_/,'')),c=>c.charCodeAt(0));const key=await crypto.subtle.importKey('raw',secret,{name:'HMAC',hash:'SHA-256'},false,['sign']);const expected=btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(id+'.'+ts+'.'+raw)))));if(!sig.split(' ').some(v=>{const x=v.split(',')[1]||'';let diff=x.length^expected.length;for(let i=0;i<expected.length;i++)diff|=expected.charCodeAt(i)^(x.charCodeAt(i)||0);return diff===0;}))return error('Invalid signature',403);
   const event=JSON.parse(raw),status=String(event.type||'').replace(/^email\./,'');if(['sent','delivered','bounced','complained','failed','delivery_delayed','suppressed'].includes(status)&&event.data?.email_id){await db.prepare("UPDATE email_history SET status=?,updated_at=CURRENT_TIMESTAMP WHERE provider_id=? AND (status NOT IN ('delivered','bounced','complained','failed','suppressed') OR ? IN ('bounced','complained','failed','suppressed'))").bind(status,event.data.email_id,status).run();}return json({ok:true});
  }
  if(path==='/health')return json({ok:true,mode:'sandbox',gateway:'Billplz'});
  if(path==='/products'&&method==='GET')return json({products:await catalogue(db)});
  if(path==='/settings'&&method==='GET'){const s=await getSettings(db);return json({shipping_west:cents(s.shipping_west),shipping_east:cents(s.shipping_east),free_shipping_above:cents(s.free_shipping_above),store_name:s.store_name,hero:heroValue(s.hero),categories:arrayJSON(s.categories).filter(x=>typeof x==='string'),free_enabled:s.free_enabled==='1',sections:arrayJSON(s.sections).filter(x=>x&&typeof x==='object'&&!Array.isArray(x)),announcement:s.announcement||'A little nature in every ritual',support_email:s.support_email||'',support_phone:s.support_phone||''})}
  if(path==='/orders'&&method==='POST'){
   const b=await request.json();const items=Array.isArray(b.items)?b.items:[];
   for(const k of ['customer_name','email','phone','address','postcode','city'])if(!clean(b[k])||clean(b[k]).length>250)return error('Please provide valid '+k.replace('_',' '));
   if(!/^\S+@\S+\.\S+$/.test(clean(b.email)))return error('Invalid email');
   if(!['west','east'].includes(b.region)||items.length<1||items.length>30)return error('Invalid region or cart');
   const qtys=new Map();for(const i of items){const id=Number(i.id),qty=Number(i.qty);if(!Number.isInteger(id)||!Number.isInteger(qty)||qty<1||qty>99)return error('Invalid quantity');qtys.set(id,(qtys.get(id)||0)+qty)}
   const ids=[...qtys.keys()];const rows=await db.prepare(`SELECT * FROM products WHERE active=1 AND id IN (${ids.map(()=>'?').join(',')})`).bind(...ids).all();
   if(rows.results.length!==ids.length)return error('Some products are no longer available',409);
   let subtotal=0;for(const p of rows.results){if(!arrayJSON(p.components).length&&qtys.get(p.id)>p.stock)return error('Insufficient stock for '+p.name,409);subtotal+=p.price_cents*qtys.get(p.id)}
   const s=await getSettings(db);const shipping=s.free_enabled==='1'&&subtotal>=Number(s.free_shipping_above)?0:Number(b.region==='west'?s.shipping_west:s.shipping_east);
   const id='SNX-'+crypto.randomUUID().toUpperCase();
   const statements=[db.prepare('INSERT INTO orders(id,customer_name,email,phone,address,postcode,city,region,subtotal_cents,shipping_cents,total_cents) VALUES(?,?,?,?,?,?,?,?,?,?,?)').bind(id,...['customer_name','email','phone','address','postcode','city','region'].map(k=>clean(b[k])),subtotal,shipping,subtotal+shipping)];
   for(const p of rows.results)statements.push(db.prepare('INSERT INTO order_items(order_id,product_id,name,price_cents,quantity) VALUES(?,?,?,?,?)').bind(id,p.id,p.name+(p.variant_label?' — '+p.variant_label:''),p.price_cents,qtys.get(p.id)));
   if(!env.BILLPLZ_API_KEY||!env.BILLPLZ_COLLECTION_ID||!env.BILLPLZ_X_SIGNATURE_KEY)return error('Payment gateway not configured',503);
   try{await db.batch(statements)}catch(e){if(/stock|CHECK constraint/i.test(String(e)))return error('Insufficient inventory; refresh your bag',409);throw e;}
   const origin=new URL(request.url).origin;
   const form=new URLSearchParams({collection_id:env.BILLPLZ_COLLECTION_ID,email:clean(b.email),name:clean(b.customer_name),amount:String(subtotal+shipping),description:'SNACXX order '+id,callback_url:origin+'/api/billplz/callback',redirect_url:origin+'/payment/?order='+id});
   const response=await fetch('https://www.billplz-sandbox.com/api/v3/bills',{method:'POST',headers:{Authorization:'Basic '+btoa(env.BILLPLZ_API_KEY+':'),'Content-Type':'application/x-www-form-urlencoded'},body:form}).catch(()=>null);
   if(!response?.ok){await db.batch([db.prepare('UPDATE products SET stock=stock+COALESCE((SELECT SUM(quantity) FROM stock_reservations WHERE order_id=? AND product_id=products.id),0) WHERE id IN (SELECT product_id FROM stock_reservations WHERE order_id=?)').bind(id,id),db.prepare('DELETE FROM stock_reservations WHERE order_id=?').bind(id),db.prepare("UPDATE orders SET payment_status='failed' WHERE id=?").bind(id)]);return error('Payment gateway unavailable',502)}
   const bill=await response.json();await db.prepare('UPDATE orders SET payment_reference=? WHERE id=?').bind(bill.id,id).run();return json({order:{id,total:cents(subtotal+shipping),payment_url:bill.url}},201);
  }
  if(path.startsWith('/orders/')&&method==='GET'){
   const id=path.slice('/orders/'.length);const o=await db.prepare('SELECT id,total_cents,payment_status,fulfillment_status,created_at,tracking_number,courier FROM orders WHERE id=?').bind(id).first();return o?json({order:{...o,total:cents(o.total_cents),items:(await db.prepare('SELECT name,quantity,price_cents FROM order_items WHERE order_id=?').bind(id).all()).results}}):error('Order not found',404);
  }
  if(path==='/billplz/callback'&&method==='POST'){
   const f=new URLSearchParams(await request.text()); const sig=f.get('x_signature'); f.delete('x_signature');
   const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(env.BILLPLZ_X_SIGNATURE_KEY||''),{name:'HMAC',hash:'SHA-256'},false,['sign']);
   const raw=[...f].map(([k,v])=>k+v).sort((a,b)=>a.toLowerCase().localeCompare(b.toLowerCase())).join('|');
   const expected=Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(raw)))).map(x=>x.toString(16).padStart(2,'0')).join('');
   if(!env.BILLPLZ_X_SIGNATURE_KEY||sig!==expected)return error('Invalid signature',403);
   const o=await db.prepare('SELECT * FROM orders WHERE payment_reference=?').bind(f.get('id')).first(); if(!o)return error('Unknown bill',404);
   if(f.get('paid')==='true'&&Number(f.get('paid_amount'))===o.total_cents){const r=await db.prepare("UPDATE orders SET payment_status='paid',paid_at=CURRENT_TIMESTAMP WHERE id=? AND payment_status='pending'").bind(o.id).run();if(r.meta.changes)await notify(env,o,'Payment confirmed',new URL(request.url).origin);}
   return json({ok:true});
  }
  if(path.startsWith('/media/')&&method==='GET'){const obj=await env.MEDIA?.get(path.slice(7));if(!obj)return error('Not found',404);return new Response(obj.body,{headers:{'content-type':obj.httpMetadata.contentType,'x-content-type-options':'nosniff'}})}
  if(path==='/admin/login'&&method==='POST'){
   const b=await request.json();if(!env.ADMIN_PASSWORD||clean(b.password)!==env.ADMIN_PASSWORD)return error('Incorrect password',401);
   const token=random();await db.prepare('INSERT INTO admin_sessions(token_hash,expires_at) VALUES(?,?)').bind(await hash(token),Date.now()+8*3600000).run();
   return json({ok:true},200,{'set-cookie':`elx_admin=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`});
  }
  if(path==='/admin/logout'&&method==='POST'){const t=getCookie(request,'elx_admin');if(t)await db.prepare('DELETE FROM admin_sessions WHERE token_hash=?').bind(await hash(t)).run();return json({ok:true},200,{'set-cookie':'elx_admin=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0'})}
  if(path.startsWith('/admin/')){
   if(!await authed(request,db))return error('Please sign in',401);
   if(path==='/admin/upload'&&method==='POST'){const f=(await request.formData()).get('file');if(!f||!['image/jpeg','image/png','image/webp','image/gif','video/mp4'].includes(f.type)||f.size>25*1024*1024)return error('Unsupported media or exceeds 25 MB');const k=crypto.randomUUID();await env.MEDIA.put(k,f.stream(),{httpMetadata:{contentType:f.type}});return json({url:'/api/media/'+k+(f.type==='image/gif'?'?format=gif':'')})}
   if(path==='/admin/overview'&&method==='GET'){
    const stats=await db.prepare("SELECT COUNT(*) orders, COALESCE(SUM(CASE WHEN payment_status='paid' THEN total_cents ELSE 0 END),0) paid_cents, SUM(CASE WHEN payment_status='pending' THEN 1 ELSE 0 END) pending FROM orders").first();
    const inventory=await db.prepare('SELECT COUNT(*) products,COALESCE(SUM(stock),0) units, COALESCE(SUM(CASE WHEN stock<=low_stock_threshold THEN 1 ELSE 0 END),0) low_stock FROM products WHERE active=1').first();return json({stats:{...stats,...inventory,paid_total:cents(stats.paid_cents)}});
   }
   if(path==='/admin/products'&&method==='GET')return json({products:await catalogue(db,true)});
   if(path==='/admin/products/flags'&&method==='POST'){
    const b=await request.json(),id=Number(b.id);if(!Number.isSafeInteger(id)||id<1||!['active','featured'].includes(b.field)||typeof b.value!=='boolean')return error('Invalid product setting');
    const p=await db.prepare('SELECT id,name,variant_group FROM products WHERE id=? AND active<>-1').bind(id).first();if(!p)return error('Product not found',404);
    const field=b.field==='active'?'active':'featured',value=b.value?1:0;
    if(p.variant_group)await db.prepare(`UPDATE products SET ${field}=? WHERE variant_group=? AND active<>-1`).bind(value,p.variant_group).run();else await db.prepare(`UPDATE products SET ${field}=? WHERE id=? AND active<>-1`).bind(value,id).run();
    await log(db,'product_flag_updated',p.name+' '+field+' '+value);return json({ok:true});
   }
   if(path==='/admin/products/delete'&&method==='POST'){
    const b=await request.json(),id=Number(b.id);if(!Number.isSafeInteger(id)||id<1)return error('Invalid product');const all=(await db.prepare('SELECT * FROM products').all()).results,p=all.find(x=>x.id===id);if(!p)return error('Product not found',404);const ids=p.variant_group?all.filter(x=>x.variant_group===p.variant_group).map(x=>x.id):[id];if(all.some(x=>x.active!==-1&&!ids.includes(x.id)&&arrayJSON(x.components).some(c=>ids.includes(c.id))))return error('Remove this product from its linked bundles first',409);await db.batch(ids.map(i=>db.prepare('UPDATE products SET active=-1,featured=0 WHERE id=?').bind(i)));await log(db,'product_deleted',p.name);return json({ok:true});
   }
   if(path==='/admin/products/archive-options'&&method==='POST'){
    const b=await request.json(),ids=b.ids,group=clean(b.group);if(!group||!Array.isArray(ids)||!ids.length||ids.some(i=>!Number.isSafeInteger(i)))return error('Invalid options');const all=(await db.prepare('SELECT * FROM products').all()).results;if(ids.some(i=>!all.some(p=>p.id===i&&p.variant_group===group)))return error('Invalid option group');if(all.some(p=>p.active!==-1&&!ids.includes(p.id)&&arrayJSON(p.components).some(c=>ids.includes(c.id))))return error('Remove the option from linked bundles first',409);if(!b.check)await db.batch(ids.map(i=>db.prepare('UPDATE products SET active=-1,featured=0 WHERE id=?').bind(i)));return json({ok:true});
   }
   if(path==='/admin/products'&&method==='POST'){
    const b=await request.json();const name=clean(b.name),price=Math.round(Number(b.price)*100),stock=Number(b.stock);if(!name||name.length>120||!Number.isSafeInteger(price)||price<0||!Number.isInteger(stock)||stock<0)return error('Invalid product');
    const compare=Math.round(Number(b.compare_at||0)*100),threshold=Number(b.low_stock_threshold??5),weight=Number(b.weight_g??0);if(!Number.isSafeInteger(compare)||compare<0||!Number.isInteger(threshold)||threshold<0||!Number.isInteger(weight)||weight<0)return error('Invalid pricing or inventory fields');const image=clean(b.image);if(image&&!/^https:\/\//i.test(image)&&!/^\/(assets|api\/media)\//.test(image))return error('Image must use HTTPS or a local /assets/ path');const gallery=Array.isArray(b.gallery)?b.gallery.slice(0,30).filter(x=>typeof x==="string"&&/^(https:\/\/|\/api\/media\/|\/assets\/)/.test(x)):[];const group=clean(b.variant_group).slice(0,100),label=clean(b.variant_label).slice(0,100);if(Boolean(group)!==Boolean(label))return error('Provide both variation group and option label');const components=Array.isArray(b.components)?b.components:[];if(components.length>30||components.some(x=>!Number.isInteger(x.id)||!Number.isInteger(x.qty)||x.qty<1||x.qty>99||x.id===Number(b.id))||new Set(components.map(x=>x.id)).size!==components.length)return error('Invalid bundle components');if(components.length){const all=(await db.prepare('SELECT id,components FROM products').all()).results;if(components.some(x=>!all.some(y=>y.id===x.id&&!arrayJSON(y.components).length)))return error('Bundle components must be existing non-linked products');if(all.some(y=>arrayJSON(y.components).some(x=>x.id===Number(b.id))))return error('A bundle component cannot become a linked bundle');}const vals=[name,clean(b.subtitle),clean(b.description),price,stock,image,clean(b.badge),b.active?1:0,clean(b.sku).slice(0,80),clean(b.category).slice(0,80),compare,threshold,weight,b.featured?1:0,JSON.stringify(gallery),group,label,JSON.stringify(components)];
    if(b.id){await db.prepare('UPDATE products SET name=?,subtitle=?,description=?,price_cents=?,stock=?,image=?,badge=?,active=?,sku=?,category=?,compare_at_cents=?,low_stock_threshold=?,weight_g=?,featured=?,gallery=?,variant_group=?,variant_label=?,components=? WHERE id=?').bind(...vals,Number(b.id)).run()}
    else await db.prepare('INSERT INTO products(name,subtitle,description,price_cents,stock,image,badge,active,sku,category,compare_at_cents,low_stock_threshold,weight_g,featured,gallery,variant_group,variant_label,components) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(...vals).run();
    await log(db,'product_saved',name);return json({ok:true});
   }
   if(path==='/admin/emails'&&method==='GET'){
    const rows=(await db.prepare('SELECT id,order_id,kind,recipient,subject,status,provider_id,reason,created_at,updated_at FROM email_history ORDER BY id DESC LIMIT 500').all()).results;return json({emails:rows});
   }
   if(path==='/admin/emails/action'&&method==='POST'){
    const b=await request.json();const r=await db.prepare('SELECT * FROM email_history WHERE id=?').bind(Number(b.id)).first();if(!r)return error('Email not found',404);
    if(b.action==='preview')return json({html:r.html,text:r.body});
    if(b.action==='refresh'){if(!r.provider_id)return error('No provider reference');const resp=await fetch('https://api.resend.com/emails/'+encodeURIComponent(r.provider_id),{headers:{Authorization:'Bearer '+env.RESEND_API_KEY}});if(!resp.ok)return error('Could not retrieve delivery status',502);const data=await resp.json();await db.prepare('UPDATE email_history SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').bind(data.last_event||r.status,r.id).run();return json({ok:true});}
    if(b.action==='resend'){if(!r.recipient)return error('No email provided');await sendRecorded(env,{order_id:r.order_id,kind:r.kind,recipient:r.recipient,subject:r.subject,html:r.html,body:r.body});return json({ok:true});}return error('Invalid action');
   }
   if(path==='/admin/orders'&&method==='GET'){
    const orders=(await db.prepare('SELECT * FROM orders ORDER BY created_at DESC LIMIT 250').all()).results;
    const items=(await db.prepare('SELECT * FROM order_items WHERE order_id IN (SELECT id FROM orders ORDER BY created_at DESC LIMIT 250)').all()).results;
    return json({orders:orders.map(o=>({...o,total:cents(o.total_cents),subtotal:cents(o.subtotal_cents),shipping:cents(o.shipping_cents),items:items.filter(i=>i.order_id===o.id).map(i=>({...i,price:cents(i.price_cents)}))}))});
   }
   if(path==='/admin/orders/status'&&method==='POST'){
    const b=await request.json();const o=await db.prepare('SELECT * FROM orders WHERE id=?').bind(clean(b.id)).first();if(!o)return error('Order not found',404);
    if(!['unfulfilled','processing','shipped','delivered','cancelled'].includes(b.fulfillment_status))return error('Invalid status');
    if(o.payment_status!=='paid'&&!['unfulfilled','cancelled'].includes(b.fulfillment_status))return error('Unpaid orders cannot be fulfilled',409);
    await db.prepare('UPDATE orders SET fulfillment_status=?,courier=?,tracking_number=? WHERE id=?').bind(b.fulfillment_status,clean(b.courier),clean(b.tracking_number),o.id).run();if(b.fulfillment_status==='shipped'&&(o.fulfillment_status!=='shipped'||o.tracking_number!==clean(b.tracking_number)||o.courier!==clean(b.courier)))await notify(env,{...o,courier:clean(b.courier),tracking_number:clean(b.tracking_number)},'Order shipped',new URL(request.url).origin);if(b.fulfillment_status==='cancelled'&&o.fulfillment_status!=='cancelled')await notify(env,o,'Order cancelled',new URL(request.url).origin);await log(db,'fulfillment_updated',o.id+' '+b.fulfillment_status);return json({ok:true});
   }
   if(path==='/admin/settings'&&method==='POST'){
    const b=await request.json(), changes=[];
    for(const k of ['shipping_west','shipping_east','free_shipping_above'])if(b[k]!==undefined){const n=Math.round(Number(b[k])*100);if(!Number.isSafeInteger(n)||n<0)return error('Invalid shipping price');changes.push([k,String(n)])}
    for(const k of ['announcement','support_email','support_phone','free_enabled'])if(b[k]!==undefined)changes.push([k,clean(b[k]).slice(0,240)]);
    for(const k of ['sections','categories'])if(b[k]!==undefined){let v=b[k];if(typeof v==='string'){try{v=JSON.parse(v)}catch{return error('Invalid '+k)}}if(!Array.isArray(v))return error('Invalid '+k);if(k==='categories'&&v.some(x=>typeof x!=='string'||x.length>80))return error('Invalid category');if(k==='sections'&&v.some(x=>!x||typeof x!=='object'||!['video','promotion','featured','story'].includes(x.type)||typeof x.media!=='string'||(x.media&&!/^(https:\/\/|\/api\/media\/|\/assets\/)/.test(x.media))))return error('Invalid section media or type');const encoded=JSON.stringify(v);if(encoded.length>30000)return error('Too much content; shorten descriptions or remove sections');changes.push([k,encoded])}
    if(b.hero!==undefined){const h=b.hero;if(!h||typeof h!=='object'||Array.isArray(h))return error('Invalid hero');const out={};for(const k of ['eyebrow','title','text','cta','image','mobile']){out[k]=clean(h[k]);if(out[k].length>1000)return error('Hero field too long');}for(const k of ['image','mobile'])if(out[k]&&!/^(https:\/\/|\/api\/media\/|\/assets\/)/.test(out[k]))return error('Invalid banner URL');out.overlay=Number(h.overlay);if(!Number.isFinite(out.overlay)||out.overlay<0||out.overlay>85)return error('Invalid overlay');changes.push(['hero',JSON.stringify(out)])}
    if(changes.length)await db.batch(changes.map(([k,v])=>db.prepare('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').bind(k,v)));await log(db,'settings_updated');return json({ok:true});
   }
   if(path==='/admin/audit'&&method==='GET')return json({logs:(await db.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 80').all()).results});
  }
  return error('Not found',404);
 }catch(e){console.error(e);return error('Request could not be completed',500)}
}

async function sendRecorded(env,m){
 const db=env.DB;const row=await db.prepare("INSERT INTO email_history(order_id,kind,recipient,subject,html,body,status) VALUES(?,?,?,?,?,?,?) RETURNING id").bind(m.order_id,m.kind,m.recipient,m.subject,m.html,m.body,m.recipient?'queued':'skipped').first();
 if(!m.recipient){await db.prepare("UPDATE email_history SET reason='No email provided' WHERE id=?").bind(row.id).run();return;}
 let status='failed',reason='',provider=null;
 try{if(!env.RESEND_API_KEY||!env.EMAIL_FROM)throw Error('Email configuration missing');const r=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:'Bearer '+env.RESEND_API_KEY,'Content-Type':'application/json','Idempotency-Key':'snacxx-email-'+row.id},body:JSON.stringify({from:env.EMAIL_FROM,to:[m.recipient],subject:m.subject,text:m.body,html:m.html})});const d=await r.json();if(!r.ok||!d.id)throw Error(d.message||'Provider rejected request');status='sent';provider=d.id;}catch(e){reason=String(e.message).slice(0,500);}
 await db.prepare('UPDATE email_history SET status=?,reason=?,provider_id=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').bind(status,reason,provider,row.id).run();
}
async function notify(env,o,event,origin){try{
 const e=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));const money=n=>'RM '+(Number(n)/100).toFixed(2);const shipped=event==='Order shipped',cancelled=event==='Order cancelled';const items=(await env.DB.prepare('SELECT * FROM order_items WHERE order_id=?').bind(o.id).all()).results;const link=origin+'/track/?order='+encodeURIComponent(o.id);
 const title=shipped?'Your crunch is on its way!':cancelled?'Your order has been cancelled':'Payment received. Let the crunch begin!';
 const details=shipped?`<p>Courier: <b>${e(o.courier||'Not specified')}</b></p><p>Tracking number: <b>${e(o.tracking_number||'Not available')}</b></p>`:cancelled?'':`${items.map(i=>`<p>${e(i.name)} &times; ${e(i.quantity)} &mdash; ${money(i.price_cents*i.quantity)}</p>`).join('')}<p>Subtotal: ${money(o.subtotal_cents)}</p><p>Shipping: ${money(o.shipping_cents)}</p><p><b>Total paid: ${money(o.total_cents)}</b></p>`;
 const body=title+'\nOrder: '+o.id+'\n'+(shipped?'Courier: '+o.courier+'\nTracking: '+o.tracking_number:cancelled?'': 'Total paid: '+money(o.total_cents))+'\n'+link;
 const template=(heading,intro,detail)=>`<div style="background:#f5f1e8;padding:24px 10px;font-family:Arial,sans-serif;color:#302016"><table role="presentation" width="100%" style="max-width:560px;margin:auto;background:#fff;border-collapse:collapse"><tr><td style="background:#ffcc16;text-align:center;padding:22px"><img width="88" src="${e(origin)}/assets/logo.png" alt="SNACXX"><p style="font-size:11px;letter-spacing:3px">THE CRUNCH CLUB</p></td></tr><tr><td style="padding:30px"><p style="font-size:11px;letter-spacing:2px;color:#66765c">ORDER UPDATE</p><h1 style="font-size:29px;line-height:1.15">${heading}</h1><p>${intro}</p><div style="background:#faf7ef;padding:18px;overflow-wrap:anywhere"><p style="font-size:12px">ORDER REFERENCE<br>${e(o.id)}</p>${detail}</div><p style="text-align:center;margin:28px 0"><a href="${e(link)}" style="display:inline-block;background:#302016;color:white;padding:15px 24px;text-decoration:none;border-radius:24px">VIEW MY ORDER</a></p><p>Stay crunchy,<br><b>The SNACXX Team</b></p></td></tr><tr><td style="background:#302016;color:white;text-align:center;padding:20px;font-size:12px">SNACXX Factory Sdn Bhd<br>Automated order notification</td></tr></table></div>`;
 await sendRecorded(env,{order_id:o.id,kind:event,recipient:clean(o.email),subject:'SNACXX | '+event,body,html:template(title,'Hi '+e(o.customer_name)+', '+(shipped?'Your snacks have been shipped.':cancelled?'Your order has been cancelled. Contact our store for assistance.':'Thank you for shopping with us. We are getting your snacks ready.'),details)});
 if(!shipped&&!cancelled&&env.ORDER_EMAIL)await sendRecorded(env,{order_id:o.id,kind:'New paid order',recipient:env.ORDER_EMAIL,subject:'SNACXX | New paid order',body:'New paid order\n'+body,html:template('New paid order','A customer payment has been confirmed.',details)});
 }catch(e){console.error('Email recording failed',String(e));}}
