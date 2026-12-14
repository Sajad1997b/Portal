// سرویس‌ورکر پنل. نسخه‌ی کش (BUILD) را ورک‌فلو portal موقع انتشار با هش کامیت جایگزین می‌کند؛ دستی عوضش نکنید.
// راهبرد: «اول شبکه، بعد کش». وقتی اینترنت هست همیشه نسخه‌ی تازه (با دور زدن کش مرورگر) گرفته می‌شود؛ کش فقط برای آفلاین است.
const B='__BUILD__',C='students-'+B,A=['./','index.html','manifest.webmanifest','icon-192.png','icon-512.png'];
self.addEventListener('install',e=>{e.waitUntil(caches.open(C).then(c=>Promise.all(A.map(u=>fetch(u,{cache:'reload'}).then(r=>r.ok&&c.put(u,r)).catch(()=>{})))));self.skipWaiting()});
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!=C).map(x=>caches.delete(x)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{const r=e.request,u=new URL(r.url);
 if(r.method!='GET'||u.origin!=location.origin||u.pathname.includes('/d/'))return; // داده‌ی رمزشده‌ی معرف‌ها هرگز کش نمی‌شود
 e.respondWith((async()=>{const c=await caches.open(C);
  try{const n=await fetch(u.href,{cache:'no-store'});if(n.ok)c.put(r,n.clone());return n}
  catch{return await c.match(r)||await c.match(r,{ignoreSearch:true})||Response.error()}})())});
