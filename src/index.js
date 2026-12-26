import { AwsClient } from "aws4fetch";
import { zipSync } from "fflate";
const DEFAULT_BRANCHES=["ADL Talang","ADL Karanganyar","ADL Brebes","ADL Tanglog","ADL Bumiayu","ADL Gumayun","Rizky Pustaka","ADL Kaligelang","ADL Kaliwungu","ADL Weleri","ADL Kedungwuni","ADL Bobotsari","ADL Ketanggungan","ADL Debong","ADL Mejasem","ADL Ajibarang","ADL Bandar","ADL Buaran"];
const BRANCH_CONFIG="__config/branches.json";
const H={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Methods":"GET,POST,OPTIONS","Access-Control-Allow-Headers":"Content-Type, X-Monitor-Token"};
const J=(x,s=200)=>new Response(JSON.stringify(x),{status:s,headers:{...H,"Content-Type":"application/json;charset=utf-8","Cache-Control":"no-store"}});
const clean=x=>String(x||"").trim().replace(/[^\p{L}\p{N}._ -]+/gu,"_").replace(/\s+/g,"_");
function c(e){return new AwsClient({accessKeyId:e.B2_KEY_ID,secretAccessKey:e.B2_APPLICATION_KEY||e.B2_KUNCI_APLIKASI,service:"s3",region:e.B2_REGION||e.B2_WILAYAH});}
function u(e,k=""){return e.B2_ENDPOINT.replace(/\/+$/,"")+"/"+(e.B2_BUCKET||e.B2_EMBER)+(k?"/"+k.split("/").map(encodeURIComponent).join("/"):"");}
async function s(e,k,method,body,headers={}){
  const attempts=method==="GET"?3:1;let lastError;
  for(let attempt=0;attempt<attempts;attempt++){
    try{const response=await c(e).fetch(u(e,k),{method,headers,body});
      if(response.ok||![408,429,500,502,503,504].includes(response.status)||attempt===attempts-1)return response;
      lastError=new Error("Backblaze sementara gagal (HTTP "+response.status+").");
      try{await response.body?.cancel()}catch{}
    }catch(err){lastError=err;if(attempt===attempts-1)throw err;}
    await new Promise(resolve=>setTimeout(resolve,250*(attempt+1)));
  }
  throw lastError||new Error("Gagal membaca penyimpanan Backblaze.");
}
const ADMIN_COOKIE="__Host-adl_admin",ADMIN_SESSION_SECONDS=8*60*60;
const ADMIN_PASSWORD_KEY="__config/admin-password.json";
const ADMIN_PBKDF2_ITERATIONS=210000;
function bytesToHex(bytes){return Array.from(new Uint8Array(bytes)).map(b=>b.toString(16).padStart(2,"0")).join("");}
function hexToBytes(hex){if(typeof hex!=="string"||!/^(?:[a-f0-9]{2})+$/i.test(hex))return null;return new Uint8Array(hex.match(/.{2}/g).map(v=>parseInt(v,16)));}
async function adminMac(secret,message){const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);return bytesToHex(await crypto.subtle.sign("HMAC",key,new TextEncoder().encode(message)));}
async function deriveAdminPassword(password,salt,iterations=ADMIN_PBKDF2_ITERATIONS){const material=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveBits"]);return bytesToHex(await crypto.subtle.deriveBits({name:"PBKDF2",salt,iterations,hash:"SHA-256"},material,256));}
async function getAdminCredentialUncached(env){
  // Gunakan credential tersimpan di Backblaze jika dapat dibaca.
  // Jika pembacaan gagal (mis. batas Class B), gunakan Secret ADMIN_PASSWORD
  // sebagai cadangan agar login dan validasi sesi tidak ikut terkunci.
  try {
    const r=await s(env,ADMIN_PASSWORD_KEY,"GET");
    if(r.ok){
      const d=await r.json();
      if(d&&d.algorithm==="PBKDF2-SHA256"&&typeof d.salt==="string"&&typeof d.hash==="string"&&Number.isInteger(d.iterations))return {mode:"pbkdf2",...d};
      if(env.ADMIN_PASSWORD)return {mode:"legacy",password:String(env.ADMIN_PASSWORD)};
      throw Error("Data kata sandi admin di Backblaze tidak valid dan Secret ADMIN_PASSWORD belum tersedia.");
    }
    if(r.status===404&&!env.ADMIN_PASSWORD)return null;
    if(env.ADMIN_PASSWORD)return {mode:"legacy",password:String(env.ADMIN_PASSWORD)};
    throw Error("Gagal membaca kata sandi admin dari Backblaze (HTTP "+r.status+") dan Secret ADMIN_PASSWORD belum tersedia.");
  } catch(err) {
    if(env.ADMIN_PASSWORD)return {mode:"legacy",password:String(env.ADMIN_PASSWORD)};
    throw err;
  }
}
async function getAdminCredential(env){
  const cached=await cacheGet(env,"admin-credential");
  if(cached){try{return await cached.json();}catch{}}
  const credential=await getAdminCredentialUncached(env);
  if(credential)await cachePut(env,"admin-credential","",J(credential),60);
  return credential;
}
async function verifyAdminPassword(input,credential){if(typeof input!=="string"||!credential||input.length>1024)return false;if(credential.mode==="legacy")return input===credential.password;const salt=hexToBytes(credential.salt);if(!salt||!Number.isInteger(credential.iterations)||credential.iterations<100000||credential.iterations>1000000)return false;const actual=hexToBytes(await deriveAdminPassword(input,salt,credential.iterations)),expected=hexToBytes(credential.hash);if(!actual||!expected||actual.length!==expected.length)return false;let diff=0;for(let i=0;i<actual.length;i++)diff|=actual[i]^expected[i];return diff===0;}
async function adminSessionRole(req,env){const cookies=req.headers.get("Cookie")||"",item=cookies.split(";").map(x=>x.trim()).find(x=>x.startsWith(ADMIN_COOKIE+"="));if(!item)return null;const parts=item.slice(ADMIN_COOKIE.length+1).split(".");if(parts.length!==3||!/^[0-9]+$/.test(parts[0])||!["main","limited"].includes(parts[1])||!/^[a-f0-9]{64}$/.test(parts[2]))return null;const exp=Number(parts[0]),now=Math.floor(Date.now()/1000);if(!Number.isSafeInteger(exp)||exp<=now||exp>now+ADMIN_SESSION_SECONDS)return null;const credential=await getAdminCredential(env);if(!credential)return null;const secret=credential.mode==="pbkdf2"?"adl-pbkdf2:"+credential.hash:credential.password;const expected=await adminMac(secret,"adl-admin-v2:"+parts[0]+":"+parts[1]);return parts[2]===expected?parts[1]:null;}async function adminSessionValid(req,env){return !!(await adminSessionRole(req,env));}
function adminOriginOK(req){return req.headers.get("Origin")===new URL(req.url).origin;}
function adminCookie(value,maxAge){return ADMIN_COOKIE+"="+value+"; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age="+maxAge;}
async function getBranches(e){
  const cached=await cacheGet(e,"branches");
  if(cached){try{return await cached.json();}catch{}}
  try{const r=await s(e,BRANCH_CONFIG,"GET");if(r.ok){const x=await r.json();if(Array.isArray(x.branches)&&x.branches.every(v=>typeof v==="string")){await cachePut(e,"branches","",J(x.branches),60);return x.branches;}}}catch{}
  return [...DEFAULT_BRANCHES];
}
async function saveBranches(e,branches){const r=await s(e,BRANCH_CONFIG,"PUT",JSON.stringify({branches,updatedAt:new Date().toISOString()}),{"Content-Type":"application/json"});if(r.ok)await cacheDelete(e,"branches");return r;}
async function upload(req,e){
  let f;
  try { f = await req.formData(); }
  catch { return J({ok:false,error:"Form upload tidak terbaca. Silakan pilih ulang file."},400); }

  const file=f.get("file"),branch=f.get("branch"),category=String(f.get("reportCategory")||""),note=String(f.get("note")||"").trim();
  if(!["SO Bulanan","Bukan SO"].includes(category))return J({ok:false,error:"Pilih jenis laporan: SO Bulanan atau Bukan SO."},400);
  let y,m,type;
  const current=jakartaPeriod();
  if(category==="SO Bulanan"){
    y=String(f.get("reportYear")||"");m=String(f.get("reportMonth")||"");
    if(!/^\d{4}$/.test(y)||!/^(0[1-9]|1[0-2])$/.test(m))return J({ok:false,error:"Pilih bulan dan tahun laporan SO terlebih dahulu."},400);
    if(y>current.year||(y===current.year&&m>current.month))return J({ok:false,error:"Bulan laporan SO tidak boleh melebihi bulan berjalan."},400);
    type=(y===current.year&&m===current.month)?"File SO":"SO Susulan";
  }else{y=current.year;m=current.month;type="Bukan SO";}
  if(!(file instanceof File))return J({ok:false,error:"File belum dipilih."},400);
  if(file.size<=0)return J({ok:false,error:"File kosong tidak boleh dikirim."},400);
  if(file.size>25*1024*1024)return J({ok:false,error:"Ukuran file maksimal 25 MB."},400);

  const branches=await getBranches(e);
  if(!branches.includes(branch))return J({ok:false,error:"Cabang tidak valid atau sudah dihapus. Muat ulang aplikasi Cabang."},400);

  const d=new Date();
  const k=`${y}/${m}/${clean(branch)}/${clean(type)}/${d.toISOString().replace(/[:.]/g,"-")}_${crypto.randomUUID()}_${clean(file.name)}`;

  // Simpan byte asli, lalu hitung checksum untuk memastikan isi tidak berubah.
  const bytes=await file.arrayBuffer();
  const originalHash=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)))
    .map(v=>v.toString(16).padStart(2,"0")).join("");

  const put=await s(e,k,"PUT",bytes,{"Content-Type":file.type||"application/octet-stream","x-amz-meta-adl-sha256":originalHash,"x-amz-meta-adl-category":category,"x-amz-meta-adl-note":clean(note).slice(0,180)});
  if(put.ok){await cacheDelete(e,"listing");await cacheDelete(e,"file",k);}
  if(!put.ok)return J({ok:false,verified:false,error:put.status===403
    ?"Backblaze menolak izin MENULIS (HTTP 403). Periksa Application Key: aktifkan writeFiles untuk bucket ADL."
    :"Backblaze gagal menerima file (HTTP "+put.status+"). File belum dinyatakan berhasil.",status:put.status},502);

  // Verifikasi dengan membaca ulang objek dari penyimpanan, bukan hanya percaya respons PUT.
  try {
    const check=await s(e,k,"GET");
    if(!check.ok)throw Error(check.status===403
      ?"Backblaze menolak izin MEMBACA ulang (HTTP 403). Application Key harus memiliki capability readFiles pada bucket ADL. Upload belum boleh dinyatakan berhasil."
      :"File tersimpan tetapi gagal dibaca ulang (HTTP "+check.status+"). Periksa izin readFiles dan koneksi Backblaze.");
    const saved=await check.arrayBuffer();
    if(saved.byteLength!==file.size)throw Error(`Ukuran file berubah: asli ${file.size} byte, tersimpan ${saved.byteLength} byte.`);
    const savedHash=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",saved)))
      .map(v=>v.toString(16).padStart(2,"0")).join("");
    if(savedHash!==originalHash)throw Error("Checksum berbeda. Isi file di penyimpanan tidak sama dengan file asli.");
  } catch(err) {
    // Pertahankan objek yang sudah diunggah. Jangan hapus otomatis saat
    // verifikasi baca-ulang gagal; admin dapat memeriksa dan memulihkannya.
    return J({
      ok:false,
      verified:false,
      key:k,
      size:file.size,
      sha256:originalHash,
      error:"FILE SUDAH DIKIRIM KE PENYIMPANAN, TETAPI BELUM TERVERIFIKASI. File dipertahankan dan tidak dihapus otomatis. "+err.message
    },502);
  }

  return J({
    ok:true,verified:true,key:k,receivedAt:d.toISOString(),
    size:file.size,sha256:originalHash,
    message:"Upload berhasil dan file sudah diverifikasi utuh.",category:type,period:y+"-"+m,statusAffectsSO:type==="File SO"
  });
}
function jakartaPeriod(date=new Date()){const p=new Intl.DateTimeFormat("en-CA",{timeZone:"Asia/Jakarta",year:"numeric",month:"2-digit"}).formatToParts(date);return{year:p.find(x=>x.type==="year").value,month:p.find(x=>x.type==="month").value};}
async function uploadSpecial(req,e){let form;try{form=await req.formData()}catch{return J({ok:false,error:"Form upload susulan tidak terbaca."},400)}const file=form.get("file"),branch=String(form.get("branch")||""),year=String(form.get("year")||""),month=String(form.get("month")||""),note=String(form.get("note")||"").trim();if(!(file instanceof File))return J({ok:false,error:"Pilih file terlebih dahulu."},400);if(file.size<=0||file.size>25*1024*1024)return J({ok:false,error:"Ukuran file harus 1 byte sampai 25 MB."},400);if(!/^\d{4}$/.test(year)||!/^(0[1-9]|1[0-2])$/.test(month))return J({ok:false,error:"Bulan dan tahun tidak valid."},400);if(!(await getBranches(e)).includes(branch))return J({ok:false,error:"Cabang tidak valid."},400);const d=new Date(),k=`${year}/${month}/${clean(branch)}/Berkas_Susulan/${d.toISOString().replace(/[:.]/g,"-")}_${crypto.randomUUID()}_${clean(file.name)}`,bytes=await file.arrayBuffer(),hash=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes))).map(v=>v.toString(16).padStart(2,"0")).join("");const put=await s(e,k,"PUT",bytes,{"Content-Type":file.type||"application/octet-stream","x-amz-meta-adl-sha256":hash,"x-amz-meta-adl-note":clean(note).slice(0,180)});if(!put.ok)return J({ok:false,error:"Gagal menyimpan berkas susulan (HTTP "+put.status+")."},502);await cacheDelete(e,"listing");await cacheDelete(e,"file",k);try{const r=await s(e,k,"GET");if(!r.ok)throw Error("Verifikasi baca gagal (HTTP "+r.status+").");const saved=await r.arrayBuffer();if(saved.byteLength!==file.size)throw Error("Ukuran file tidak cocok.");const h=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",saved))).map(v=>v.toString(16).padStart(2,"0")).join("");if(h!==hash)throw Error("Checksum tidak cocok.")}catch(err){return J({ok:false,verified:false,key:k,error:"File sudah disimpan tetapi belum terverifikasi dan tidak dihapus. "+err.message},502)}return J({ok:true,verified:true,key:k,size:file.size,period:year+"-"+month,message:"Berkas susulan tersimpan; Status SO tidak berubah."})}
// Cache isolate-local: tidak membutuhkan kartu, R2, KV, atau binding baru.
// Bersifat sementara per Worker isolate; Backblaze tetap menjadi sumber data utama.
const ADL_EDGE_CACHE = new Map();
function cacheKey(e,kind,key=""){
  return `${String(e.B2_BUCKET||"")}|${kind}|${String(key)}`;
}
async function cacheGet(e,kind,key=""){
  try{
    const id=cacheKey(e,kind,key), item=ADL_EDGE_CACHE.get(id);
    if(!item)return null;
    if(item.expires<=Date.now()){ADL_EDGE_CACHE.delete(id);return null;}
    return new Response(item.body.slice(0),{status:item.status,headers:item.headers});
  }catch{return null;}
}
async function cachePut(e,kind,key,response,seconds){
  try{
    const body=await response.clone().arrayBuffer();
    const id=cacheKey(e,kind,key);
    ADL_EDGE_CACHE.set(id,{body,status:response.status,headers:[...response.headers.entries()],expires:Date.now()+seconds*1000});
    // Batasi memori isolate; hapus entri tertua jika terlalu banyak.
    while(ADL_EDGE_CACHE.size>100){ADL_EDGE_CACHE.delete(ADL_EDGE_CACHE.keys().next().value);}
  }catch{}
}
async function cacheDelete(e,kind,key=""){
  try{ADL_EDGE_CACHE.delete(cacheKey(e,kind,key));}catch{}
}
async function list(e){
  const cached=await cacheGet(e,"listing");
  let x;
  if(cached){x=await cached.text();}
  else{
    const r=await s(e,"","GET");
    if(!r.ok)throw Error("Gagal membaca Backblaze (HTTP "+r.status+")");
    x=await r.text();
    await cachePut(e,"listing","",new Response(x,{headers:{"Content-Type":"application/xml"}}),60);
  }
  const a=[...x.matchAll(/<Contents>([\s\S]*?)<\/Contents>/g)];
  return a.map(z=>{let q=z[1],t=n=>{let m=q.match(new RegExp(`<${n}>([\\s\\S]*?)</${n}>`));return m?m[1]:""};let k=t("Key"),p=k.split("/");return{key:k,size:+t("Size")||0,modified:t("LastModified"),branch:(p[2]||"").replace(/_/g," "),reportType:(p[3]||"").replace(/_/g," "),name:p.slice(4).join("/")}}).filter(x=>/^\d{4}\/\d{2}\//.test(x.key));
}
function validFileKey(k){return typeof k==="string"&&/^\d{4}\/\d{2}\/[\p{L}\p{N}._ -]+\/[\p{L}\p{N}._ -]+\/.+$/u.test(k)&&!k.includes("..")&&!k.startsWith("__config/");}

const DEVICE_MONITOR_KEY = "__config/device-monitor.json";

function monitorText(v, max = 180) {
  return String(v ?? "").trim().slice(0, max);
}

function monitorDatabase(e) {
  return e.DB_MONITOR || e.DB_RUMAH_STATIONERY || null;
}

async function monitorEnsureTable(db) {
  await db.prepare(
    "CREATE TABLE IF NOT EXISTS device_monitor (id INTEGER PRIMARY KEY CHECK (id = 1), data_json TEXT NOT NULL, updated_at TEXT NOT NULL)"
  ).run();
}

async function monitorRead(e) {
  const db=monitorDatabase(e);
  if(db) {
    await monitorEnsureTable(db);
    const row=await db.prepare(
      "SELECT data_json FROM device_monitor WHERE id = 1"
    ).first();
    if(row && row.data_json) {
      const d=JSON.parse(row.data_json);
      return Array.isArray(d.devices)?d.devices:[];
    }

    // Migrasi otomatis dari penyimpanan B2 lama saat tabel D1 masih kosong.
    const old=await s(e,DEVICE_MONITOR_KEY,"GET");
    if(old.ok) {
      const d=await old.json();
      const devices=Array.isArray(d.devices)?d.devices:[];
      await monitorWrite(e,devices);
      return devices;
    }
    if(old.status===404)return [];
    if(old.status===403) {
      // D1 tetap dapat dipakai untuk perangkat baru meskipun riwayat lama B2 tidak bisa dibaca.
      // Riwayat lama tidak dihapus; hanya tidak dapat dimigrasikan tanpa izin readFiles.
      return [];
    }
    throw Error("Gagal membaca riwayat monitoring dari Backblaze (HTTP "+old.status+").");
  }

  const r=await s(e,DEVICE_MONITOR_KEY,"GET");
  if(r.status===404)return [];
  if(!r.ok)throw Error("Gagal membaca data monitoring dari penyimpanan (HTTP "+r.status+"). Periksa izin B2 atau pasang binding D1 DB_MONITOR.");
  const d=await r.json();
  return Array.isArray(d.devices)?d.devices:[];
}

async function monitorWrite(e,devices) {
  const payload=JSON.stringify({devices,updatedAt:new Date().toISOString()});
  const db=monitorDatabase(e);
  if(db) {
    await monitorEnsureTable(db);
    await db.prepare(
      "INSERT INTO device_monitor (id,data_json,updated_at) VALUES (1,?,?) " +
      "ON CONFLICT(id) DO UPDATE SET data_json=excluded.data_json,updated_at=excluded.updated_at"
    ).bind(payload,new Date().toISOString()).run();
    return;
  }

  const r=await s(e,DEVICE_MONITOR_KEY,"PUT",payload,{"Content-Type":"application/json"});
  if(!r.ok)throw Error("Gagal menyimpan data monitoring ke penyimpanan (HTTP "+r.status+").");
}

function monitorTokenOK(req, e) {
  const a = String(e.MONITOR_TOKEN || "");
  const b = String(req.headers.get("X-Monitor-Token") || "");
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++)
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function monitorHeartbeat(req, e) {
  let d;
  try { d = await req.json(); }
  catch { return J({ ok: false, error: "Data perangkat tidak valid." }, 400); }

  const deviceId = monitorText(d.deviceId, 100);
const selectedBranch = monitorText(d.branch, 100);

if (!deviceId || d.page !== "cabang")
  return J({ ok: false, error: "Identitas perangkat tidak valid." }, 400);

const branches = await getBranches(e);

if (selectedBranch && !branches.includes(selectedBranch))
  return J({ ok: false, error: "Cabang tidak terdaftar." }, 400);

const branch = selectedBranch || "Belum memilih cabang";

  const now = new Date().toISOString();
  const devices = await monitorRead(e);
  const brand = monitorText(d.brand, 80) || "Tidak diketahui";
  const model = monitorText(d.model, 120) || "Perangkat tidak teridentifikasi";
  const os = monitorText(d.os, 80) || "Tidak diketahui";
  const browser = monitorText(d.browser, 80) || "Tidak diketahui";
  const userAgent = monitorText(d.userAgent, 350);

  // deviceId menjadi identitas utama; fingerprint menyatukan catatan lama
  // saat ID browser perangkat yang sama pernah berubah.
  const fingerprint = x =>
    [x.brand, x.model, x.os, x.browser, x.userAgent]
      .map(v => monitorText(v, 350).toLowerCase())
      .join("|");
  const currentFingerprint = fingerprint({ brand, model, os, browser, userAgent });
  const old = devices.find(x => x.deviceId === deviceId) ||
    devices.find(x => x.userAgent && fingerprint(x) === currentFingerprint);

  const cf = req.cf || {};
  const item = {
    deviceId,
    branch,
    brand,
    model,
    os,
    browser,
    userAgent,
    // Wilayah perkiraan dari jaringan Cloudflare; alamat IP tidak disimpan.
    ipLocation: {
      city: monitorText(cf.city, 100),
      region: monitorText(cf.region, 100),
      country: monitorText(cf.country, 80),
      postalCode: monitorText(cf.postalCode, 20),
      latitude: monitorText(cf.latitude, 32),
      longitude: monitorText(cf.longitude, 32),
      timezone: monitorText(cf.timezone, 80),
      asn: Number.isFinite(Number(cf.asn)) ? Number(cf.asn) : null,
      organization: monitorText(cf.asOrganization, 160),
      colo: monitorText(cf.colo, 20)
    },
    firstSeen: old?.firstSeen || now,
    lastSeen: now
  };

  // Riwayat perangkat disimpan permanen: jangan menghapus perangkat
  // OFFLINE berdasarkan umur dan jangan membatasi jumlah catatan.
  // Satu deviceId tetap menghasilkan satu baris; ID lama yang cocok
  // melalui fingerprint diperbarui, bukan dibuat sebagai perangkat baru.
  const next = devices.filter(x =>
    x.deviceId !== deviceId &&
    (!old || x.deviceId !== old.deviceId) &&
    !(x.userAgent && fingerprint(x) === currentFingerprint)
  );

  next.push(item);

  await monitorWrite(e, next);
  return J({ ok: true, deviceId, lastSeen: now });
}

async function monitorDevices(req, e) {
  const role = await adminSessionRole(req, e);
  if (!role) return J({ ok: false, error: "Admin belum login." }, 401);
  if (role !== "main") return J({ ok: false, error: "Fitur Monitoring HP hanya untuk Admin Utama." }, 403);

  const devices = await monitorRead(e);
  devices.sort((a, b) =>
    String(b.lastSeen || "").localeCompare(String(a.lastSeen || ""))
  );

  return J({ ok: true, devices });
}


async function saveSOProgress(req,e){
 let d;try{d=await req.json()}catch{return J({ok:false,error:"Data progres tidak valid."},400)}
 const branch=String(d.branch||""),week=Number(d.week),done=Number(d.done),pending=Number(d.pending),total=Number(d.total),percent=Number(d.percent);
 if(!(await getBranches(e)).includes(branch))return J({ok:false,error:"Cabang tidak valid."},400);
 if(![2,3,4].includes(week)||![done,pending,total].every(Number.isSafeInteger)||done<1||pending<0||total!==done+pending||!Number.isFinite(percent)||Math.abs(percent-(done/total*100))>0.02)return J({ok:false,error:"Angka progres tidak valid."},400);
 if(String(d.fileName||"").length>180)return J({ok:false,error:"Nama file terlalu panjang."},400);
 const now=new Date(),period=jakartaPeriod(now),stamp=now.toISOString(),safeBranch=clean(branch),base=`so-progress/${period.year}-${period.month}/${safeBranch}/minggu-${week}`;
 const record={branch,year:period.year,month:period.month,week,done,pending,total,percent:Number(percent.toFixed(2)),fileName:String(d.fileName||""),cvCount:Number(d.cvCount)||0,adlCount:Number(d.adlCount)||0,unopnameCount:Number(d.unopnameCount)||pending,uploadedAt:stamp};
 const previous=await s(e,base+"/latest.json","GET");let old=null;if(previous.ok){try{old=await previous.json()}catch{}}
 const history={...record,previous:old?{done:old.done,pending:old.pending,total:old.total,percent:old.percent,uploadedAt:old.uploadedAt}:null};
 const hkey=base+"/history/"+stamp.replace(/[:.]/g,"-")+"_"+crypto.randomUUID()+".json";
 const hist=await s(e,hkey,"PUT",JSON.stringify(history),{"Content-Type":"application/json"});if(!hist.ok)return J({ok:false,error:"Gagal menyimpan riwayat progres."},502);
 const latest=await s(e,base+"/latest.json","PUT",JSON.stringify(record),{"Content-Type":"application/json"});if(!latest.ok)return J({ok:false,error:"Riwayat tersimpan, tetapi pembaruan progres terbaru gagal."},502);
 await cacheDelete(e,"listing");return J({ok:true,record,message:"Progres berhasil disimpan."});
}
async function listSOProgressKeys(e,prefix){
 const keys=[];let token="";
 for(let page=0;page<10;page++){
  const query="?list-type=2&prefix="+encodeURIComponent(prefix)+(token?"&continuation-token="+encodeURIComponent(token):"");
  const response=await c(e).fetch(u(e)+query,{method:"GET"});
  if(!response.ok)throw Error("Gagal membaca daftar progres Backblaze (HTTP "+response.status+").");
  const xml=await response.text(),unescapeXml=v=>v.replace(/&amp;/g,"&").replace(/&lt;/g,"<").replace(/&gt;/g,">").replace(/&quot;/g,'"').replace(/&apos;/g,"'");
  for(const match of xml.matchAll(/<Contents>[\s\S]*?<Key>([\s\S]*?)<\/Key>[\s\S]*?<\/Contents>/g)){const key=unescapeXml(match[1]);if(key.startsWith(prefix)&&key.endsWith("/latest.json"))keys.push(key);}
  const truncated=/<IsTruncated>true<\/IsTruncated>/.test(xml);if(!truncated)break;
  const m=xml.match(/<NextContinuationToken>([\s\S]*?)<\/NextContinuationToken>/);if(!m)break;token=unescapeXml(m[1]);
 }
 return keys;
}
async function getSOProgress(e){
 const period=jakartaPeriod(),prefix=`so-progress/${period.year}-${period.month}/`,keys=await listSOProgressKeys(e,prefix);
 const records=[];
 for(const key of keys){try{const r=await s(e,key,"GET");if(r.ok)records.push(await r.json())}catch{}}
 const branches=await getBranches(e);
 const byKey=new Map(records.map(x=>[String(x.branch)+"|"+Number(x.week),x]));
 const rows=[];
 for(const branch of branches){for(const week of [2,3,4]){
  const x=byKey.get(branch+"|"+week);
  rows.push(x||{branch,year:period.year,month:period.month,week,done:0,pending:0,total:0,percent:0,uploadedAt:null,fileName:"",submitted:false});
 }}
 rows.sort((a,b)=>branches.indexOf(a.branch)-branches.indexOf(b.branch)||Number(a.week)-Number(b.week));
 const submittedBranches=[...new Set(records.map(x=>x.branch))];
 return J({ok:true,year:period.year,month:period.month,period:period.year+"-"+period.month,branches,records:rows,submittedBranches:submittedBranches.length,submittedReports:records.length});
}


const GRAND_ARCHIVE_META="__config/grand-archives.json";
async function readGrandArchives(e){
 const r=await s(e,GRAND_ARCHIVE_META,"GET");
 if(r.status===404)return [];
 if(!r.ok)throw Error("Gagal membaca indeks Arsip SO Grand (HTTP "+r.status+").");
 const d=await r.json();return Array.isArray(d.records)?d.records:[];
}
async function writeGrandArchives(e,records){
 const r=await s(e,GRAND_ARCHIVE_META,"PUT",JSON.stringify({records,updatedAt:new Date().toISOString()}),{"Content-Type":"application/json"});
 if(!r.ok)throw Error("Gagal memperbarui indeks Arsip SO Grand (HTTP "+r.status+").");
}
async function saveGrandArchive(req,e){
 if(req.headers.get("Origin")!=="https://prosesmentahso.netlify.app")return J({ok:false,error:"Sumber aplikasi tidak diizinkan."},403);
 let form;try{form=await req.formData()}catch{return J({ok:false,error:"Form arsip tidak terbaca."},400)}
 const branch=String(form.get("branch")||"").trim(),dateStart=String(form.get("dateStart")||"").trim(),dateEnd=String(form.get("dateEnd")||"").trim(),raw=form.get("rawFile"),result=form.get("resultFile");
 const baseTotalRaw=String(form.get("baseTotal")??""),finalTotalRaw=String(form.get("finalTotal")??""),adjustmentsRaw=String(form.get("adjustments")||"[]"),resultDetailsRaw=String(form.get("resultDetails")||"[]"),signerName=String(form.get("signerName")||"").trim().slice(0,100),signatureFile=form.get("signatureFile"),signedSheet=form.get("signedSheet");
 let baseTotal=Number(baseTotalRaw),finalTotal=Number(finalTotalRaw),adjustments=[],resultDetails=[];
 try{adjustments=JSON.parse(adjustmentsRaw);resultDetails=JSON.parse(resultDetailsRaw)}catch{return J({ok:false,error:"Rincian SO Grand tidak terbaca."},400)}
 if(!Number.isFinite(baseTotal)||!Number.isFinite(finalTotal)||!Array.isArray(adjustments)||adjustments.length>100||!Array.isArray(resultDetails)||resultDetails.length>2500||resultDetailsRaw.length>900000)return J({ok:false,error:"Nominal atau rincian hasil selisih tidak valid atau terlalu besar."},400);
 resultDetails=resultDetails.map(x=>({kode:String(x?.kode||"").slice(0,80),nama:String(x?.nama||"").slice(0,220),selisih:Number(x?.selisih),satuan:String(x?.satuan||"").slice(0,40),harga:x?.harga===null?null:Number(x?.harga),jumlah:x?.jumlah===null?null:Number(x?.jumlah)}));
 if(resultDetails.some(x=>!x.kode||!Number.isFinite(x.selisih)||(x.harga!==null&&!Number.isFinite(x.harga))||(x.jumlah!==null&&!Number.isFinite(x.jumlah))))return J({ok:false,error:"Data barang hasil selisih tidak valid."},400);
 adjustments=adjustments.map(x=>({type:String(x?.type||""),description:String(x?.description||"").trim().slice(0,180),amount:Number(x?.amount)}));
 if(adjustments.some(x=>!['plus','minus'].includes(x.type)||!x.description||!Number.isFinite(x.amount)||x.amount<=0))return J({ok:false,error:"Setiap rincian harus memiliki jenis, keterangan, dan nominal positif."},400);
 const plus=adjustments.filter(x=>x.type==="plus").reduce((a,x)=>a+x.amount,0),minus=adjustments.filter(x=>x.type==="minus").reduce((a,x)=>a+x.amount,0);
 if(Math.abs((baseTotal+plus-minus)-finalTotal)>0.01)return J({ok:false,error:"Perhitungan nominal akhir tidak cocok dengan rincian penyesuaian."},400);
 if(!branch||!dateStart||!dateEnd||!(raw instanceof File)||!(result instanceof File)||!(signedSheet instanceof File))return J({ok:false,error:"Cabang, tanggal, dua file Excel, dan lembar pengesahan wajib ada."},400);
 const validDate=x=>/^\d{4}-\d{2}-\d{2}$/.test(x)&&!Number.isNaN(Date.parse(x+"T00:00:00Z"))&&new Date(x+"T00:00:00Z").toISOString().slice(0,10)===x;
 if(!validDate(dateStart)||!validDate(dateEnd)||dateEnd<dateStart)return J({ok:false,error:"Rentang tanggal SO Grand tidak valid."},400);
 if(!(await getBranches(e)).includes(branch))return J({ok:false,error:"Cabang tidak terdaftar."},400);
 const validExcel=f=>/\.(xlsx|xls)$/i.test(f.name||"")&&f.size>0&&f.size<=25*1024*1024;
 if(!validExcel(raw)||!validExcel(result))return J({ok:false,error:"Kedua file harus Excel .xls/.xlsx dengan ukuran maksimal 25 MB per file."},400);
 if((signatureFile!==null&&(!(signatureFile instanceof File)||signatureFile.type!=="image/png"||signatureFile.size<100||signatureFile.size>3*1024*1024))||!/^Lembar_Pengesahan_SO_Grand\.html$/i.test(signedSheet.name||"")||signedSheet.size<100||signedSheet.size>5*1024*1024)return J({ok:false,error:"File tanda tangan PNG atau lembar pengesahan tidak valid."},400);
 const now=new Date(),period=jakartaPeriod(now),id=crypto.randomUUID(),base=`${dateStart.slice(0,4)}/${dateStart.slice(5,7)}/${clean(branch)}/SO_Grand_Arsip/${id}`;
 const rawKey=base+"/mentahan_"+clean(raw.name),resultKey=base+"/hasil_"+clean(result.name),signatureKey=signatureFile?base+"/ttd_"+clean(signatureFile.name):null,signedSheetKey=base+"/lembar_pengesahan_"+clean(signedSheet.name);
 const putOne=async(file,key)=>{const bytes=await file.arrayBuffer(),hash=bytesToHex(await crypto.subtle.digest("SHA-256",bytes));const r=await s(e,key,"PUT",bytes,{"Content-Type":file.type||"application/octet-stream","x-amz-meta-adl-sha256":hash});if(!r.ok)throw Error("Gagal mengunggah "+file.name+" (HTTP "+r.status+").");const check=await s(e,key,"GET");if(!check.ok)throw Error("Verifikasi "+file.name+" gagal (HTTP "+check.status+").");const saved=await check.arrayBuffer();if(saved.byteLength!==file.size||bytesToHex(await crypto.subtle.digest("SHA-256",saved))!==hash)throw Error("Verifikasi isi "+file.name+" tidak cocok.");return {key,size:file.size,name:file.name};};
 let rawSaved=null,resultSaved=null,signatureSaved=null,signedSheetSaved=null;
 try{
  rawSaved=await putOne(raw,rawKey);resultSaved=await putOne(result,resultKey);if(signatureFile)signatureSaved=await putOne(signatureFile,signatureKey);signedSheetSaved=await putOne(signedSheet,signedSheetKey);
  const records=await readGrandArchives(e);
  const summary={branch,dateStart,dateEnd,baseTotal,addedTotal:plus,deductedTotal:minus,finalTotal,signerName,adjustments,resultDetails};
  const record={schemaVersion:2,id,branch,dateStart,dateEnd,period:dateStart+" s.d. "+dateEnd,createdAt:now.toISOString(),baseTotal,adjustments,resultDetails,addedTotal:plus,deductedTotal:minus,finalTotal,signerName,summary,signature:signatureSaved,signedSheet:signedSheetSaved,raw:rawSaved,result:resultSaved};
  records.unshift(record);await writeGrandArchives(e,records);
  await cacheDelete(e,"listing");return J({ok:true,record,message:"Arsip SO Grand tersimpan dan terverifikasi."});
 }catch(err){
  for(const k of [signedSheetSaved?.key,signatureSaved?.key,resultSaved?.key,rawSaved?.key])if(k){try{await s(e,k,"DELETE")}catch{}}
  return J({ok:false,error:err.message||"Gagal menyimpan arsip."},502);
 }
}
async function adminGrandArchives(req,e){
 if(!await adminSessionValid(req,e))return J({ok:false,error:"Admin belum login."},401);
 try{
  const records=await readGrandArchives(e);
  // Normalize metadata so the dashboard can display both schema-v2 records and older records.
  const normalized=records.map(rec=>{
   const m=rec.summary&&typeof rec.summary==="object"?rec.summary:rec;
   return {...rec,branch:rec.branch||m.branch||"",dateStart:rec.dateStart||m.dateStart||"",dateEnd:rec.dateEnd||m.dateEnd||"",baseTotal:rec.baseTotal??m.baseTotal??null,addedTotal:rec.addedTotal??m.addedTotal??null,deductedTotal:rec.deductedTotal??m.deductedTotal??null,finalTotal:rec.finalTotal??m.finalTotal??null,signerName:rec.signerName||m.signerName||"",adjustments:Array.isArray(rec.adjustments)?rec.adjustments:(Array.isArray(m.adjustments)?m.adjustments:[]),resultDetails:Array.isArray(rec.resultDetails)?rec.resultDetails:(Array.isArray(m.resultDetails)?m.resultDetails:[])};
  });
  return J({ok:true,records:normalized});
 }catch(err){return J({ok:false,error:err.message},502)}
}
async function deleteGrandArchive(req,e){
 let body;try{body=await req.json()}catch{return J({ok:false,error:"Permintaan hapus tidak valid."},400)}
 const id=String(body.id||"");if(!/^[0-9a-f-]{36}$/i.test(id))return J({ok:false,error:"ID arsip tidak valid."},400);
 let records;try{records=await readGrandArchives(e)}catch(err){return J({ok:false,error:err.message},502)}
 const rec=records.find(x=>x.id===id);if(!rec)return J({ok:false,error:"Arsip tidak ditemukan."},404);
 for(const item of [rec.raw,rec.result,rec.signature,rec.signedSheet].filter(Boolean)){
  if(!item?.key||!item.key.includes("/SO_Grand_Arsip/"))return J({ok:false,error:"Kunci arsip tidak valid; penghapusan dibatalkan."},400);
  const r=await s(e,item.key,"DELETE");if(!r.ok&&r.status!==404)return J({ok:false,error:"Gagal menghapus salah satu file arsip (HTTP "+r.status+")."},502);
  await cacheDelete(e,"file",item.key);
 }
 await writeGrandArchives(e,records.filter(x=>x.id!==id));await cacheDelete(e,"listing");
 return J({ok:true,message:"Kedua file arsip berhasil dihapus."});
}
export default {async fetch(req,e){if(req.method==="OPTIONS")return new Response(null,{status:204,headers:H});const url=new URL(req.url),p=url.pathname;if(p==="/api/health")return J({ok:true,storage:"Backblaze B2"});
try{
 if(p==="/api/monitor/heartbeat"&&req.method==="POST")
   return await monitorHeartbeat(req,e);

 if(p==="/api/monitor/devices"&&req.method==="GET")
   return await monitorDevices(req,e);

 if(p==="/api/branches"&&req.method==="GET")return J({branches:await getBranches(e)});
 if(p==="/api/so-progress"&&req.method==="POST")return await saveSOProgress(req,e);
 if(p==="/api/admin/so-progress"&&req.method==="GET"){
  if(!await adminSessionValid(req,e))return J({ok:false,error:"Admin belum login."},401);
  return await getSOProgress(e);
 }

 
if(p==="/api/daily-motivation"&&req.method==="GET"){
  return J({
    ok:false,
    error:"Motivasi AI sudah dinonaktifkan. Gunakan motivasi pilihan di halaman ADL CABANG."
  },410);
}

 if(p==="/api/admin/login"&&req.method==="POST")
{if(!adminOriginOK(req))return J({ok:false,error:"Origin tidak valid."},403);let credential;try{credential=await getAdminCredential(e)}catch(err){return J({ok:false,error:err.message},502)}if(!credential)return J({ok:false,error:"Kata sandi Admin Utama belum dikonfigurasi."},500);let data;try{data=await req.json()}catch{return J({ok:false,error:"Data login tidak valid."},400)}const input=typeof data.password==="string"?data.password:"";let role=null;if(await verifyAdminPassword(input,credential))role="main";else if(e.ADMIN_PASSWORD_LIMITED&&input===String(e.ADMIN_PASSWORD_LIMITED))role="limited";if(!role)return J({ok:false,error:"Kata sandi salah."},401);const secret=credential.mode==="pbkdf2"?"adl-pbkdf2:"+credential.hash:credential.password;const exp=String(Math.floor(Date.now()/1000)+ADMIN_SESSION_SECONDS),sig=await adminMac(secret,"adl-admin-v2:"+exp+":"+role);return new Response(JSON.stringify({ok:true,role,message:"Login admin berhasil."}),{headers:{...H,"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store","Set-Cookie":adminCookie(exp+"."+role+"."+sig,ADMIN_SESSION_SECONDS)}})}
 if(p==="/api/admin/check"&&req.method==="GET"){const role=await adminSessionRole(req,e);return J({ok:!!role,role});}
 if(p==="/api/admin/logout"&&req.method==="POST"){if(!adminOriginOK(req))return J({ok:false,error:"Origin tidak valid."},403);return new Response(JSON.stringify({ok:true}),{headers:{...H,"Content-Type":"application/json; charset=utf-8","Set-Cookie":adminCookie("",0),"Cache-Control":"no-store"}})}
 if(p.startsWith("/api/admin/")&&req.method==="POST"&&!await adminSessionValid(req,e))return J({ok:false,error:"Admin belum login."},401);
 if(p.startsWith("/api/admin/")&&req.method==="POST"&&!adminOriginOK(req))return J({ok:false,error:"Origin tidak valid."},403);
 if(p==="/api/admin/change-password"&&req.method==="POST"){
   let d;try{d=await req.json()}catch{return J({ok:false,error:"Data kata sandi tidak valid."},400)}
   const password=String(d.newPassword||""),confirmation=String(d.confirmPassword||"");
   if(password.length<8||password.length>128)return J({ok:false,error:"Kata sandi baru harus 8–128 karakter."},400);
   if(password!==confirmation)return J({ok:false,error:"Konfirmasi kata sandi tidak sama."},400);
   const salt=crypto.getRandomValues(new Uint8Array(16));const hash=await deriveAdminPassword(password,salt,ADMIN_PBKDF2_ITERATIONS);
   const record={algorithm:"PBKDF2-SHA256",iterations:ADMIN_PBKDF2_ITERATIONS,salt:bytesToHex(salt),hash,updatedAt:new Date().toISOString()};
   const saved=await s(e,ADMIN_PASSWORD_KEY,"PUT",JSON.stringify(record),{"Content-Type":"application/json"});
   if(!saved.ok)return J({ok:false,error:"Gagal menyimpan kata sandi baru ke Backblaze.",status:saved.status},502);
   return new Response(JSON.stringify({ok:true,message:"Kata sandi berhasil diubah. Silakan login kembali."}),{headers:{...H,"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store","Set-Cookie":adminCookie("",0)}});
 }
 if(p==="/api/admin/branches"&&req.method==="POST"){let d;try{d=await req.json()}catch{return J({ok:false,error:"Data tidak valid."},400)}const branches=await getBranches(e),name=String(d.name||"").trim().replace(/\s+/g," ");if(!name||name.length>80||/[<>]/.test(name))return J({ok:false,error:"Nama cabang harus 1–80 karakter."},400);const norm=x=>x.toLocaleLowerCase("id-ID");if(d.action==="add"){if(branches.some(b=>norm(b)===norm(name)))return J({ok:false,error:"Nama cabang sudah ada."},409);if(branches.length>=100)return J({ok:false,error:"Maksimal 100 cabang."},400);branches.push(name);}else if(d.action==="remove"){const i=branches.findIndex(b=>norm(b)===norm(name));if(i<0)return J({ok:false,error:"Cabang tidak ditemukan."},404);branches.splice(i,1);}else return J({ok:false,error:"Aksi tidak valid."},400);const r=await saveBranches(e,branches);if(!r.ok)return J({ok:false,error:"Gagal menyimpan daftar cabang di Backblaze.",status:r.status},502);return J({ok:true,branches,message:d.action==="add"?"Cabang ditambahkan.":"Cabang dihapus dari daftar."});}
 if(p==="/api/admin/delete-file"&&req.method==="POST"){let d;try{d=await req.json()}catch{return J({ok:false,error:"Data tidak valid."},400)}const key=d.key;if(!validFileKey(key))return J({ok:false,error:"Kunci berkas tidak valid."},400);const r=await s(e,key,"DELETE");if(!r.ok&&r.status!==404)return J({ok:false,error:"Backblaze gagal menghapus berkas.",status:r.status},502);await cacheDelete(e,"listing");await cacheDelete(e,"file",key);return J({ok:true,key,message:"Berkas dihapus dari penyimpanan."});}
 if(p==="/api/upload"&&req.method==="POST")return await upload(req,e);
 if(p==="/api/special-upload"&&req.method==="POST")return await uploadSpecial(req,e);
 if(p==="/api/admin/special-upload"&&req.method==="POST")return await uploadSpecial(req,e);
 if(p==="/api/so-status"&&req.method==="GET"){const current=jakartaPeriod(),year=url.searchParams.get("year")||current.year,month=url.searchParams.get("month")||current.month;if(!/^\d{4}$/.test(year)||! /^(0[1-9]|1[0-2])$/.test(month))return J({ok:false,error:"Periode tidak valid."},400);const prefix=`${year}/${month}/`,files=await list(e),norm=v=>String(v||"").replace(/_/g," ").replace(/\s+/g," ").trim().toLowerCase(),sent=new Set(files.filter(f=>String(f.key||"").startsWith(prefix)&&["file_so","file so","fileso","so_susulan","so susulan","sosusulan"].includes(String(f.reportType||"").trim().toLowerCase().replace(/\s+/g," "))).map(f=>norm(f.branch)));const branches=await getBranches(e);return J({ok:true,year,month,branches:branches.map(branch=>({branch,sent:sent.has(norm(branch))}))});}

 if(p==="/api/admin/so-final"&&req.method==="GET"){
  if(!await adminSessionValid(req,e))return J({ok:false,error:"Admin belum login."},401);
  let records=[];
  try{
    const r=await s(e,"__config/so-final-records.json","GET");
    if(r.ok){
      const d=await r.json();
      if(Array.isArray(d.records))records=d.records;
    }
    else if(r.status!==404)return J({ok:false,error:"Gagal membaca data SO Final."},502);
  }catch(err){
    return J({ok:false,error:"Gagal membaca data SO Final: "+err.message},500);
  }
  return J({ok:true,records});
 }

 if(p==="/api/admin/so-final"&&req.method==="POST"){
  let form;
  try{form=await req.formData();}
  catch{return J({ok:false,error:"Form SO Final tidak valid."},400);}

  const branch=String(form.get("branch")||"").trim();
  const start=String(form.get("periodStart")||"");
  const end=String(form.get("periodEnd")||"");
  const note=String(form.get("note")||"").trim();
  const files=form.getAll("files").filter(f=>f instanceof File&&f.size>0);

  if(!branch||!start||!end)return J({ok:false,error:"Cabang dan periode wajib diisi."},400);
  if(!/^\d{4}-(0[1-9]|1[0-2])$/.test(start)||!/^\d{4}-(0[1-9]|1[0-2])$/.test(end)||start>end)
    return J({ok:false,error:"Periode tidak valid."},400);
  if(note.length>3000)return J({ok:false,error:"Catatan maksimal 3000 karakter."},400);
  if(!files.length)return J({ok:false,error:"Pilih minimal satu berkas SO Final."},400);
  if(files.length>10)return J({ok:false,error:"Maksimal 10 berkas sekali unggah."},400);
  if(files.some(f=>f.size>25*1024*1024))return J({ok:false,error:"Ukuran setiap berkas maksimal 25 MB."},400);

  const branches=await getBranches(e);
  if(!branches.includes(branch))return J({ok:false,error:"Cabang tidak ditemukan."},400);

  const now=new Date();
  const year=String(now.getUTCFullYear());
  const month=String(now.getUTCMonth()+1).padStart(2,"0");
  const id=crypto.randomUUID();
  const uploaded=[];

  for(const file of files){
    const key=`${year}/${month}/${clean(branch)}/SO_Final/${now.toISOString().replace(/[:.]/g,"-")}_${crypto.randomUUID()}_${clean(file.name)}`;
    const r=await s(e,key,"PUT",file.stream(),{"Content-Type":file.type||"application/octet-stream"});
    if(!r.ok){
      return J({ok:false,error:"Gagal mengunggah "+file.name+". Berkas yang sudah berhasil diunggah mungkin masih tersimpan.",uploaded},502);
    }
    uploaded.push({key,name:file.name,size:file.size});
  }

  const recordsKey="__config/so-final-records.json";
  let records=[];
  try{
    const r=await s(e,recordsKey,"GET");
    if(r.ok){
      const d=await r.json();
      if(Array.isArray(d.records))records=d.records;
    }else if(r.status!==404)return J({ok:false,error:"Berkas terunggah, tetapi catatan lama gagal dibaca.",uploaded},502);
  }catch{
    return J({ok:false,error:"Berkas terunggah, tetapi catatan lama gagal dibaca.",uploaded},502);
  }

  const record={
    id,branch,periodStart:start,periodEnd:end,note,
    createdAt:now.toISOString(),files:uploaded
  };
  records.unshift(record);

  const saved=await s(e,recordsKey,"PUT",JSON.stringify({records}),{"Content-Type":"application/json"});
  if(!saved.ok)return J({ok:false,error:"Berkas terunggah, tetapi penyimpanan catatan gagal. Jangan unggah ulang sebelum diperiksa.",uploaded},502);

  return J({ok:true,record,message:"SO Final berhasil disimpan."});
 }


 if(p==="/api/admin/month-archive"&&req.method==="GET"){
   if(!await adminSessionValid(req,e))return J({ok:false,error:"Admin belum login."},401);
   const year=url.searchParams.get("year")||"",month=url.searchParams.get("month")||"";
   if(!/^\d{4}$/.test(year)||!/^(0[1-9]|1[0-2])$/.test(month))return J({ok:false,error:"Bulan dan tahun tidak valid."},400);
   const prefix=`${year}/${month}/`;
   const files=(await list(e)).filter(f=>String(f.key||"").startsWith(prefix));
   if(!files.length)return J({ok:false,error:"Tidak ada berkas pada bulan yang dipilih."},404);
   if(files.length>120)return J({ok:false,error:"Jumlah berkas bulan ini melebihi 120 file. Silakan unduh per cabang."},413);
   const total=files.reduce((n,f)=>n+(Number(f.size)||0),0);
   if(total>100*1024*1024)return J({ok:false,error:"Total ukuran bulan ini melebihi 100 MB. Silakan unduh per cabang."},413);
   const archive={};
   for(const f of files){
     const r=await s(e,f.key,"GET");
     if(!r.ok){let detail="";try{detail=(await r.text()).slice(0,300)}catch{}return J({ok:false,error:`Gagal mengambil ${f.name||f.key} (Backblaze HTTP ${r.status}). ${detail}`},502);}
     const bytes=new Uint8Array(await r.arrayBuffer());
     if(!bytes.length||(f.size&&bytes.length!==Number(f.size)))return J({ok:false,error:`Ukuran berkas tidak cocok: ${f.name||f.key}. Arsip dibatalkan; file asli tidak diubah.`},502);
     archive[f.key.slice(prefix.length)]=bytes;
   }
   const zipped=zipSync(archive,{level:0});
   const filename=`ADL_SO_${year}-${month}.zip`;
   return new Response(zipped,{status:200,headers:{...H,"Content-Type":"application/zip","Content-Disposition":`attachment; filename="${filename}"`,"Content-Length":String(zipped.byteLength),"Cache-Control":"no-store"}});
 }

 if(p==="/api/grand-archive/save"&&req.method==="POST")return await saveGrandArchive(req,e);
 if(p==="/api/admin/grand-archive"&&req.method==="GET")return await adminGrandArchives(req,e);
 if(p==="/api/admin/grand-archive/delete"&&req.method==="POST")return await deleteGrandArchive(req,e);
 if(p==="/api/inbox"){if(!await adminSessionValid(req,e))return J({ok:false,error:"Admin belum login."},401);let f=await list(e);f.sort((a,b)=>String(b.modified).localeCompare(String(a.modified)));return J({ok:true,files:f});}
 if(p==="/api/download"){
   const k=url.searchParams.get("key");
   if(!k||k.includes(".."))return new Response("Bad key",{status:400});
   // Buffer file sepenuhnya sebelum dikirim ke browser. Ini mencegah respons
   // sukses palsu ketika stream Backblaze terputus di tengah pengiriman.
   let last="Kesalahan tidak diketahui";
   const cachedFile=await cacheGet(e,"file",k);
   if(cachedFile)return new Response(cachedFile.body,{status:cachedFile.status,headers:cachedFile.headers});
   for(let attempt=1;attempt<=3;attempt++){
     let r;
     try{
       r=await s(e,k,"GET");
       if(!r.ok){let detail="";try{detail=(await r.text()).slice(0,500)}catch{}last="Backblaze HTTP "+r.status+(detail?" — "+detail:"");if(![408,429,500,502,503,504].includes(r.status)||attempt===3)return new Response(last,{status:r.status,headers:{...H,"Content-Type":"text/plain;charset=utf-8","Cache-Control":"no-store"}});}
       else {
         const expected=Number(r.headers.get("content-length")||0);
         const checksum=(r.headers.get("x-amz-meta-adl-sha256")||"").toLowerCase();
         const bytes=await r.arrayBuffer();
         if(expected>0&&bytes.byteLength!==expected)throw Error("Ukuran data dari Backblaze tidak lengkap (seharusnya "+expected+" byte, diterima "+bytes.byteLength+" byte).");
         if(bytes.byteLength===0)throw Error("Backblaze mengembalikan file kosong.");
         if(checksum){const actual=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes))).map(v=>v.toString(16).padStart(2,"0")).join("");if(actual!==checksum)throw Error("Checksum SHA-256 tidak cocok. File dipertahankan; unduhan dibatalkan demi keamanan.");}
         const h=new Headers(r.headers);for(const[a,b]of Object.entries(H))h.set(a,b);h.set("Cache-Control","public, max-age=3600");h.set("Content-Length",String(bytes.byteLength));
         const result=new Response(bytes,{status:200,headers:h});
         await cachePut(e,"file",k,result,3600);
         return result;
       }
     }catch(err){last=err.message||String(err);if(attempt===3)return new Response("File gagal dibaca utuh setelah 3 percobaan. "+last,{status:502,headers:{...H,"Content-Type":"text/plain;charset=utf-8","Cache-Control":"no-store"}});}
     await new Promise(resolve=>setTimeout(resolve,300*attempt));
   }
   return new Response("File gagal dibaca utuh. "+last,{status:502,headers:{...H,"Content-Type":"text/plain;charset=utf-8","Cache-Control":"no-store"}});
 }
}catch(err){return J({ok:false,error:err.message},500)}return e.ASSETS.fetch(req);}};