// ---- le coffre : tout reste sur l'appareil, chiffré si un code est choisi (AES-GCM, clé tirée du code par PBKDF2) ----
const KEY='encre-db',ITE=310000,b64=b=>{let s='';const u=new Uint8Array(b);for(let i=0;i<u.length;i+=8192)s+=String.fromCharCode(...u.subarray(i,i+8192));return btoa(s)},un64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
let CLE=null,SEL=null,file_=Promise.resolve(),enAtt=null;
const derive=async(code,sel)=>crypto.subtle.deriveKey({name:'PBKDF2',salt:sel,iterations:ITE,hash:'SHA-256'},await crypto.subtle.importKey('raw',new TextEncoder().encode(code),'PBKDF2',false,['deriveKey']),{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
async function chiffre(t,cle=CLE,sel=SEL){const iv=crypto.getRandomValues(new Uint8Array(12)),ct=await crypto.subtle.encrypt({name:'AES-GCM',iv},cle,new TextEncoder().encode(t));return JSON.stringify({app:'encre',coffre:1,sel:b64(sel),iv:b64(iv),ct:b64(ct)})}
async function dechiffre(o,cle){return new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:un64(o.iv)},cle,un64(o.ct)))}
const ecrit=t=>{try{localStorage.setItem(KEY,t);return true}catch{toast('Le téléphone refuse d’enregistrer. Fais une sauvegarde maintenant.');return false}};
// les écritures passent une par une, et seule la plus récente compte
function range(){if(bad||!S)return;const t=JSON.stringify({app:'encre',data:S});if(!CLE)return ecrit(t);const cle=CLE,sel=SEL;enAtt=t;file_=file_.then(async()=>{if(enAtt===null)return;const x=enAtt;enAtt=null;ecrit(await chiffre(x,cle,sel))}).catch(()=>toast('Enregistrement impossible'))}
async function poseCode(code){if(code){SEL=crypto.getRandomValues(new Uint8Array(16));CLE=await derive(code,SEL)}else CLE=SEL=null;range();await file_}
