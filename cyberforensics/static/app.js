"use strict";
const $=s=>document.querySelector(s);
const state={user:null,view:"overview",request:0,caseId:null};
const labels={overview:"Overview",cases:"Case register",detail:"Case workspace",admin:"Administration"};
const subtitles={overview:"Investigation posture and evidence storage",cases:"Track authorized investigations",detail:"Evidence, custody and case history",admin:"Workspace access and audit trail"};
const editable=()=>state.user?.role!=="viewer";
function e(tag,props={},...children){
  const n=document.createElement(tag);
  for(const [k,v] of Object.entries(props)){
    if(k==="class")n.className=v;
    else if(k.startsWith("on"))n.addEventListener(k.slice(2),v);
    else if(k==="text")n.textContent=v;
    else if(k==="value")n.value=v;
    else if(k==="checked")n.checked=v;
    else if(k==="hidden")n.hidden=v;
    else n.setAttribute(k,String(v));
  }
  for(const child of children.flat(Infinity)){
    if(child==null)continue;
    n.append(child instanceof Node?child:document.createTextNode(String(child)));
  }
  return n;
}
function notice(message,error=false){
  const n=$("#feedback");n.hidden=false;n.className=error?"error":"";n.textContent=message;
}
function clearNotice(){$("#feedback").hidden=true}
async function api(path,body){
  const opts={credentials:"same-origin"};
  if(body!==undefined){
    opts.method="POST";
    opts.headers={"Content-Type":"application/json","X-CSRF-Token":state.user?.csrf||""};
    opts.body=JSON.stringify(body);
  }
  const r=await fetch("/api/"+path,opts);
  let data;
  try{data=await r.json()}catch{throw new Error("Unexpected server response")}
  if(!r.ok){
    if(r.status===401&&path!=="login"&&state.user){showLogin();throw new Error("Session expired. Sign in again.")}
    throw new Error(data.error||"Request failed");
  }
  return data;
}
function task(fn){return async ev=>{ev?.preventDefault();try{await fn(ev)}catch(err){notice(err.message,true)}}}
function button(text,fn,style="outline"){
  return e("button",{type:"button",class:style,onclick:task(fn)},text);
}
function badge(label){return e("span",{class:"badge "+label},label.replaceAll("_"," "));}
function table(headers,rows){
  if(!rows.length)return e("div",{class:"empty"},"No records match this view.");
  return e("div",{class:"scroll"},e("table",{},
    e("thead",{},e("tr",{},headers.map(h=>e("th",{scope:"col"},h)))),
    e("tbody",{},rows.map(row=>e("tr",{},row.map(value=>e("td",{},value??"—")))))));
}
function panel(title,sub,...contents){
  return e("section",{class:"panel"},e("header",{class:"panel-head"},e("div",{},e("h2",{},title),sub?e("p",{},sub):null)),...contents);
}
function label(text,node){return e("label",{},text,node)}
function input(name,props={}){return e("input",{name,...props})}
function select(name,values,selected="",empty=null){
  const n=e("select",{name},empty?e("option",{value:""},empty):null,values.map(v=>e("option",{value:v},v.replaceAll("_"," "))));
  n.value=selected;return n;
}
function formData(f){return Object.fromEntries(new FormData(f))}
function showLogin(){state.user=null;state.request++;$("#workspace").hidden=true;$("#login").hidden=false;if($("#modal").open)$("#modal").close()}
function showWorkspace(u){state.user=u;$("#login").hidden=true;$("#workspace").hidden=false;$("#adminNav").hidden=u.role!=="admin";$("#newCase").hidden=!editable();$("#account").textContent=u.username+" · "+u.role;setView("overview")}
function modal(title,body){const d=$("#modal");$("#modalContent").replaceChildren(e("div",{class:"modal-head"},e("h2",{},title),button("Close",()=>d.close())),body);if(!d.open)d.showModal()}
function field(name,value="",props={}){return input(name,{value,...props})}
function textarea(name,value="",props={}){const n=e("textarea",{name,...props});n.value=value;return n}
function metric(title,num,sub){return e("div",{class:"metric"},e("span",{},title),e("strong",{},num),e("small",{},sub))}
function size(n){return n>=1048576?(n/1048576).toFixed(2)+" MiB":n>=1024?(n/1024).toFixed(1)+" KiB":n+" B"}
async function setView(view){if(!state.user)return;state.view=view;const req=++state.request;$("#title").textContent=labels[view];$("#crumb").textContent=labels[view];$("#subtitle").textContent=subtitles[view];$("#nav").querySelectorAll("button").forEach(b=>b.classList.toggle("active",b.dataset.view===(view==="detail"?"cases":view)));$("#content").replaceChildren(e("div",{class:"empty"},"Loading…"));try{const content=await ({overview,cases,detail,admin})[view]();if(req===state.request)$("#content").replaceChildren(content)}catch(err){if(req===state.request){notice(err.message,true);$("#content").replaceChildren(e("div",{class:"empty"},"Unable to load this view."))}}}
function openCase(id){state.caseId=id;return setView("detail")}
function caseRows(d){return d.map(c=>[c.reference,c.title,c.lead,badge(c.status),c.evidence_count??"—",button("Open",()=>openCase(c.id),"small")])}
async function overview(){const d=await api("overview");return e("div",{},e("div",{class:"metrics"},metric("Open investigations",d.counts.open||0,"Active casework"),metric("In review",d.counts.review||0,"Pending disposition"),metric("Evidence items",d.evidence,"Stored files"),metric("Custody records",d.entries,"Hash-linked entries")),e("div",{class:"grid2"},panel("Evidence storage",size(d.bytes)+" of "+size(d.capacity),e("progress",{max:d.capacity,value:d.bytes,"aria-label":"Evidence capacity"}),e("p",{class:"muted"},"Files are stored as immutable database records through the application.")),panel("Case dispositions","Current investigation status",["open","review","closed"].map(s=>e("div",{class:"chart-row"},e("span",{},s),e("progress",{max:Math.max(1,...Object.values(d.counts)),value:d.counts[s]||0,"aria-label":s}),e("strong",{},d.counts[s]||0))))),panel("Recent investigations","Latest registered cases",table(["Reference","Case","Lead","Status","Evidence",""],caseRows(d.recent)),button("All cases",()=>setView("cases"))))}
async function cases(){let data=await api("cases");const filter=field("q","",{placeholder:"Search case or reference"}),result=e("div");const update=()=>{const q=filter.value.toLowerCase();result.replaceChildren(table(["Reference","Case","Lead","Status","Evidence",""],caseRows(data.filter(x=>[x.reference,x.title,x.lead,x.status].some(v=>v.toLowerCase().includes(q))))))};filter.addEventListener("input",update);update();return panel("Case register",data.length+" investigations",label("Search",filter),result)}
function newCase(){modal("Create investigation",e("form",{onsubmit:task(async ev=>{const r=await api("cases",formData(ev.target));$("#modal").close();notice("Case created.");await openCase(r.id)})},label("Case reference",field("reference","",{required:"",maxlength:100,placeholder:"LAB-001"})),label("Case title",field("title","",{required:"",maxlength:200})),label("Investigation lead",field("lead","",{required:"",maxlength:120})),label("Scope / description",textarea("description","",{maxlength:3000})),e("button",{class:"primary"},"Create case")))}
const base64File=async f=>{const a=new Uint8Array(await f.arrayBuffer());let b="";for(let i=0;i<a.length;i+=16384)b+=String.fromCharCode(...a.subarray(i,i+16384));return btoa(b)};
function acquire(cid){const file=input("file",{type:"file",required:""});const at=new Date(),local=new Date(at.getTime()-at.getTimezoneOffset()*60000).toISOString().slice(0,16);modal("Register evidence",e("form",{onsubmit:task(async ev=>{const f=file.files[0];if(!f||f.size>8388608)throw new Error("Select a file no larger than 8 MiB");const form=ev.target,submit=form.querySelector("button");submit.disabled=true;try{const d=formData(form);delete d.file;d.filename=f.name;d.base64=await base64File(f);d.acquired_at=new Date(d.acquired_at).toISOString();const r=await api("cases/"+cid+"/evidence",d);$("#modal").close();notice("Evidence registered · SHA-256 "+r.sha256);await openCase(cid)}finally{submit.disabled=false}})},e("p",{class:"muted"},"Use authorized copies only. The original is not modified. File content is not executed or previewed."),label("Evidence file (8 MiB max)",file),label("Acquisition source",field("source","",{required:"",maxlength:300})),label("Initial custodian",field("custodian","",{required:"",maxlength:120})),label("Acquired at (local time)",field("acquired_at",local,{type:"datetime-local",required:""})),label("Acquisition notes",textarea("notes","",{maxlength:3000})),e("button",{class:"primary"},"Register and hash")))}
function noteForm(title,submit,extra=[]){modal(title,e("form",{onsubmit:task(async ev=>{await submit(formData(ev.target));$("#modal").close();await openCase(state.caseId)})},extra,label("Reason / notes",textarea("note","",{required:"",maxlength:2000})),e("button",{class:"primary"},"Confirm")))}
async function downloadEvidence(id,note){const r=await fetch("/api/evidence/"+id+"/download",{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json","X-CSRF-Token":state.user.csrf},body:JSON.stringify({note})});if(!r.ok){const d=await r.json();throw new Error(d.error||"Download failed")}const url=URL.createObjectURL(await r.blob()),a=e("a",{href:url,download:"evidence-"+id+".evidence"});document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),5000);notice("Evidence export recorded. Treat exported bytes as untrusted.")}
function evidenceDetail(ev,closed){const body=e("div",{},e("h3",{},ev.filename),e("p",{class:"hash"},ev.sha256),e("div",{class:"detail-pair"},[["Size",size(ev.size)],["Custodian",ev.current_custodian],["Source",ev.source],["Acquired (UTC)",ev.acquired_at],["Registered by",ev.registered_by],["Registered at",ev.registered_at]].map(([k,v])=>e("div",{},e("small",{},k),v))),e("p",{class:"description"},ev.notes||"No notes"));if(editable())body.append(e("div",{class:"actions"},button("Verify SHA-256",async()=>{const r=await api("evidence/"+ev.id+"/verify",{});$("#modal").close();notice(r.valid?"Evidence bytes match the recorded digest.":"Integrity mismatch detected!",!r.valid);await openCase(ev.case_id)}),!closed?button("Transfer custody",()=>noteForm("Transfer custody",async d=>{await api("evidence/"+ev.id+"/transfer",d);notice("Custody transfer recorded.")},[label("New custodian",field("to","",{required:"",maxlength:120}))])):null,button("Export raw copy",()=>noteForm("Export evidence copy",d=>downloadEvidence(ev.id,d.note)))));modal("Evidence #"+ev.id,body)}
function describe(j){const d=j.details;switch(j.action){case "registered":return d.filename+" · SHA-256 "+d.sha256;case "transfer":return d.from+" → "+d.to+" · "+d.note;case "case_status":return d.from+" → "+d.to+" · "+d.note;case "verified":return d.valid?"Stored bytes match":"Integrity mismatch";case "case_created":return d.reference+" · "+d.title;default:return d.note||""}}
async function detail(){const cid=state.caseId,r=await api("cases/"+cid),c=r.case,closed=c.status==="closed";const actions=e("div",{class:"actions"},button("Back to cases",()=>setView("cases")),e("a",{href:"/api/cases/"+cid+"/report",download:"case-report-"+cid+".json"},"Export JSON report"),button("Print",()=>window.print()));
if(editable()){actions.append(button("Verify case integrity",async()=>{const v=await api("cases/"+cid+"/verify",{});notice(v.valid?"Ledger and all stored evidence hashes match.":"Integrity check failed: "+v.errors.join("; "),!v.valid)}));if(!closed)actions.append(button("Register evidence",()=>acquire(cid),"primary"),button("Add case note",()=>noteForm("Case note",async d=>{await api("cases/"+cid+"/note",d);notice("Note recorded.")})));const opts=["open","review","closed"].filter(x=>x!==c.status&&(state.user.role==="admin"||(x!=="closed"&&!closed)));if(opts.length)actions.append(button("Change status",()=>noteForm("Change case status",async d=>{await api("cases/"+cid+"/status",d);notice("Status updated.")},[label("Status",select("status",opts,opts[0]))])))}
return e("div",{},panel(c.reference+" · "+c.title,"Lead: "+c.lead,e("div",{class:"actions"},badge(c.status),badge(r.ledger_errors.length?"invalid":"valid"),e("span",{class:"muted"},r.ledger_errors.length?"Ledger mismatch":"Hash links internally consistent")),e("p",{class:"description"},c.description),actions,e("p",{class:"muted"},"Current journal head"),e("p",{class:"hash"},r.head)),panel("Evidence manifest",r.evidence.length+" registered items",table(["Evidence","Size","SHA-256","Custodian",""],r.evidence.map(ev=>[ev.filename,size(ev.size),e("span",{class:"hash"},ev.sha256),ev.current_custodian,button("Review",()=>evidenceDetail(ev,closed),"small")]))),panel("Chain of custody","Append-only journal · newest first",e("div",{class:"timeline"},[...r.journal].reverse().map(j=>e("div",{class:"note"},e("strong",{},"#"+j.seq+" · "+j.action.replaceAll("_"," ")),e("div",{class:"muted"},j.timestamp+" · "+j.actor+(j.evidence_id?" · Evidence #"+j.evidence_id:"")),e("p",{},describe(j)),e("p",{class:"hash"},j.entry_hash))))))}
async function admin(){const [users,audit]=await Promise.all([api("users"),api("audit")]);return e("div",{},panel("User access","Administrator, analyst and viewer",e("form",{class:"filters",onsubmit:task(async ev=>{await api("users",formData(ev.target));notice("User created.");await setView("admin")})},label("Username",field("username","",{required:"",maxlength:40})),label("Role",select("role",["viewer","analyst","admin"],"viewer")),label("Password",field("password","",{type:"password",required:"",minlength:12,maxlength:128,autocomplete:"new-password"})),e("button",{class:"primary"},"Add user")),table(["Username","Role","Created"],users.map(u=>[u.username,u.role,u.created_at]))),panel("Audit trail","Latest 500 entries",table(["Time","Actor","Action","Detail"],audit.map(a=>[a.timestamp,a.actor,a.action,a.detail]))))}
$("#loginForm").addEventListener("submit",async ev=>{ev.preventDefault();const form=ev.target,submit=form.querySelector("button");submit.disabled=true;$("#loginError").textContent="";try{showWorkspace(await api("login",formData(form)));form.reset()}catch(err){$("#loginError").textContent=err.message}finally{submit.disabled=false}});
$("#nav").addEventListener("click",ev=>{const b=ev.target.closest("button[data-view]");if(b){clearNotice();setView(b.dataset.view)}});
$("#refresh").addEventListener("click",()=>setView(state.view));$("#newCase").addEventListener("click",newCase);$("#logout").addEventListener("click",task(async()=>{await api("logout",{});showLogin()}));(async()=>{try{showWorkspace(await api("me"))}catch{showLogin()}})();
