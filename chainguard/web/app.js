"use strict";
const $ = id => document.getElementById(id);
let token = "", jobs = [], currentView = "overview", detailId = null, loading = false;
let toastTimer, repositoryLoading=false, repoFingerprint="";
const adviceStates=new Map();
const fmt = value => value ? new Date(value).toLocaleString(undefined,{month:"short",day:"numeric",hour:"2-digit",minute:"2-digit"}) : "—";
const el = (tag, text, cls) => {const node=document.createElement(tag); if(text!==undefined) node.textContent=String(text); if(cls) node.className=cls; return node;};
const pill = (text, cls="neutral") => el("span",text,"pill "+cls);
function toast(message,error=false){$("toast").textContent=message;$("toast").classList.toggle("bad",error);$("toast").hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>{$("toast").hidden=true;},5000);}
async function api(url, opts={}){
  const headers=new Headers(opts.headers||{});
  headers.set("Authorization","Bearer "+token);
  const response=await fetch(url,{...opts,headers,cache:"no-store"});
  if(!response.ok){let detail="Request failed ("+response.status+")";try{const data=await response.json();if(typeof data.detail==="string")detail=data.detail;}catch{}const err=new Error(detail);err.status=response.status;throw err;}
  return response.json();
}
function connected(on){
  $("locked").hidden=on;$("workspace").hidden=!on;$("logout").hidden=!on;
  $("connection").classList.toggle("online",on);$("connection").replaceChildren(el("i"),document.createTextNode(on?" Connected":" Disconnected"));
  if(!on){jobs=[];detailId=null;repoFingerprint="";adviceStates.clear();$("repository-list").replaceChildren();$("detail").close();$("new-scan").close();$("token").value="";}
}
function view(name){
  currentView=name;
  document.querySelectorAll(".view").forEach(node=>node.hidden=node.id!==name);
  document.querySelectorAll(".nav").forEach(node=>node.classList.toggle("active",node.dataset.view===name));
  const names={overview:"Overview",repositories:"Repositories",scans:"Scan history",policy:"Release policy",integration:"Integrations"};
  $("crumb").textContent=names[name];
  if(name==="repositories")refreshRepositories();
}
function outcome(job){return job.result?.outcome||job.status;}
function decisionPill(job){const value=outcome(job);return pill(value==="ALLOW"?"PASS":value==="DENY"?"BLOCKED":value.toUpperCase(),value==="ALLOW"?"allow":value==="DENY"?"deny":"neutral");}
function rows(body,list,history){
  body.replaceChildren();
  if(!list.length){const tr=el("tr"),td=el("td",history?"No scans match this filter.":"No scans yet. Submit a source ZIP or configure the GitHub App.","empty");td.colSpan=history?6:5;tr.append(td);body.append(tr);return;}
  for(const job of list){
    const row=el("tr",undefined,"clickable");
    row.tabIndex=0;
    row.setAttribute("aria-label","Inspect "+job.project);
    const open=()=>openDetail(job.id);
    row.addEventListener("click",open);row.addEventListener("keydown",event=>{if(event.key==="Enter"||event.key===" "){event.preventDefault();open();}});
    row.append(el("td",job.project));
    if(history)row.append(el("td",job.profile));
    row.append(el("td",job.environment),el("td",job.result?.finding_count??"—"));
    const decision=el("td");decision.append(decisionPill(job));row.append(decision,el("td",fmt(job.created_at)));body.append(row);
  }
}
function chart(pass,fail,wait){
  const total=pass+fail+wait;const complete=pass+fail;
  $("rate").textContent=complete?Math.round(pass/complete*100)+"%":"—";
  $("legend-pass").textContent=pass;$("legend-fail").textContent=fail;$("legend-wait").textContent=wait;
  const svg=document.createElementNS("http://www.w3.org/2000/svg","svg");svg.setAttribute("viewBox","0 0 142 142");
  const ring=(color,length,offset)=>{const c=document.createElementNS(svg.namespaceURI,"circle");for(const [k,v] of Object.entries({cx:71,cy:71,r:57,fill:"none",stroke:color,"stroke-width":14,"stroke-dasharray":length+" "+(358.142-length),"stroke-dashoffset":-offset}))c.setAttribute(k,v);svg.append(c);};
  ring("#29394d",358.142,0);
  let cumulative=0;
  if(total)for(const [value,color] of [[pass,"#4adeb5"],[fail,"#fb8792"],[wait,"#7892ae"]]){const n=value/total*358.142;if(n>0)ring(color,n,cumulative);cumulative+=n;}
  $("donut").querySelector("svg")?.remove();$("donut").prepend(svg);
}
function render(){
  const allowed=jobs.filter(j=>outcome(j)==="ALLOW").length,denied=jobs.filter(j=>outcome(j)==="DENY").length,pending=jobs.length-allowed-denied;
  $("total").textContent=jobs.length;$("allowed").textContent=allowed;$("denied").textContent=denied;$("pending").textContent=pending;
  chart(allowed,denied,pending);
  rows($("recent"),jobs.slice(0,5),false);
  const filter=$("filter").value;rows($("history"),jobs.filter(j=>filter==="all"||(filter==="pending"?["queued","running"].includes(j.status):outcome(j)===filter)),true);
}
async function refresh(){
  if(!token||loading)return;
  loading=true;
  try{const data=await api("/api/jobs");jobs=data.jobs;$("gh-state").textContent=data.github_configured?"Configured · see repositories":"Not configured";render();if(detailId&&$("detail").open)renderDetail(await api("/api/jobs/"+detailId));}
  catch(error){if(error.status===401){token="";connected(false);toast("Access token rejected.",true);}else toast(error.message,true);}
  finally{loading=false;}
}
function renderRepositories(repositories){
  const root=$("repository-list");
  root.replaceChildren();
  if(!repositories.length){
    const panel=el("div",undefined,"panel spaced");
    panel.append(el("h2","No approved repositories"),el("p","Configure the GitHub App and repository allowlist on the ChainGuard server."));
    root.append(panel);
    return;
  }
  for(const repo of repositories){
    const panel=el("div",undefined,"panel repo-panel");
    const header=el("div",undefined,"panel-title");
    const identity=el("div");
    identity.append(el("h2",repo.repository),el("small",repo.checked_at?"Last GitHub check: "+fmt(repo.checked_at):"Waiting for GitHub discovery"));
    header.append(identity,pill(repo.status,repo.status==="verified"?"allow":repo.status==="unavailable"?"deny":"neutral"));
    panel.append(header);
    if(!repo.branches.length){
      panel.append(el("p","No branch heads available. Check the installation and poller.","repo-empty"));
    }else{
      const data=repo.branches.map(branch=>{
        const sha=el("code",branch.commit.slice(0,12));
        sha.title=branch.commit;
        const actions=el("div",undefined,"repo-actions");
        if(branch.assessment){
          const open=el("button","View assessment","outline");
          open.addEventListener("click",()=>openDetail(branch.assessment.id));
          actions.append(open);
        }
        const rescan=el("button","Rescan","primary");
        rescan.disabled=!repo.can_scan||["queued","running"].includes(branch.assessment?.status);
        rescan.addEventListener("click",async()=>{
          rescan.disabled=true;
          try{
            const query=new URLSearchParams({repository:repo.repository,commit:branch.commit});
            const data=await api("/api/repositories/scan?"+query,{method:"POST"});
            toast(data.status==="completed"?"Recent assessment reused.":"Assessment requested.");
            repoFingerprint="";
            await refreshRepositories();
            await openDetail(data.id);
          }catch(error){toast(error.message,true);}
          finally{rescan.disabled=false;}
        });
        actions.append(rescan);
        return [branch.name,sha,branch.assessment?decisionPill(branch.assessment):pill("Not assessed"),
          fmt(branch.assessment?.created_at),actions];
      });
      panel.append(detailTable(["Branch","Commit SHA","Source assessment","Last assessment","Actions"],data));
    }
    root.append(panel);
  }
}
async function refreshRepositories(){
  if(!token||repositoryLoading||currentView!=="repositories")return;
  repositoryLoading=true;
  const requestingToken=token;
  try{
    const data=await api("/api/repositories");
    if(token!==requestingToken)return;
    const fingerprint=JSON.stringify(data.repositories);
    if(fingerprint!==repoFingerprint){renderRepositories(data.repositories);repoFingerprint=fingerprint;}
  }catch(error){
    if(token===requestingToken){$("repository-list").replaceChildren(el("p",error.message));repoFingerprint="";}
  }finally{repositoryLoading=false;}
}
function section(title,...children){const box=el("section",undefined,"detail-section");box.append(el("h3",title),...children);return box;}
function detailTable(headers,body){
  const wrap=el("div",undefined,"table-wrap detail-table");const table=el("table"),head=el("thead"),tr=el("tr");
  headers.forEach(h=>tr.append(el("th",h)));head.append(tr);table.append(head);
  const rowsEl=el("tbody");
  for(const row of body){const line=el("tr");for(const value of row){const cell=el("td");cell.append(value instanceof Node?value:document.createTextNode(String(value??"—")));line.append(cell);}rowsEl.append(line);}
  table.append(rowsEl);wrap.append(table);return wrap;
}
function renderAdvice(job){
  if(!job.result?.signed_evidence||!job.result?.findings?.length)return null;
  let state=adviceStates.get(job.id);
  if(!state){
    state={loading:true,consent:false,data:null,error:""};
    adviceStates.set(job.id,state);
    const currentToken=token;
    api("/api/jobs/"+job.id+"/remediation").then(data=>{
      if(token!==currentToken)return;
      state.data=data;
    }).catch(error=>{state.error=error.message;}).finally(()=>{
      state.loading=false;
      if(token===currentToken&&detailId===job.id&&$("detail").open)renderDetail(job);
    });
  }
  const block=el("div",undefined,"advisor-panel");
  block.append(el("p","AI correlates scanner evidence into prioritized remediation work items. It cannot change the security decision or authorize a release."));
  if(state.error)block.append(el("p",state.error,"error"));
  if(state.loading){block.append(el("p","Checking remediation evidence…"));return section("AI remediation",block);}
  const data=state.data;
  if(data?.plan){
    const plan=data.plan.plan;
    block.append(pill("AI advisory · human review required","neutral"),el("p",plan.summary));
    block.append(el("p",`${data.plan.finding_count} findings analyzed · ${data.plan.omitted_findings} omitted by input limit`,"muted small"));
    for(const item of plan.work_items){
      const card=el("div",undefined,"advisor-item");
      const head=el("div",undefined,"advisor-item-head");
      head.append(pill(item.priority,item.priority==="P0"?"deny":item.priority==="P1"?"high":"neutral"),el("b",item.title));
      card.append(head);
      const refs=el("div",undefined,"muted small");
      for(const id of item.finding_ids){
        const index=Number(id.slice(1))-1;
        const f=job.result.signed_evidence.payload.assessment.findings[index];
        refs.append(el("p",id+" · "+(f?.scanner||"")+" / "+(f?.rule||"")+(f?.file?" · "+f.file+(f.line?":"+f.line:""):"")));
      }
      card.append(refs,el("p",item.reason),el("h4","Recommended remediation"),el("p",item.remediation),el("h4","Verification"),el("p",item.verification));
      block.append(card);
    }
    const limits=el("ul");for(const value of plan.limitations)limits.append(el("li",value));
    block.append(el("h4","Limitations"),limits,el("p","Re-run the security assessment after applying fixes. AI advice is not signed security evidence.","muted small"));
  }else if(data?.available){
    const label=el("label",undefined,"advisor-consent"),check=el("input");
    check.type="checkbox";check.checked=state.consent;
    const button=el("button",state.pending?"Generating…":"Generate remediation plan","primary");
    button.disabled=state.pending||!state.consent;
    label.append(check,document.createTextNode(" Allow sending scanner rule IDs, severity, opaque location groups and dependency identifiers/versions to the configured OpenAI API. No source code, file paths or secret values are sent."));
    check.addEventListener("change",()=>{state.consent=check.checked;button.disabled=state.pending||!state.consent;});
    button.addEventListener("click",async()=>{
      if(!state.consent||state.pending)return;
      state.pending=true;state.error="";button.disabled=true;button.textContent="Generating…";
      const currentToken=token;
      try{
        const plan=await api("/api/jobs/"+job.id+"/remediation?consent=true",{method:"POST"});
        if(token!==currentToken)return;
        state.data={...data,plan};
      }catch(error){state.error=error.message;}
      finally{state.pending=false;if(token===currentToken&&detailId===job.id&&$("detail").open)renderDetail(job);}
    });
    block.append(label,button);
  }else{block.append(el("p","AI provider not configured. Security scans and policy remain fully operational.","muted small"));}
  return section("AI remediation",block);
}
function renderDetail(job){
  $("detail-title").textContent=job.project;$("detail-sub").textContent=job.environment+" · "+job.profile+" · "+fmt(job.created_at);
  const content=$("detail-content");content.replaceChildren();
  const summary=el("div",undefined,"detail-summary");summary.append(decisionPill(job),pill("Release not authorized"),el("span",job.result?.policy_version||"Analysis pending","muted small"));content.append(summary);
  if(job.source_sha){const digest=el("p");digest.append(el("code",job.source_sha));content.append(section("Source SHA-256",digest));}
  if(job.github)content.append(section("GitHub commit",el("code",job.github.commit)));
  if(!job.result){content.append(el("p","Waiting for the local worker to complete this job."));return;}
  const result=job.result,list=el("ul");
  for(const reason of result.reasons||[])list.append(el("li",reason));
  content.append(section("Policy explanation",list.childNodes.length?list:el("p","No blocking rule in the selected assessment profile.")));
  const coverage=result.coverage||{};
  content.append(section("Coverage",el("p",(result.technologies||[]).join(" · ")||"No technologies recorded"),
    el("p",`${coverage.files??0} files · ${coverage.code_files??0} code files · ${coverage.binary_files??0} binary files`),
    el("p",coverage.dependency_vulnerability_database?"Trivy report received; coverage not independently attested.":"No dependency CVE database used."),
    el("p",result.scope||"Analysis incomplete")));
  if(result.scans?.length)content.append(section("Scan stages",detailTable(["Scanner","Status","Findings","Evidence"],result.scans.map(s=>[s.scanner,pill(s.status,s.status==="complete"?"allow":"deny"),s.findings,
    s.diagnostic==="dependency_inventory_missing"?"Trivy completed; no resolved dependency inventory. Add a supported lockfile or pinned dependency manifest.":s.diagnostic?s.diagnostic.replaceAll("_"," "):Number.isInteger(s.packages)?s.packages+" packages across "+s.package_targets+" targets":"—"]))));
  if(result.findings?.length)content.append(section("Findings",detailTable(["Severity","Scanner / rule","Location","Dependency remediation"],result.findings.map(f=>[pill(f.severity,["CRITICAL","UNKNOWN"].includes(f.severity)?"deny":f.severity==="HIGH"?"high":"neutral"),f.scanner+" / "+f.rule,f.file?(f.file+(f.line?":"+f.line:"")):"Not recorded",f.package?`${f.package} ${f.installed_version??"(version unknown)"} → ${f.fixed_version??"no fix reported"}`:"—"]))));
  else content.append(section("Findings",el("p","No findings recorded in the available evidence.")));
  const advice=renderAdvice(job);if(advice)content.append(advice);
  if(result.signed_evidence){
    const button=el("button","Download signed assessment","outline");
    button.addEventListener("click",async()=>{
      try{const envelope=await api("/api/jobs/"+job.id+"/evidence");
        const a=el("a");const url=URL.createObjectURL(new Blob([JSON.stringify(envelope,null,2)],{type:"application/json"}));
        a.href=url;a.download="assessment-"+job.id+".json";a.click();setTimeout(()=>URL.revokeObjectURL(url),2000);
      }catch(error){toast(error.message,true);}
    });
    content.append(section("Signed assessment",el("p","Ed25519 · Source snapshot and assessment outcome bound to a local signing key."),button));
  }
  if(result.github_status)content.append(section("GitHub delivery",el("p",result.github_status)));
}
async function openDetail(id){try{const result=await api("/api/jobs/"+id);detailId=id;renderDetail(result);$("detail").showModal();}catch(error){toast(error.message,true);}}
$("login").addEventListener("submit",async event=>{
  event.preventDefault();token=$("token").value.trim();$("login-error").textContent="";
  const button=event.submitter;button.disabled=true;
  try{const data=await api("/api/jobs");jobs=data.jobs;$("gh-state").textContent=data.github_configured?"Configured · see repositories":"Not configured";$("token").value="";connected(true);view("overview");render();}
  catch(error){$("login-error").textContent=error.message;token="";}
  finally{button.disabled=false;}
});
$("logout").addEventListener("click",()=>{token="";connected(false);});
document.querySelectorAll(".nav").forEach(node=>node.addEventListener("click",()=>{if(token)view(node.dataset.view);}));
document.querySelectorAll("[data-go]").forEach(node=>node.addEventListener("click",()=>view(node.dataset.go)));
document.querySelectorAll(".launch").forEach(node=>node.addEventListener("click",()=>$("new-scan").showModal()));
document.querySelectorAll("[data-close]").forEach(node=>node.addEventListener("click",()=>$((node.dataset.close)).close()));
$("filter").addEventListener("change",render);
$("scan-form").addEventListener("submit",async event=>{
  event.preventDefault();
  const file=$("source").files[0];
  if(!file||file.size>10*1024*1024){toast("Select a ZIP archive up to 10 MB.",true);return;}
  const button=event.submitter;button.disabled=true;
  const params=new URLSearchParams({project:$("project").value.trim(),environment:$("environment").value,profile:$("profile").value});
  try{await api("/api/scans?"+params,{method:"POST",headers:{"Content-Type":"application/zip"},body:file});$("new-scan").close();$("scan-form").reset();view("scans");toast("Scan queued.");await refresh();}catch(error){toast(error.message,true);}finally{button.disabled=false;}
});
$("repo-refresh").addEventListener("click",()=>{repoFingerprint="";refreshRepositories();});
setInterval(refresh,2000);
setInterval(refreshRepositories,5000);
