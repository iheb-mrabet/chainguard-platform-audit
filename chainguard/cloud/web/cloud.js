"use strict";
const byId=id=>document.getElementById(id);
const show=(id,visible)=>{byId(id).hidden=!visible;};
const message=(value,success=false)=>{byId("status").textContent=value;byId("status").className=success?"status-success":"";};
const element=(tag,value,className)=>{
  const node=document.createElement(tag);
  if(value!==undefined)node.textContent=value;
  if(className)node.className=className;
  return node;
};
const views={
  overview:["Overview","Security operations","Repository evidence, security decisions and work that needs attention."],
  repositories:["Repositories","Repositories","Manage GitHub App access and source assessments."],
  assessments:["Assessments","Security assessments","Inspect commit-specific findings, evidence and remediation."],
  vulnerabilities:["Vulnerabilities","Vulnerability management","Track scanner findings and changes between default-branch assessments."],
  activity:["Activity","Workspace activity","Review repository and policy events."],
  teams:["Teams & access","Teams & access","Manage shared workspaces and member permissions."]
};
let scanRows=[],connectedRows=[],availableRows=[],scanLoaded=false,reposLoaded=false,selectedScan=null,detailVersion=0,refreshVersion=0,scanVersion=0,prVersion=0;
const selectedRepos=new Set();
let followTimer=null,followUntil=0,connectedPage=0,scanPage=0;
const REPO_PAGE_SIZE=15,SCAN_PAGE_SIZE=12;
function repairLanguage(file){
  const suffix=(file||"").split(".").pop().toLowerCase();
  return ({py:"python",js:"javascript",mjs:"javascript",cjs:"javascript",java:"java",c:"c",cpp:"cpp",cc:"cpp",cxx:"cpp"})[suffix];
}
let checksEnabled=false,findingFilter={id:null,query:"",severity:"all"};
let theme="light";
try{theme=localStorage.getItem("cg-console-theme")==="dark"?"dark":"light";}catch{}
function applyTheme(){
  document.documentElement?.setAttribute("data-theme",theme);
  const control=byId("theme-toggle"),next=theme==="dark"?"Light":"Dark";
  control.textContent=next+" theme";control.setAttribute("aria-label","Switch to "+next.toLowerCase()+" theme");
}
applyTheme();
byId("theme-toggle").addEventListener("click",()=>{
  theme=theme==="dark"?"light":"dark";
  try{localStorage.setItem("cg-console-theme",theme);}catch{}
  applyTheme();
});
const workspaceSelection=new URLSearchParams(location.search||"").get("workspace")||"";
let workspaceRole="owner",workspaceType="personal",githubConnected=false;
const canManage=()=>["owner","admin"].includes(workspaceRole);
const canScan=()=>["owner","admin","analyst"].includes(workspaceRole);
const repoManage=r=>canManage()&&(workspaceType==="personal"||r.admin===true);
let posture=null,postureVersion=0,posturePage=0,vulnerabilityVersion=0;
const severityNames=["CRITICAL","HIGH","MEDIUM","LOW","INFO","UNKNOWN"];
function stopFollow(){if(followTimer!==null)clearTimeout(followTimer);followTimer=null;}
function closeDetail(){stopFollow();selectedScan=null;findingFilter={id:null,query:"",severity:"all"};detailVersion++;byId("scan-detail").replaceChildren();show("scan-detail",false);}
function mobileNav(open){
  byId("sidebar").setAttribute("data-menu",open?"open":"closed");
  byId("nav-toggle").setAttribute("aria-expanded",String(open));
  byId("nav-toggle").textContent=open?"Close menu":"Menu";
}
byId("nav-toggle").addEventListener("click",()=>mobileNav(byId("nav-toggle").textContent==="Menu"));
function navigate(view){
  if(!Object.hasOwn(views,view))return;
  mobileNav(false);
  show("install",githubConnected&&canManage()&&view==="repositories");
  show("new-scan",canScan()&&view==="overview");
  if(view!=="assessments"&&selectedScan)closeDetail();
  if(view!=="repositories"){closePullRequests();closePolicy();}
  if(view!=="vulnerabilities")closeVulnerability();
  for(const name of Object.keys(views))show("view-"+name,name===view);
  for(const button of document.querySelectorAll("nav [data-view]")){
    if(button.dataset.view===view)button.setAttribute("aria-current","page");
    else button.removeAttribute("aria-current");
  }
  if(view==="teams")refreshTeam();
  if(view==="activity")refreshOperations();
  const [name,title,description]=views[view];
  byId("view-name").textContent=name;byId("page-title").textContent=title;byId("page-description").textContent=description;
}
function signedOut(){
  refreshVersion++;scanVersion++;postureVersion++;posture=null;posturePage=0;closeVulnerability();closeDetail();
  scanRows=[];connectedRows=[];availableRows=[];selectedRepos.clear();scanLoaded=false;reposLoaded=false;closePullRequests();closePolicy();connectedPage=0;scanPage=0;
  for(const id of ["connected","available","audit","recent","scans","posture-summary","posture-rank","posture-rows","coverage-overview","assessment-sequence","next-action"])byId(id).replaceChildren();
  if(byId("quick-dialog").open)byId("quick-dialog").close();
  byId("quick-results").replaceChildren();byId("quick-search").value="";
  show("quick-open",false);show("workspace",false);show("sidebar",false);show("account",false);show("breadcrumb",false);
  show("public-brand",true);show("login",true);
}
async function request(path,method="GET",payload){
  const options={method,credentials:"same-origin",headers:{"Accept":"application/json"}};
  if(workspaceSelection)options.headers["X-CG-Workspace"]=workspaceSelection;
  if(payload!==undefined){options.headers["Content-Type"]="application/json";options.body=JSON.stringify(payload);}
  const response=await fetch(path,options);
  if(response.status===401){signedOut();throw Error("Sign in to continue.");}
  if(!response.ok){const body=await response.json().catch(()=>({}));throw Error(typeof body.detail==="string"?body.detail:"Request failed.");}
  return response.json();
}
function entry(primary,secondary,action){
  const row=element("div",undefined,"entry"),label=element("div",primary,"entry-label");
  if(secondary)label.append(element("small",secondary));
  row.append(label);if(action)row.append(action);return row;
}
function empty(container,value){container.replaceChildren(element("p",value,"empty"));}
function button(label,fn,primary=false){
  const node=element("button",label,primary?"button":"quiet");node.type="button";
  node.addEventListener("click",async()=>{
    node.disabled=true;message("");
    try{await fn();}catch(e){message(e.message);}finally{node.disabled=false;}
  });
  return node;
}
function badge(value,tone){return element("span",value,"badge"+(tone?" "+tone:""));}
function active(s){return ["queued","running"].includes(s.status);}
function repairActive(p){return ["queued","generating","publish_queued","publishing"].includes(p.status);}
function follow(id){
  stopFollow();
  if(selectedScan!==id||Date.now()>=followUntil)return;
  followTimer=setTimeout(()=>{
    if(selectedScan!==id)return;
    if(document.hidden){follow(id);return;}
    scanDetails(id,false,true);
  },15000);
}
function outcome(s){return s.outcome||s.result?.outcome||s.status;}
function tone(value){
  if(["ALLOW","complete","completed","published","Connected","LOW"].includes(value))return "good";
  if(["DENY","error","failed","blocked","publish_failed","HIGH","CRITICAL","Unavailable"].includes(value))return "bad";
  if(["incomplete","queued","running","generating","publishing","publish_queued","review","MEDIUM"].includes(value))return "pending";
  return "";
}
const scannerDiagnostics={
  semgrep_source_coverage_gap:"Semgrep did not attest scanning every configured source target.",
  unsupported_source_language:"A recognized application language has no configured baseline SAST.",
  docker_unavailable:"Docker is unavailable on the scanner host. Start Docker and check WSL integration.",
  dependency_database_missing:"The offline Trivy database is missing. Provision the approved cached database.",
  dependency_database_failed:"Trivy could not use a required vulnerability database. Check database compatibility and permissions.",
  scanner_container_failed:"The approved scanner container could not start. Check its image and Docker configuration.",
  scanner_resource_limit:"The scanner was terminated, possibly by its resource limit.",
  scanner_execution_failed:"The scanner exited unsuccessfully. Check the worker and scanner configuration.",
  scanner_timeout:"The scanner exceeded its execution deadline.",
  scanner_invalid_report:"The scanner returned invalid or unsupported evidence.",
  scanner_report_limit:"The scanner output exceeded the evidence size limit.",
  scanner_configuration_invalid:"The scanner image or mount configuration is invalid.",
  dependency_inventory_missing:"Trivy completed successfully but found no resolved package inventory."
};
const dependencyGuidance={
  python:"Python: commit a resolved uv.lock, poetry.lock, Pipfile.lock, pylock.toml or pinned requirements.txt. Version ranges in pyproject.toml alone do not identify installed packages.",
  javascript:"JavaScript / TypeScript: commit the package-manager lockfile (npm, Yarn or pnpm).",
  jvm:"JVM: provide supported resolved Maven or Gradle dependency evidence; a build declaration alone may be insufficient offline.",
  go:"Go: commit go.mod and go.sum with resolved dependencies.",
  rust:"Rust: commit Cargo.lock for the assessed application.",
  dotnet:".NET: provide a supported resolved packages.lock.json or project.assets.json.",
  ruby:"Ruby: commit the resolved Gemfile.lock.",
  php:"PHP: commit composer.lock.",
  native:"Native C/C++: provide a supported resolved package inventory or assess a built artifact with its dependencies.",
  ros:"ROS: package.xml declares dependencies but is not a resolved runtime inventory. Provide dependency or built-artifact evidence.",
  other:"Additional ecosystem: provide a supported lockfile or assess the resolved built artifact."
};
function dependencyGap(stages){
  return stages.length===6&&new Set(stages.filter(s=>s.status==="complete").map(s=>s.scanner)).size===5&&
    stages.some(s=>s.scanner==="trivy"&&s.status==="incomplete"&&s.diagnostic==="dependency_inventory_missing")&&
    ["baseline-code","baseline-secrets","baseline-config","gitleaks","semgrep"].every(name=>stages.some(s=>s.scanner===name&&s.status==="complete"));
}
function date(value){if(!value)return "—";const parsed=new Date(value);return Number.isNaN(parsed.getTime())?"—":parsed.toLocaleString();}
function branch(value){return (value||"").replace(/^refs\/heads\//,"");}
function stats(){
  byId("metric-repos").textContent=reposLoaded?connectedRows.filter(r=>r.accessible).length:"—";
  for(const [id,predicate] of [["allow",s=>outcome(s)==="ALLOW"],["deny",s=>outcome(s)==="DENY"],["active",active]]){
    byId("metric-"+id).textContent=scanLoaded?scanRows.filter(predicate).length:"—";
  }
}
async function openScheduled(result){
  if(typeof result.id!=="string"||!result.id)throw Error("Server did not return an assessment identifier.");
  byId("scan-search").value="";byId("scan-filter").value="all";scanPage=0;
  navigate("assessments");
  await Promise.all([refreshScans(),refreshPosture()]);
  if(byId("workspace").hidden)return;
  message(result.duplicate?(active(result)?"Assessment already in progress. Tracking the active scan.":"Existing assessment opened."):"New assessment submitted. Tracking its progress.",true);
  await scanDetails(result.id,true);
}
function selectionState(){
  const target=byId("connect-selected");target.disabled=!selectedRepos.size;
  target.textContent="Connect selected ("+selectedRepos.size+")";
}
function visibleRepositories(){
  const query=byId("repo-search").value.trim().toLowerCase();
  return availableRows.filter(r=>r.full_name.toLowerCase().includes(query));
}
function renderAvailable(){
  const target=byId("available"),visible=visibleRepositories();
  target.replaceChildren(...visible.map(r=>{
    const row=element("div",undefined,"entry"),label=element("label",undefined,"select-repo"),check=element("input");
    check.type="checkbox";check.checked=selectedRepos.has(r.id);
    check.addEventListener("change",()=>{
      if(check.checked&&selectedRepos.size>=50){check.checked=false;message("Select up to 50 repositories at a time.");return;}
      if(check.checked)selectedRepos.add(r.id);else selectedRepos.delete(r.id);selectionState();
    });
    const details=element("div",r.full_name,"entry-label");details.append(element("small",[r.private?"Private repository":"Public repository",r.default_branch].filter(Boolean).join(" · ")));
    label.append(check,details);row.append(label);return row;
  }));
  if(!visible.length)empty(target,availableRows.length?"No repositories match your search.":"No additional authorized repositories. Manage the GitHub App access above, then refresh.");
  byId("available-count").textContent=availableRows.length?availableRows.length+" available":"";
  selectionState();
}
async function connectSelection(){
  if(!selectedRepos.size)return;
  const target=byId("connect-selected"),ids=[...selectedRepos];
  target.disabled=true;message("");
  try{
    await request("/api/repositories/connect","POST",{repository_ids:ids,pr_checks_enabled:byId("auto-pr").checked});
    selectedRepos.clear();byId("repository-onboarding").open=false;await refresh();
    message(ids.length+(ids.length===1?" repository":" repositories")+" connected.",true);
  }catch(e){message(e.message);}finally{selectionState();}
}
function closePolicy(){byId("policy-panel").replaceChildren();show("policy-panel",false);}
function closePullRequests(){prVersion++;byId("pull-request-panel").replaceChildren();show("pull-request-panel",false);}
async function openPullRequests(repo){
  closePolicy();  const version=++prVersion,target=byId("pull-request-panel");show("pull-request-panel",true);
  target.replaceChildren(element("p","Loading open pull requests…"));target.focus();target.scrollIntoView({block:"start"});
  try{
    const result=await request("/api/repositories/"+encodeURIComponent(repo.id)+"/pull-requests");
    if(version!==prVersion)return;
    const heading=element("div",undefined,"section-title"),label=element("div");
    label.append(element("h2","Open pull requests"),element("p",repo.full_name+" · Immutable pull-request heads","muted"));
    const controls=element("div",undefined,"actions");controls.append(button("Refresh",()=>openPullRequests(repo)),button("Close",()=>closePullRequests()));heading.append(label,controls);target.replaceChildren(heading);
    const rows=result.pull_requests;
    for(const pr of rows){
      const actions=element("div",undefined,"actions");
      if(pr.fork)actions.append(badge("Fork","pending"));
      if(pr.draft)actions.append(badge("Draft","pending"));
      if(canScan())actions.append(button("Scan PR",async()=>openScheduled(await request("/api/repositories/"+encodeURIComponent(repo.id)+"/pull-requests/"+encodeURIComponent(pr.number)+"/scan","POST")),true));
      if(/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo.full_name)&&Number.isSafeInteger(pr.number)&&pr.number>0){
        const link=element("a","View on GitHub","quiet");link.href="https://github.com/"+repo.full_name+"/pull/"+pr.number;link.rel="noopener noreferrer";link.target="_blank";actions.append(link);
      }
      target.append(entry("#"+pr.number+" "+pr.title,[pr.commit.slice(0,12),branch(pr.branch)].join(" · "),actions));
    }
    if(!rows.length)target.append(element("p","No open pull requests.","empty"));
  }catch(e){if(version===prVersion){target.replaceChildren(element("p","Pull requests unavailable."),button("Close",()=>closePullRequests()));message(e.message);}}
}
function openPolicy(repo){
  closePullRequests();
  const panel=byId("policy-panel"),head=element("div",undefined,"section-title"),label=element("div");
  label.append(element("h2","Repository security policy"),element("p",repo.full_name,"muted"));
  head.append(label,button("Close",closePolicy));panel.replaceChildren(head);
  const current=repo.policy_profile||"standard",revision=repo.policy_revision||1;
  panel.append(metadata([["Current profile",current],["Revision",String(revision)]]),
    element("p","Both profiles require complete scanner evidence and block secrets, unknown, high and critical findings. Strict also blocks medium-severity findings."),
    element("p","A policy change queues a new default-branch assessment. Existing GitHub statuses remain in effect until that commit is reassessed; review open PRs before merging.","muted"));
  const next=current==="strict"?"standard":"strict";
  const change=button("Apply "+next+" and reassess",async()=>{
    if(!window.confirm("Change this repository's security policy? Previous signed assessments remain unchanged. The new assessment will use the selected policy."))return;
    const job=await request("/api/repositories/"+encodeURIComponent(repo.id)+"/policy","POST",{profile:next,revision});
    await refresh();await openScheduled(job);
  },true);
  panel.append(change);show("policy-panel",true);panel.focus();panel.scrollIntoView({block:"start"});
}
function renderConnected(){
  const target=byId("connected"),query=byId("connected-search").value.trim().toLowerCase(),filter=byId("connected-filter").value||"all";
  const rows=connectedRows.filter(r=>(r.full_name||r.id).toLowerCase().includes(query)&&
    (filter==="all"||(filter==="enabled"&&r.accessible&&r.pr_checks_enabled)||(filter==="disabled"&&r.accessible&&!r.pr_checks_enabled)||(filter==="unavailable"&&!r.accessible)));
  const last=Math.max(0,Math.ceil(rows.length/REPO_PAGE_SIZE)-1);
  connectedPage=Math.min(connectedPage,last);
  const offset=connectedPage*REPO_PAGE_SIZE;
  target.replaceChildren(...rows.slice(offset,offset+REPO_PAGE_SIZE).map(repositoryRow));
  if(!rows.length)empty(target,connectedRows.length?"No connected repositories match your filters.":"No repositories connected.");
  byId("connected-count").textContent=rows.length?(offset+1)+"–"+Math.min(offset+REPO_PAGE_SIZE,rows.length)+" of "+rows.length+" connected":"0 repositories";
  byId("connected-prev").disabled=connectedPage===0;
  byId("connected-next").disabled=connectedPage>=last;
}
function repositoryRow(r){
  const row=element("article",undefined,"entry repository-row"),info=element("div",undefined,"entry-label"),name=element("div",undefined,"repository-name");
  name.append(element("strong",r.accessible?r.full_name:"Repository "+r.id),
    badge(r.accessible?"Connected":"Unavailable",r.accessible?"good":"bad"));
  info.append(name,element("small",r.accessible?[r.private?"Private":"Public",r.default_branch?"Branch: "+r.default_branch:"",
    r.pr_checks_enabled?"PR scans on":"PR scans off",r.default_monitor_enabled?"Branch monitor on":"Branch monitor off","Policy: "+(r.policy_profile||"standard")].filter(Boolean).join(" · "):"Access revoked or unavailable"));
  row.append(info,repoActions(r));return row;
}
function repoActions(r){
  const actions=element("div",undefined,"actions"),manage=element("details",undefined,"repo-management");
  const controls=element("div",undefined,"actions management-actions");
  manage.append(element("summary","Manage","quiet"),controls);
  if(r.accessible){
    const rules=element("a","GitHub rules","quiet");if(repoManage(r)&&/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(r.full_name)){rules.href="https://github.com/"+r.full_name+"/settings/rules";rules.target="_blank";rules.rel="noopener noreferrer";controls.append(rules);}
    if(canScan())actions.append(button("Scan",async()=>openScheduled(await request("/api/repositories/"+encodeURIComponent(r.id)+"/scan","POST")),true));
    actions.append(button("Pull requests",()=>openPullRequests(r)));
    if(repoManage(r)){
    controls.append(button("Policy",()=>openPolicy(r)));
    controls.append(button(r.default_monitor_enabled?"Disable branch monitoring":"Monitor default branch",async()=>{
      await request("/api/repositories/"+encodeURIComponent(r.id)+"/default-monitor","POST",{enabled:!r.default_monitor_enabled});
      await refresh();message(r.default_monitor_enabled?"Default branch monitoring disabled.":"Default branch monitoring enabled. New commits are assessed automatically.",true);
    }));
    controls.append(button(r.pr_checks_enabled?"Disable auto PR scans":"Enable auto PR scans",async()=>{
      await request("/api/repositories/"+encodeURIComponent(r.id)+"/pr-checks","POST",{enabled:!r.pr_checks_enabled});
      await refresh();message(r.pr_checks_enabled?"Automatic PR scans disabled. Existing jobs are retained.":"Automatic PR scans enabled.",true);
    }));
    }
  }
  if(canManage())controls.append(button("Disconnect",async()=>{
    if(!window.confirm("Disconnect this repository? New assessments will no longer be scheduled for this enrollment."))return;
    await request("/api/repositories/"+encodeURIComponent(r.id),"DELETE");closeDetail();await refresh();
  }));if(canManage())actions.append(manage);return actions;
}
function scanRow(s){
  const actions=element("div",undefined,"actions"),value=outcome(s),control=button("Details",()=>scanDetails(s.id,true));
  control.setAttribute("aria-label","Details for "+s.full_name+" at "+s.commit_sha.slice(0,12));
  actions.append(badge(value,tone(value)),control);
  const row=element("div",undefined,"entry scan-row"),label=element("div",undefined,"entry-label"),name=element("span",s.full_name,"scan-repository");
  name.title=s.full_name;
  const branchName=branch(s.branch_ref),branchLabel=element("span",branchName||"Unknown branch","scan-branch");
  branchLabel.title=branchName;
  const metadata=element("div",undefined,"scan-row-meta");
  metadata.append(element("span",s.commit_sha.slice(0,12),"scan-commit"),branchLabel);
  if(s.pull_request_number)metadata.append(element("span","PR #"+s.pull_request_number,"scan-pr"));
  label.append(name,metadata,element("small",[date(s.created_at),s.assessment_attempt>1?"Attempt "+s.assessment_attempt:"",s.policy_current===false?"Historical policy":""].filter(Boolean).join(" · ")));
  row.append(label,actions);
  if(s.id===selectedScan){row.className+=" is-selected";control.setAttribute("aria-current","true");}
  return row;
}
function renderSequence(){
  const target=byId("assessment-sequence");
  target.replaceChildren();
  if(!scanLoaded||!scanRows.length){
    target.append(element("p",scanLoaded?"No assessments recorded yet.":"Assessment activity unavailable.","muted"));return;
  }
  const recent=scanRows.slice(0,20).reverse(),track=element("div",undefined,"sequence-track"),captions=element("div",undefined,"sequence-labels");
  for(const s of recent){
    const value=outcome(s),state=value==="ALLOW"?"pass":value==="DENY"?"deny":active(s)?"active":"other";
    const control=button(state==="pass"?"✓":state==="deny"?"×":state==="active"?"…":"—",()=>scanDetails(s.id,true));
    control.className="sequence-item sequence-"+state;
    control.setAttribute("aria-label","Open assessment "+s.full_name+" "+s.commit_sha.slice(0,12)+": "+value);
    control.title=s.full_name+" · "+value+" · "+date(s.created_at);track.append(control);
  }
  captions.append(element("span","Earlier"),element("span",recent.length+" recent assessments"),element("span","Latest"));
  target.append(track,captions,element("p","✓ Passed   ·   × Denied   ·   … In progress   ·   — Other","sequence-key"));
}
function renderScans(){
  renderSequence();
  const target=byId("scans"),recent=byId("recent"),prev=byId("scan-prev"),next=byId("scan-next"),count=byId("scan-count");
  if(!scanLoaded){empty(target,"Assessment history unavailable.");empty(recent,"Assessment history unavailable.");prev.disabled=true;next.disabled=true;count.textContent="";return;}
  const search=byId("scan-search").value.trim().toLowerCase(),filter=byId("scan-filter").value;
  const rows=scanRows.filter(s=>{
    const value=outcome(s);
    return (filter==="all"||filter===value||(filter==="active"&&active(s))||(filter==="other"&&!active(s)&&!["ALLOW","DENY"].includes(value)))
      && [s.full_name,s.commit_sha,s.branch_ref].some(v=>String(v||"").toLowerCase().includes(search));
  });
  const last=Math.max(0,Math.ceil(rows.length/SCAN_PAGE_SIZE)-1);
  scanPage=Math.min(scanPage,last);const offset=scanPage*SCAN_PAGE_SIZE;
  target.replaceChildren(...rows.slice(offset,offset+SCAN_PAGE_SIZE).map(scanRow));recent.replaceChildren(...scanRows.slice(0,5).map(scanRow));
  count.textContent=rows.length?(offset+1)+"–"+Math.min(offset+SCAN_PAGE_SIZE,rows.length)+" of "+rows.length+" assessments":"0 assessments";
  prev.disabled=scanPage===0;next.disabled=scanPage>=last;
  if(!rows.length)empty(target,scanRows.length?"No assessments match your filters.":"No security assessments yet.");
  if(!scanRows.length)empty(recent,"No security assessments yet. Connect a repository to get started.");
}
function closeAssessment(){
  closeDetail();renderScans();
  const history=byId("assessment-history");history.focus();history.scrollIntoView({block:"start"});
}
function block(parent,title){
  const section=element("section",undefined,"detail-block");section.append(element("h3",title));parent.append(section);return section;
}
function metadata(values){
  const list=element("dl",undefined,"meta");
  for(const [label,value] of values){const row=element("div");row.append(element("dt",label),element("dd",value||"—",label==="GitHub commit"||label==="Source SHA-256"?"hash":undefined));list.append(row);}
  return list;
}
const findingGuide={
  "unsafe-call":["Potentially unsafe Python call","Dynamic execution, unsafe deserialization or a shell call can execute unintended operations if input is attacker-controlled.","Inspect data flow. Replace dynamic execution or unsafe deserialization with a restricted parser or explicit operations."],
  "shell-true":["Shell command execution","Running a subprocess through a shell can make untrusted input interpretable as commands.","Use a fixed executable and argument array with shell disabled. Validate inputs."],
  "sql-injection":["Potential SQL injection","A SQL query is assembled from dynamic values. Untrusted values can change query semantics.","Use bound parameters; compose identifiers only with trusted identifier-quoting APIs."],
  "path-traversal":["Potential path traversal","Request-controlled input reaches a filesystem path.","Resolve and constrain paths to an approved directory; validate names and permissions."],
  "dom-xss":["Potential DOM cross-site scripting","Dynamic content is assigned to an HTML execution sink.","Use textContent for plain text or a trusted, correctly configured HTML sanitizer."],
  "cg-python-sql-interpolation":["Potential SQL injection","Dynamic SQL construction can expose an injection point.","Bind input values as query parameters."],
  "cg-python-path-traversal":["Potential path traversal","A request value reaches a file-opening operation.","Validate and constrain paths before opening files."],
  "cg-javascript-dom-xss":["Potential DOM cross-site scripting","Dynamic content reaches an HTML sink.","Use textContent or a trusted HTML sanitizer."],
  "dynamic-eval":["Dynamic code execution","Evaluating a string as code can allow untrusted input to change program behavior.","Use a parser or explicit supported operations instead of evaluating strings."],
  "shell-exec":["Shell execution","Executing constructed command strings can create command-injection risk.","Prefer argument arrays and fixed executable names; validate input."],
  "unsafe-buffer-call":["Potentially unsafe buffer operation","Unbounded copies or formatting can overwrite a destination buffer.","Use length-aware operations and verify destination capacity."],
  "runtime-command-execution":["Runtime command execution","Passing untrusted strings to process execution can run unintended commands.","Use explicit command arguments and restrict which commands can run."],
  "docker-user-not-set":["Container user not specified","A container may run with more privileges than its workload requires.","Set a dedicated non-root user and validate file permissions."],
  "mutable-latest-tag":["Mutable container image tag","A mutable tag can resolve to different image contents across builds.","Use an approved immutable digest and update it under review."],
  "world-open-cidr":["Broad network access","A network rule includes all IPv4 addresses. Actual exposure depends on the surrounding configuration.","Limit the permitted source ranges and review the service exposure."],
  "privileged-container":["Privileged container","Privileged mode weakens normal container isolation.","Remove privileged mode and grant only capabilities that are demonstrably required."],
  "private-key":["Possible committed private key","A private-key marker was found in the repository. Treat it as sensitive until reviewed.","Revoke or rotate any real key and move the replacement to an approved secret store."],
  "aws-access-key":["Possible AWS credential","A credential-shaped value was found. Its validity has not been tested.","Rotate any real credential, review activity and use short-lived workload identity."],
  "github-token":["Possible GitHub credential","A token-shaped value was found. Its validity has not been tested.","Revoke any real token, review its usage and use appropriately scoped credentials."],
  "hardcoded-credential":["Possible hardcoded credential","A literal resembles a credential. It may be a fixture or a real secret.","Verify without exposing the value. Rotate real credentials and use a secret manager."],
  "cg-python-eval":["Dynamic Python execution","An unsafe dynamic-execution pattern was detected.","Use explicit parsing or validated operations."],
  "cg-javascript-eval":["Dynamic JavaScript execution","A string may be executed as JavaScript.","Replace evaluation with parsing or explicitly supported operations."],
  "cg-c-family-unsafe-buffer":["Unbounded buffer operation","A configured rule detected an operation that may overflow a buffer.","Validate lengths and replace with capacity-aware operations."],
  "cg-java-runtime-exec":["Java command execution","A runtime process-execution pattern may expose command injection when input is untrusted.","Use explicit command arguments and restrict input."]
};
function disclosure(label,...children){
  const node=element("details",undefined,"report-disclosure");node.append(element("summary",label),...children);return node;
}
function findingTitle(f){
  const key=String(f.rule||"").replace(/^.*\./,""),dep=f.category==="dependency"||f.scanner==="trivy";
  const guide=Object.hasOwn(findingGuide,key)?findingGuide[key]:null;
  const taint=key.match(/^cg-(?:python|javascript|go)-(sql|path|command)-taint$/);
  if(taint)return findingGuide[{"sql":"sql-injection","path":"path-traversal","command":"shell-exec"}[taint[1]]][0];
  return dep?(f.advisory_title||("Dependency vulnerability"+(f.package?" · "+f.package:""))):guide?.[0]||(f.category==="secret"||f.scanner==="gitleaks"?"Possible exposed secret":"Security rule matched");
}
function runtimeProof(proposal){
  const runtime=proposal?.runtime_validation;
  return proposal?.validation_contract==="functional-v2"&&runtime?.syntax==="passed"&&runtime?.baseline_tests==="passed"&&runtime?.candidate_tests==="passed"&&runtime?.tests_executed===true;
}
function validDraftUrl(url){return typeof url==="string"&&/^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/pull\/[0-9]+$/.test(url);}
function proofChain(repair,signed,supported,openFinding,openProposal){
  const proposal=repair?.proposal?.payload;
  const currentContract=proposal?.validation_contract==="functional-v2";
  const hasPatch=!!(proposal?.diff&&proposal.decision!=="abstain"&&repair.proposal_sha256);
  const approved=!!(hasPatch&&repair.approved_sha256&&repair.approved_sha256===repair.proposal_sha256);
  const failed=repair?.status==="failed"||proposal?.decision==="abstain";
  const rescanned=hasPatch&&currentContract&&proposal.scanner_validation_passed===true;
  const tested=hasPatch&&runtimeProof(proposal);
  const draftCreated=!!(signed&&approved&&rescanned&&tested&&proposal.validation_passed===true&&repair?.status==="published"&&validDraftUrl(repair.pr_url));
  const stages=[
    ["Detected",signed?"done":"waiting",signed?"Assessment evidence":"Not signed",openFinding],
    ["Fix proposed",hasPatch?"done":failed?"broken":"waiting",hasPatch?"Patch recorded":failed?"No patch":repair?.status==="generating"?"Generating":repair?.status==="queued"?"Queued":supported?"Not requested":"Not automated",repair?openProposal:null],
    ["Rescanned",rescanned?"done":hasPatch&&proposal?.candidate_assessment?"broken":"waiting",rescanned?"Policy passed":hasPatch&&proposal?.candidate_assessment?"Validation blocked":"Not verified",hasPatch?openProposal:null],
    ["Tests passed",tested?"done":hasPatch&&proposal?.runtime_validation&&[proposal.runtime_validation.syntax,proposal.runtime_validation.baseline_tests,proposal.runtime_validation.candidate_tests].includes("failed")?"broken":"waiting",tested?"Both snapshots":hasPatch?"Not passed":"Pending",hasPatch?openProposal:null],
    ["Human approved",approved?"done":"waiting",approved?"Exact patch approved":"Not approved",hasPatch?openProposal:null],
    ["Draft PR created",draftCreated?"done":repair?.status==="publish_failed"?"broken":"waiting",draftCreated?"Recorded on GitHub":repair?.status==="publish_failed"?"Publication failed":repair?.status==="published"?"Unverified proof":repair?.status==="publishing"?"Publishing":"Not created",validDraftUrl(repair?.pr_url)?openProposal:null]
  ];
  const chain=element("ol",undefined,"proof-chain");
  chain.setAttribute("aria-label","Remediation chain of proof");
  for(const [label,state,detail,action] of stages){
    const step=element("li",undefined,"proof-step proof-"+state);
    const content=action?button("",action):element("div");
    content.className="proof-link";if(action)content.setAttribute("aria-label",label+" · "+detail+" · view evidence");
    content.append(element("span",state==="done"?"✓":state==="broken"?"!":"○","proof-mark"),element("strong",label),element("small",detail));
    step.append(content);chain.append(step);
  }
  const evidence=element("div",undefined,"proof-evidence");
  const heading=element("div",undefined,"proof-heading");
  heading.append(element("strong","Chain of proof"),element("span",stages.filter(stage=>stage[1]==="done").length+" / "+stages.length+" recorded","proof-count"));
  evidence.append(heading,chain);
  return evidence;
}
function findingReview(f,actions,observation="",proof=null){
  const rule=String(f.rule||"Unknown rule"),key=rule.replace(/^.*\./,""),dep=f.category==="dependency"||f.scanner==="trivy";
  const taint=key.match(/^cg-(?:python|javascript|go)-(sql|path|command)-taint$/);
  const guide=taint?findingGuide[{"sql":"sql-injection","path":"path-traversal","command":"shell-exec"}[taint[1]]]:Object.hasOwn(findingGuide,key)?findingGuide[key]:null;
  const title=findingTitle(f);
  const description=dep?(f.package?f.package+(f.installed_version?" "+f.installed_version:"")+" matches a published vulnerability advisory.":"The dependency scanner reported a published vulnerability advisory.")+(f.fixed_version?" A fixed version is reported.":" No fixed version is reported."):guide?.[1]||(f.category==="secret"||f.scanner==="gitleaks"?"A secret detection rule matched. Validate the exposure without displaying the value.":"Review this scanner observation in its source context; it does not alone establish exploitability.");
  const remediation=dep?(f.fixed_version?"Review the advisory and its fixed version(s), update the dependency constraints, regenerate the inventory, test compatibility and reassess.":"Review the advisory and consider removing, replacing or mitigating the affected dependency. Reassess after changes."):guide?.[2]||(f.category==="secret"||f.scanner==="gitleaks"?"Rotate any real credential and remove it from source and history according to your incident process.":"Inspect the flagged location and rule, then validate any fix with tests and a fresh assessment.");
  const card=element("article",undefined,"finding-review");
  const location=(f.file||"Scanner evidence")+(f.line?":"+f.line:"");
  const findingHeader=element("div",undefined,"finding-header"),identity=element("div",undefined,"finding-identity");
  const path=element("p",[observation,location].filter(Boolean).join(" · "),"finding-path");
  path.title=location;
  identity.append(element("h4",title),path);
  findingHeader.append(identity,actions);
  card.append(findingHeader,element("p",description,"finding-explanation"));
  const info=element("div",undefined,"finding-details");
  if(dep&&f.advisory_description)info.append(element("p",f.advisory_description,"advisory-description"));
  info.append(metadata([["Rule",rule],["Scanner",f.scanner],["Severity",f.severity],["Location",location],...(dep?[["Package",f.package],["Installed version",f.installed_version],["Fixed version(s)",f.fixed_version||"Not reported"]]:[])]),element("strong","Recommended action"),element("p",remediation,"muted"));
  if(dep&&(/^(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$/i.test(rule))){
    const link=element("a","View published advisory","quiet");
    link.href=rule.startsWith("CVE-")?"https://nvd.nist.gov/vuln/detail/"+encodeURIComponent(rule):"https://github.com/advisories/"+encodeURIComponent(rule);
    link.target="_blank";link.rel="noopener noreferrer";info.append(link);
  }
  const details=disclosure("Technical details & recommended action",info);
  if(proof)card.append(proof(()=>{details.open=true;details.scrollIntoView({block:"start"});}));
  card.append(details);return card;
}
const resolutionDiagnostics={
  resolver_not_configured:"Ask the operator to configure the approved Python dependency resolver.",
  single_python_project_required:"This resolver supports one root Python project, not nested projects or monorepos.",
  unsupported_python_manifest:"The project does not use a supported static PEP 621 dependency declaration.",
  custom_dependency_sources:"Custom/private indexes and direct URLs are not supported by this public-registry resolver.",
  python_target_mismatch:"This project does not support the configured Python 3.11 target.",
  no_supported_runtime_dependencies:"No supported runtime dependency declaration was found.",
  resolution_failed:"The constraints could not be resolved using public binary package metadata. Check constraints, registry availability and wheel support.",
  resolution_timeout:"Dependency resolution exceeded its time limit.",
  candidate_scan_failed:"The candidate inventory could not be completely scanned. Do not treat it as clean.",
  original_evidence_not_eligible:"The original assessment no longer satisfies candidate resolution prerequisites.",
  manifest_limit:"The dependency manifest exceeds the size limit.",
  unsupported_python_requirement:"A requirement is unsupported by this resolver.",
  unsupported_resolver_output:"Resolver output could not be validated as exact package pins.",
  resolver_constraint_mismatch:"Resolved versions did not satisfy the declared requirements.",
  pin_limit:"The dependency inventory exceeds the supported size limit.",
  candidate_evidence_limit:"Candidate findings exceed the evidence capacity."
};
function renderResolution(parent,candidate,id){
  const section=block(parent,"Dependency candidate");
  const scanned=candidate.state==="scanned",findings=candidate.findings||[];
  section.append(element("p",scanned?"Resolved and independently scanned a candidate inventory from the declared constraints. This is not proof of what is installed or deployed.":"No complete candidate inventory is available.", "muted"));
  if(candidate.diagnostic)section.append(element("p",resolutionDiagnostics[candidate.diagnostic]||"Dependency resolution could not be completed.","evidence-warning"));
  if(candidate.target)section.append(metadata([["Resolution target",candidate.target],["Registry","Public PyPI"],["Resolved packages",String(candidate.resolved_packages??"—")],["Scanned packages",String(candidate.scanned_packages??"—")]]));
  if(scanned){
    section.append(element("p",findings.length?findings.length+" candidate vulnerability observations. Review these before adopting the inventory.":"No vulnerability findings in the candidate inventory from the available database. Review compatibility before adopting it."));
    const download=element("a","Download candidate requirements.txt","button");download.href="/api/scans/"+encodeURIComponent(id)+"/dependency-inventory"+(workspaceSelection?"?workspace="+encodeURIComponent(workspaceSelection):"");download.download="requirements.txt";section.append(download);
    section.append(element("p","Review and adopt a compatible inventory through your normal dependency-management workflow; commit it to GitHub and reassess. The original source verdict remains unchanged.","muted"));
  }
  if(candidate.pins_sha256)section.append(disclosure("Resolution provenance",metadata([["Manifest",candidate.manifest],["Inventory SHA-256",candidate.pins_sha256],["Resolver image",candidate.resolver_image],["Optional groups excluded",String(candidate.optional_groups_excluded??0)]])));
  for(const finding of findings.slice(0,200))section.append(findingReview(finding,badge(finding.severity,tone(finding.severity)),"Candidate only"));
  if(findings.length>200)section.append(element("p","Additional observations are available in signed evidence.","muted"));
  return section;
}
async function scanDetails(id,focus=false,automatic=false){
  stopFollow();
  if(!automatic)followUntil=Date.now()+10*60*1000;
  if(findingFilter.id!==id)findingFilter={id,query:"",severity:"all"};
  navigate("assessments");selectedScan=id;const version=++detailVersion,detail=byId("scan-detail");
  show("scan-detail",true);if(!automatic){detail.replaceChildren(element("p","Loading assessment…"));renderScans();}

  if(focus){detail.focus();detail.scrollIntoView({block:"start"});}
  const current=()=>version===detailVersion&&selectedScan===id;
  try{
    const scan=await request("/api/scans/"+encodeURIComponent(id));
    if(!current())return;
    const listed=scanRows.findIndex(s=>s.id===id);
    if(listed>=0&&(scanRows[listed].status!==scan.status||outcome(scanRows[listed])!==outcome(scan)||scanRows[listed].delivery_state!==scan.delivery_state)){
      const finished=active(scanRows[listed])&&!active(scan);
      scanRows[listed]={...scanRows[listed],status:scan.status,outcome:outcome(scan),completed_at:scan.completed_at,delivery_state:scan.delivery_state};
      if(finished)refreshPosture();
      renderScans();stats();
    }
    const head=element("div",undefined,"detail-head"),title=element("div"),actions=element("div",undefined,"actions");
    const branchName=branch(scan.branch_ref),branchLabel=element("span",branchName||"Unknown branch","detail-branch");
    branchLabel.title=branchName;branchLabel.setAttribute("aria-label","Branch: "+branchName);
    const branchMeta=element("div",undefined,"detail-meta");
    branchMeta.append(branchLabel,element("time",date(scan.completed_at||scan.created_at),"detail-date"));
    const repositoryTitle=element("h2",scan.full_name,"repository-title");
    repositoryTitle.title=scan.full_name;
    repositoryTitle.setAttribute("aria-label",scan.full_name);
    title.append(repositoryTitle,branchMeta);
    const verdict=outcome(scan);
    actions.append(badge(verdict,tone(verdict)),button("Refresh details",()=>scanDetails(id)),button("Close",closeAssessment));
    if(scan.retry_available)actions.append(button("Retry incomplete scan",async()=>{
      if(window.confirm("Retry this exact commit? The previous assessment and signed evidence will be retained.")){
        await openScheduled(await request("/api/scans/"+encodeURIComponent(id)+"/retry","POST"));
      }
    },true));
    head.append(title,actions);detail.replaceChildren(head);
    const sectionNav=element("nav",undefined,"report-nav");sectionNav.setAttribute("aria-label","Assessment sections");
    if(scan.result){
      detail.append(sectionNav);
      const reported=scan.result.scans||[];
      const incomplete=reported.filter(stage=>stage.status!=="complete");
      if(incomplete.length||reported.length<6){
        const alert=element("div",undefined,"evidence-warning");
        const gap=dependencyGap(reported);
        alert.append(element("strong",gap?"Dependency inventory unavailable":"Assessment evidence incomplete"),
          element("p",gap?"Source, secret and configuration checks completed. Trivy itself succeeded, but no resolved packages were available for CVE assessment. The policy still requires dependency evidence.":"The policy cannot pass while required scanner evidence is missing. "+(incomplete.length?"Incomplete: "+incomplete.map(stage=>stage.scanner).join(", ")+". ":"")+"This does not by itself establish a vulnerability."));
        if(gap){
          const trivy=reported.find(stage=>stage.scanner==="trivy");
          const list=element("ul",undefined,"reason-list");
          for(const family of trivy.manifest_families||[])if(Object.hasOwn(dependencyGuidance,family))list.append(element("li",dependencyGuidance[family]));
          if(!list.children.length)list.append(element("li","No recognized dependency declaration was detected. Provide a supported dependency inventory if this project uses external packages."));
          alert.append(disclosure("Why dependency evidence is missing",list));
          if(scan.resolution_available)alert.append(button("Resolve Python dependencies",async()=>{
            if(window.confirm("Authorize public PyPI requests for package names and version constraints? No source code or credentials are sent. ChainGuard scans the candidate inventory without changing the assessed commit or its verdict.")){
              await openScheduled(await request("/api/scans/"+encodeURIComponent(id)+"/resolve-dependencies?consent=true","POST"));
            }
          },true));
          else if(!scan.result.dependency_resolution)alert.append(element("p","Commit a resolved package inventory and run a fresh assessment. For eligible Python projects, the operator can enable isolated dependency resolution.","muted"));
        }
        detail.append(alert);
      }
    }
    const technical=disclosure("Technical assessment details",metadata([["GitHub commit",scan.commit_sha],["Source SHA-256",scan.source_sha256],["Job state",scan.status],["GitHub delivery",scan.delivery_state],["Assessment attempt",String(scan.assessment_attempt||1)],["Repository policy",(scan.policy_profile||"standard")+" · revision "+(scan.policy_revision||1)],["GitHub annotations",scan.check_delivery_state||"disabled"],["Trigger",scan.pull_request_number?"Pull request #"+scan.pull_request_number:scan.trigger_type||"—"]]));
    if(!scan.result){
      detail.append(technical);
      detail.append(element("p",active(scan)?"Assessment "+scan.status+". Results refresh automatically while this detail is open.":"Assessment evidence is unavailable.","muted"));
      if(active(scan))follow(id);
      return;
    }
    const reportJump=(label,section)=>{
      const control=button(label,()=>{section.scrollIntoView({block:"start"});section.focus();});
      control.className="report-link";section.tabIndex=-1;sectionNav.append(control);
    };
    const summary=block(detail,"Policy decision");reportJump("Policy",summary);
    const rawFindings=scan.result.findings||[],stagesTotal=scan.result.scans||[];
    const completeCount=stagesTotal.filter(stage=>stage.status==="complete").length;
    const brief=element("div",undefined,"assessment-summary"+(verdict==="DENY"?" assessment-blocked":"")+(completeCount<6?" assessment-incomplete":""));
    const severityRank=f=>f.category==="secret"?0:({"CRITICAL":0,"UNKNOWN":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}[f.severity]??0);
    const blocking=rawFindings.filter(f=>["CRITICAL","HIGH","UNKNOWN"].includes(f.severity)||f.category==="secret").sort((a,b)=>severityRank(a)-severityRank(b))[0];
    const missing=stagesTotal.filter(stage=>stage.status!=="complete").map(stage=>stage.scanner);
    const needsReview=verdict==="DENY"&&blocking;
    const decisionCopy=element("div",undefined,"decision-copy");
    decisionCopy.append(element("span",verdict==="ALLOW"?"Policy passed":completeCount<6?"Incomplete evidence":"Policy blocked","decision-kicker"),
       element("h3",needsReview?findingTitle(blocking):verdict==="ALLOW"?"No blocking findings in scope":completeCount<6?"Required scanner evidence missing":"Review the policy decision","decision-headline"),
       element("p",needsReview?(blocking.file||blocking.package||blocking.scanner)+(blocking.line?":"+blocking.line:""):missing.length?missing.join(" · "):completeCount+" of 6 required scanners completed"),
       element("p",needsReview?"Review the highlighted source location and its supporting evidence.":"","decision-context"));
    const metrics=element("div",undefined,"decision-metrics");
    for(const [label,value] of [["Findings",String(rawFindings.length)],["Scanners complete",completeCount+" / 6"]]){
      const metric=element("div",undefined,"decision-metric");metric.append(element("strong",value),element("span",label));metrics.append(metric);
    }
    brief.append(decisionCopy,metrics);
    let firstFinding=null,scanStages=null,revealFinding=()=>{};
    if(needsReview)decisionCopy.append(button("Review blocking finding",()=>{
      revealFinding();
      if(firstFinding){firstFinding.hidden=false;firstFinding.scrollIntoView({block:"start"});firstFinding.focus();}
    },true));
    else if(verdict==="DENY"&&missing.length)decisionCopy.append(button("Inspect scanner evidence",()=>scanStages?.scrollIntoView({block:"start"}),true));
    summary.append(brief);
    if(scan.policy_current===false)summary.append(element("p","Historical policy revision. Reassess before requesting or publishing AI remediation.","muted"));
    const reasons=scan.result.reasons||[];
    if(reasons.length){const list=element("ul",undefined,"reason-list");for(const reason of reasons)list.append(element("li",reason));summary.append(disclosure("Policy rule details",list));}
    summary.append(disclosure("Assessment scope",element("p","Source assessment only. No deployment approval. A passing result means no blocking finding in the configured scan scope, not security assurance.","muted")));
    if(scan.result.signed_evidence){
      const link=element("a","Download signed evidence","quiet");
      link.download="assessment-"+id+".json";link.href="/api/scans/"+encodeURIComponent(id)+"/evidence"+(workspaceSelection?"?workspace="+encodeURIComponent(workspaceSelection):"");summary.append(link);
    }
    const coverage=scan.result.coverage||{},stages=stagesTotal;
    if(scan.result.policy_version!=="0.4.0")summary.append(element("p","Historical scanner policy. Start a fresh assessment before relying on this result.","muted"));
    const base="/api/scans/"+encodeURIComponent(id)+"/remediations";
    // Evidence and findings remain inspectable even when the optional AI endpoint fails.
    let repairs={enabled:false,proposals:[]},repairError=false;
    if(scan.result.signed_evidence){
      try{repairs=await request(base);if(scan.policy_current===false){repairs.enabled=false;repairs.publish_enabled=false;}}catch(e){if(!current())return;repairError=true;message(e.message);}
    }
    if(!current())return;
    const completeStages=stages.length===6&&new Set(stages.filter(s=>s.status==="complete").map(s=>s.scanner)).size===6;
    const forkScan=String(scan.branch_ref||"").startsWith("refs/pull/");
    const previewStages=!forkScan&&scan.result.policy_version==="0.4.0"&&(completeStages||dependencyGap(stages));
    const findings=scan.result.findings||[],findingSection=block(detail,"Findings ("+findings.length+")");reportJump("Findings",findingSection);
    if(!findings.length)findingSection.append(element("p",completeStages?"No findings recorded in the available evidence.":"No findings recorded by the available scanners. Incomplete evidence must not be interpreted as a clean assessment.","muted"));
    const ordered=Array.from(findings.entries()).sort((a,b)=>{const rank=f=>f.category==="secret"?0:({"CRITICAL":0,"UNKNOWN":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}[f.severity]??0);return rank(a[1])-rank(b[1]);});
    const findingRows=[],findingList=element("div",undefined,"entries");
    if(findings.length){
      const filters=element("div",undefined,"filters"),queryLabel=element("label","Search findings"),query=element("input"),severityLabel=element("label","Severity"),select=element("select");
      query.type="search";query.placeholder="Rule, file, package or scanner";query.value=findingFilter.query;
      for(const [value,label] of [["all","All severities"],...severityNames.map(value=>[value,value])]){
        const option=element("option",label);option.value=value;select.append(option);
      }
      select.setAttribute("aria-label","Severity");select.value=findingFilter.severity;queryLabel.append(query);severityLabel.append(select);filters.append(queryLabel,severityLabel);
      const count=element("p",undefined,"muted"),emptyState=element("p","No findings match the selected filters.","empty");
      const filterPanel=disclosure("Filter findings",filters,count);
      filterPanel.className="report-disclosure finding-filter";
      filterPanel.open=!!findingFilter.query||findingFilter.severity!=="all";
      findingSection.append(filterPanel,findingList,emptyState);
      const filter=()=>{
        findingFilter.query=query.value;findingFilter.severity=select.value||"all";
        const term=query.value.trim().toLowerCase();let shown=0;
        for(const [finding,row] of findingRows){
          row.hidden=(findingFilter.severity!=="all"&&finding.severity!==findingFilter.severity)||![finding.rule,finding.file,finding.package,finding.scanner,finding.advisory_title,finding.advisory_description].some(v=>String(v||"").toLowerCase().includes(term));
          if(!row.hidden)shown++;
        }
        count.textContent=shown+" of "+findingRows.length+" displayed findings";emptyState.hidden=shown!==0;
      };
      query.addEventListener("input",filter);select.addEventListener("change",filter);
      findingList.refreshFilter=filter;
      revealFinding=()=>{query.value="";select.value="all";filter();};
    }
    const proofSections=new Map();
    for(const [index,finding] of ordered.slice(0,200)){
      const supported=["baseline-code","semgrep"].includes(finding.scanner)&&["HIGH","CRITICAL","MEDIUM"].includes(finding.severity)&&(repairs.languages||["python"]).includes(repairLanguage(finding.file))&&finding.line>0;
      const attempt=repairs.proposals.find(p=>p.finding_index===index),retry=attempt?.status==="failed";
      const covered=repairs.proposals.some(p=>p.proposal?.payload?.validation_passed===true&&
        p.proposal.payload.targeted_findings?.some(target=>["scanner","rule","file","line"].every(k=>target[k]===finding[k])));
      const findingActions=element("div",undefined,"actions");findingActions.append(badge(finding.severity,tone(finding.severity)));
      if(covered&&!attempt)findingActions.append(badge("Covered by proposal","good"));
      if(repairs.enabled&&previewStages&&supported&&!covered&&(!attempt||retry))findingActions.append(button(retry?"Retry AI fix":completeStages?"Propose AI fix":"Preview AI fix",async()=>{
        const consent=repairs.provider==="ollama"?"Authorize processing a bounded source-code excerpt with the operator's local AI model? No paid API request is made.":repairs.provider==="groq"?"Authorize sending a bounded source-code excerpt to GroqCloud? External provider data policies apply. Use only a free-tier account.":"Authorize sending a bounded source-code excerpt to the configured OpenAI API? This can incur API charges.";
        if(window.confirm(consent+(repairs.runtime_tests?" Existing supported tests may run in a restricted validation container.":"")+(!completeStages?" Dependency evidence is incomplete; the resulting proposal cannot be published.":"")+" The original security verdict will not change.")){
          await request(base+"?finding_index="+index+"&consent=true&retry="+retry,"POST");if(current())await scanDetails(id);
        }
      },true));
      const linked=attempt||repairs.proposals.find(p=>p.proposal?.payload?.targeted_findings?.some(target=>["scanner","rule","file","line"].every(k=>target[k]===finding[k])));
      const row=findingReview(finding,findingActions,"",openFinding=>proofChain(linked,!!scan.result.signed_evidence,supported,openFinding,()=>{
        const section=proofSections.get(linked?.id);if(section){section.scrollIntoView({block:"start"});section.focus();}
      }));
      row.tabIndex=-1;if(finding===blocking){firstFinding=row;row.className+=" finding-priority";}findingList.append(row);findingRows.push([finding,row]);
    }
    findingList.refreshFilter?.();
    if(findings.length>200)findingSection.append(element("p","Showing first 200 findings. Full signed evidence is available in the assessment."));
    const ai=block(detail,"AI remediation");reportJump("Remediation",ai);
    const provider=repairs.provider==="ollama"?"Local AI":repairs.provider==="groq"?"GroqCloud":"Hosted AI";
    ai.append(element("p",repairError?"Remediation service unavailable.":forkScan?"AI sharing and draft publication are disabled for external fork code.":scan.result.policy_version!=="0.4.0"?"Refresh with a new assessment before requesting AI remediation.":!previewStages?"Complete source and secrets scanner evidence is required before requesting an AI fix.":!repairs.enabled?"AI remediation is disabled or unavailable for this assessment.":!completeStages?provider+" · Preview source fixes for confirmed findings. Publication remains blocked until dependency coverage is restored and a fresh assessment passes independent validation.":provider+" · Opt-in source fixes: "+(repairs.languages||["python"]).join(", ")+". Independent scans and human review are required. No automatic merge or release authorization.","muted"));
    if(repairs.enabled||repairError)ai.append(button("Refresh remediation",()=>scanDetails(id)));
    for(const repair of repairs.proposals){
      const section=element("section",undefined,"repair");section.tabIndex=-1;proofSections.set(repair.id,section);
      section.append(entry("Finding "+(repair.finding_index+1),[date(repair.created_at),repair.error].filter(Boolean).join(" · "),badge(repair.status,tone(repair.status))));
      const proposal=repair.proposal?.payload;
      const runtimeVerified=proposal?.validation_contract==="functional-v2"&&proposal?.validation_passed===true&&proposal?.scanner_validation_passed===true&&proposal?.runtime_validation?.syntax==="passed"&&proposal?.runtime_validation?.baseline_tests==="passed"&&proposal?.runtime_validation?.candidate_tests==="passed"&&proposal?.runtime_validation?.tests_executed===true;
      if(proposal){
        section.append(element("h3",proposal.file),element("p",proposal.rationale),element("h3","Verification plan"),element("p",proposal.verification,"verification"));
        if(proposal.targeted_findings?.length) section.append(element("p",proposal.targeted_findings.length+" correlated scanner finding(s) on the selected statement.","muted"));
        if(proposal.decision==="abstain")section.append(element("p","AI abstained. No patch was generated or published."));
        else{
          section.append(element("p",runtimeVerified?"Independent scanner checks and existing functional tests passed on both snapshots. Human review still required.":proposal.scanner_validation_passed?"Scanner-checked, not functionally validated. Draft publication blocked.":proposal.validation_passed?"Historical validation — reassess and regenerate before draft publication.":proposal.target_resolution_passed?"Target resolution verified; remaining validation or policy blockers prevent draft publication.":"Independent validation did not pass."));
          const runtime=proposal.runtime_validation;
          section.append(element("p",runtime?"Syntax: "+runtime.syntax+" · Baseline tests: "+runtime.baseline_tests+" · Candidate tests: "+runtime.candidate_tests:"Functional tests not executed.","muted"));
          if(proposal.candidate_assessment?.outcome==="DENY"&&proposal.candidate_assessment.reasons?.length){
            const reasons=element("ul",undefined,"reason-list");
            for(const reason of proposal.candidate_assessment.reasons)reasons.append(element("li",reason));
            section.append(element("h3","Remaining policy blockers"),reasons);
          }
          if(proposal.diff)section.append(element("pre",proposal.diff));
        }
      }
      if(repair.status==="review"&&repairs.publish_enabled&&runtimeVerified&&scan.result.policy_version==="0.4.0"){
        section.append(button("Approve draft pull request",async()=>{
          if(window.confirm("Approve this exact patch for a GitHub draft PR targeting the assessed branch? It will create a separate branch, not merge or deploy.")){
            await request(base+"/"+encodeURIComponent(repair.id)+"/publish?proposal_sha256="+encodeURIComponent(repair.proposal_sha256)+"&approve=true","POST");if(current())await scanDetails(id);
          }
        },true));
      }else if(repair.status==="review")section.append(element("p",runtimeVerified?"Draft PR publication disabled by the operator.":"Fresh scanner and functional-test validation required."));
      if(validDraftUrl(repair.pr_url)){
        const link=element("a","Review draft on GitHub","quiet");link.href=repair.pr_url;section.append(link);
      }
      ai.append(section);
    }
    {
      const coverageSection=block(detail,"Assessment coverage");reportJump("Coverage",coverageSection);
      coverageSection.append(element("p","SAST scope: bounded baseline analysis and configured Semgrep rules. Data flows across class methods, functions or files may be missed. No CodeQL evidence is collected.","coverage-limit"));
      coverageSection.append(element("p","Configuration: selected baseline patterns only. Trivy: resolved package vulnerabilities only. Binary files are not source-analyzed.","muted"));
      coverageSection.append(element("p",(scan.result.technologies||[]).join(" · ")||"No technology detected"),
        element("p",Number.isInteger(coverage.files)?coverage.files+" files · "+coverage.code_files+" code files · "+coverage.binary_files+" binary files":"File inventory unavailable for this assessment.","muted"),
        element("p",scan.result.scope||"Configured scanner rules","muted"));
      if(coverage.language_inventory?.length){
        for(const item of coverage.language_inventory)coverageSection.append(entry(item.language,item.files+" recognized files · "+item.sast_rules));
        coverageSection.append(element("p","Technology detection is not proof of comprehensive SAST or dependency coverage.","muted"));
      }
      if(coverage.scanner_plan?.sast_gaps?.length)coverageSection.append(element("p","Language-specific SAST gap: "+coverage.scanner_plan.sast_gaps.join(", ")+". The assessment cannot pass with an unassessed recognized source language.","muted"));
      if(coverage.dependency_vulnerability_database)coverageSection.append(element("p","Trivy report received; dependency coverage not independently attested.","muted"));
    }
    if(stages.length){const section=block(detail,"Scan stages");scanStages=section;reportJump("Scanners",section);for(const stage of stages){
      const description=[String(stage.findings??0)+" findings",Number.isInteger(stage.packages)?stage.packages+" packages across "+stage.package_targets+" inventory targets":"",Object.hasOwn(scannerDiagnostics,stage.diagnostic)?scannerDiagnostics[stage.diagnostic]:""].filter(Boolean).join(" · ");
      section.append(entry(stage.scanner,description,badge(stage.status,tone(stage.status))));
    }}
    if(scan.result.dependency_resolution){
      reportJump("Dependencies",renderResolution(detail,scan.result.dependency_resolution,id));
    }
    const risk=scan.result.risk_summary;
    if(risk?.groups_total){
      const section=block(detail,"Prioritized review");reportJump("Priorities",section);
      section.append(element("p",risk.groups_total+" evidence groups · ranked by reported severity, available fix and scanner corroboration. Grouping does not prove exploitability or duplicate vulnerabilities.","muted"));
      for(const group of risk.groups.slice(0,8)){
        const label=group.package||group.file||group.rules[0],actions=element("div",undefined,"actions");
        actions.append(badge(group.severity,tone(group.severity)));
        if(group.scanners.length>1)actions.append(badge(group.scanners.length+" scanners","pending"));
        if(group.reported_fix_available)actions.append(badge("Fix version reported","good"));
        section.append(entry(label,[group.line?"Line "+group.line:"",group.rules.join(", "),group.finding_indexes.length+" findings"].filter(Boolean).join(" · "),actions));
      }
      if(risk.groups_total>8)section.append(element("p","All individual findings remain in the signed assessment evidence.","muted"));
    }
    detail.append(technical);
    if(repairs.proposals.some(repairActive)||["waiting","pending"].includes(scan.delivery_state)){
      ai.append(element("p","Active work is refreshed automatically while this assessment is open.","muted"));
      follow(id);
    }
  }catch(e){if(current()){detail.replaceChildren(element("p","Assessment unavailable."),button("Close",closeAssessment));message(e.message);}}
}
async function refreshScans(){
  const version=++scanVersion;
  if(!scanLoaded){empty(byId("scans"),"Loading assessments…");empty(byId("recent"),"Loading assessments…");}
  try{
    const result=await request("/api/scans");
    if(version!==scanVersion)return;
    scanRows=result.scans;scanLoaded=true;renderScans();stats();
    if(selectedScan&&!scanRows.some(s=>s.id===selectedScan))closeDetail();
  }catch(e){if(version===scanVersion){scanRows=[];scanLoaded=false;closeDetail();renderScans();stats();message(e.message);}}
}
function closeVulnerability(){
  vulnerabilityVersion++;byId("vulnerability-detail").replaceChildren();show("vulnerability-detail",false);
}
function postureState(value){return ({complete:"Complete evidence",incomplete:"Incomplete evidence",not_assessed:"Not assessed",queued:"Queued",running:"Running"})[value]||value;}
function observationLabel(value){return ({new:"New observation",recurring:"Recurring",no_longer_observed:"No longer observed",uncompared:"No comparison"})[value]||value;}
function postureRow(r){
  const controls=element("div",undefined,"actions");
  controls.append(badge(postureState(r.status),r.status==="complete"?"good":r.status==="incomplete"?"bad":"pending"));
  if(r.assessment_id)controls.append(r.status==="incomplete"?button("Assessment",()=>scanDetails(r.assessment_id,true)):button("Findings",()=>openVulnerability(r.repository_id)));
  const count=r.severity_counts||{},detail=[r.branch,r.commit?.slice(0,12),r.assessment_id?r.findings+" reported findings":"No assessment",r.status==="complete"?r.outcome:"",count.CRITICAL?count.CRITICAL+" critical":"",count.HIGH?count.HIGH+" high":""].filter(Boolean).join(" · ");
  return entry(r.full_name,detail,controls);
}
function renderCoverage(){
  const target=byId("coverage-overview");
  if(!posture){target.replaceChildren(element("p","Repository evidence unavailable.","muted"));return;}
  const values=[
    ["Complete evidence",posture.complete,"complete"],
    ["Incomplete evidence",posture.incomplete,"incomplete"],
    ["In progress",posture.active,"active"],
    ["Not assessed",posture.unassessed,"unassessed"]
  ].map(([label,value,key])=>[label,Math.max(0,Math.floor(Number(value)||0)),key]);
  const total=values.reduce((sum,item)=>sum+item[1],0),map=element("div",undefined,"evidence-map");
  const center=element("div",undefined,"coverage-center"),legend=element("div",undefined,"coverage-legend");
  const complete=values[0][1],percent=total?Math.round(100*complete/total):0;
  center.append(element("strong",total?percent+"%":"—"),element("small",complete+" of "+total+" repositories with complete evidence"));
  const grid=element("div",undefined,"evidence-grid");
  grid.setAttribute("role","img");grid.setAttribute("aria-label",values.map(([label,count])=>label+": "+count).join(", "));
  // Large inventories use a proportional strip instead of rendering unbounded DOM nodes.
  if(total>120)grid.className+=" evidence-proportional";
  for(const [label,value,key] of values){
    const row=element("button",undefined,"coverage-line");row.type="button";
    row.addEventListener("click",()=>{
      byId("posture-search").value="";byId("posture-filter").value=key==="unassessed"?"not_assessed":key;
      posturePage=0;navigate("vulnerabilities");renderPosture();
    });
    row.append(element("span",undefined,"coverage-swatch coverage-"+key),element("span",label),element("strong",String(value)));legend.append(row);
    const count=total>120?(value?1:0):value;
    for(let i=0;i<count;i++){
      const cell=element("span",undefined,"evidence-cell coverage-"+key);cell.setAttribute("aria-hidden","true");
      if(total>120&&cell.style)cell.style.flexGrow=String(value);
      grid.append(cell);
    }
  }
  map.append(center,grid,element("small",total>120?"Proportional evidence map · all "+total+" repositories":total?"Each segment represents one repository · grouped by evidence":"No enrolled repository evidence","evidence-caption"));
  target.replaceChildren(map,legend);
}
function renderPosture(){
  renderCoverage();
  const target=byId("posture-rows"),rank=byId("posture-rank"),summary=byId("posture-summary");
  if(!posture){byId("next-action").hidden=true;for(const node of [target,rank,summary])empty(node,"Repository evidence unavailable.");byId("posture-count").textContent="";return;}
  summary.replaceChildren();
  const total=severityNames.reduce((n,key)=>n+(posture.severity_counts[key]||0),0);
  const number=element("div",undefined,"finding-total");
  number.append(element("strong",String(total)),element("span","reported findings"));summary.append(number);
  for(const severity of severityNames){
    const value=posture.severity_counts[severity]||0,row=element("div",undefined,"severity-row"),meter=element("progress");
    meter.max=Math.max(total,1);meter.value=value;meter.setAttribute("aria-label",severity+" findings");meter.className="severity-"+severity.toLowerCase();
    row.append(element("span",severity),meter,element("strong",String(value)));summary.append(row);
  }
  summary.append(element("p","Observed findings, not unique vulnerabilities. Missing or incomplete evidence is not a clean result.","muted"));
  const repairs=posture.remediation_counts||{};
  summary.append(element("p",(repairs.review||0)+" AI proposals awaiting review · "+(repairs.published||0)+" draft PRs published across accessible history. Publication is not proof of resolution.","muted"));
  const risky=posture.repositories.filter(r=>r.status==="incomplete"||r.findings>0);
  const priority=risky.find(r=>r.assessment_id&&r.outcome==="DENY")||risky.find(r=>r.assessment_id);
  const action=byId("next-action");action.replaceChildren();action.hidden=!priority;
  if(priority){
    const copy=element("div",undefined,"next-action-copy");
    const high=(priority.severity_counts?.CRITICAL||0)+(priority.severity_counts?.HIGH||0)+(priority.severity_counts?.UNKNOWN||0);
    const name=element("p",priority.full_name,"priority-repository");name.title=priority.full_name;
    copy.append(element("span","Next action","decision-kicker"),element("h2",priority.status==="incomplete"?"Restore missing evidence":"Review "+(high?high+" high-priority observation"+(high===1?"":"s"):"reported findings")),name);
    action.append(copy,button("Open assessment",()=>scanDetails(priority.assessment_id,true),true));
  }
  rank.replaceChildren(...risky.slice(0,5).map(postureRow));
  if(!risky.length)empty(rank,"No reported findings or incomplete assessments in the latest evidence.");
  const search=byId("posture-search").value.trim().toLowerCase(),filter=byId("posture-filter").value;
  const rows=posture.repositories.filter(r=>r.full_name.toLowerCase().includes(search)&&(filter==="all"||r.status===filter||(filter==="active"&&["queued","running"].includes(r.status))));
  const last=Math.max(0,Math.ceil(rows.length/REPO_PAGE_SIZE)-1);posturePage=Math.min(posturePage,last);const offset=posturePage*REPO_PAGE_SIZE;
  target.replaceChildren(...rows.slice(offset,offset+REPO_PAGE_SIZE).map(postureRow));
  byId("posture-count").textContent=rows.length?(offset+1)+"–"+Math.min(offset+REPO_PAGE_SIZE,rows.length)+" of "+rows.length+" repositories":"0 repositories";
  byId("posture-prev").disabled=posturePage===0;byId("posture-next").disabled=posturePage>=last;
  if(!rows.length)empty(target,"No repositories match your filters.");
}
async function refreshPosture(){
  const version=++postureVersion;
  try{const data=await request("/api/posture");if(version!==postureVersion)return;posture=data;renderPosture();}
  catch(e){if(version===postureVersion){posture=null;renderPosture();message(e.message);}}
}
async function openVulnerability(id){
  navigate("vulnerabilities");const version=++vulnerabilityVersion,target=byId("vulnerability-detail");
  show("vulnerability-detail",true);target.replaceChildren(element("p","Loading vulnerability history…"));target.focus();target.scrollIntoView({block:"start"});
  try{
    const data=await request("/api/repositories/"+encodeURIComponent(id)+"/vulnerabilities");if(version!==vulnerabilityVersion)return;
    const heading=element("div",undefined,"section-title"),label=element("div"),repositoryTitle=element("h2",data.full_name,"repository-title");
    repositoryTitle.title=data.full_name; repositoryTitle.setAttribute("aria-label",data.full_name);
    label.append(repositoryTitle,element("p",data.branch+" · Assessment comparison","muted"));
    const actions=element("div",undefined,"actions");actions.append(button("Close",closeVulnerability));
    if(data.current)actions.append(button("Assessment",()=>scanDetails(data.current.id,true)));
    heading.append(label,actions);target.replaceChildren(heading);
    if(!data.current){target.append(element("p","No completed assessments available."));return;}
    target.append(element("p",data.comparable?"Comparing "+data.current.commit.slice(0,12)+" with "+data.previous.commit.slice(0,12)+". Line movement alone does not count as a new observation.":"A complete pair of current-policy assessments is required to identify changes.","muted"));
    const counts=element("div",undefined,"observation-counts");
    for(const [key,value] of Object.entries(data.counts))counts.append(badge(observationLabel(key)+": "+value,key==="new"?"bad":key==="no_longer_observed"?"good":"pending"));
    target.append(counts);
    const filters=element("div",undefined,"filters"),lab=element("label","Filter observations"),select=element("select");
    for(const value of ["all","new","recurring","no_longer_observed","uncompared"]){const option=element("option",value==="all"?"All observations":observationLabel(value));option.value=value;select.append(option);}
    lab.append(select);filters.append(lab);target.append(filters);
    const list=element("div",undefined,"entries");target.append(list);
    const render=()=>{
      const rows=data.findings.filter(f=>!select.value||select.value==="all"||f.state===select.value);
      list.replaceChildren(...rows.map(f=>findingReview(f,badge(f.severity,tone(f.severity)),observationLabel(f.state))));
      if(!rows.length)empty(list,"No observations match this filter.");
    };select.addEventListener("change",render);render();
    if(data.truncated)target.append(element("p","Showing up to 500 observations. Download the assessment evidence for the full list.","muted"));
    target.append(element("p","No longer observed does not prove remediation; scanner coverage or source may have changed.","muted"));
  }catch(e){if(version===vulnerabilityVersion){target.replaceChildren(element("p","Vulnerability history unavailable."),button("Close",closeVulnerability));message(e.message);}}
}
async function refresh(){
  closePullRequests();closePolicy();message("");const version=++refreshVersion,connected=byId("connected"),available=byId("available"),audit=byId("audit");
  byId("last-refresh").textContent="Refreshing…";
  if(!reposLoaded){empty(connected,"Loading repositories…");empty(available,"Checking GitHub access…");}
  const repoTask=(async()=>{
    try{
      const enrolled=await request("/api/repositories");if(version!==refreshVersion)return;
      connectedRows=enrolled.repositories;reposLoaded=true;stats();
      renderConnected();
      if(!connectedRows.length&&canManage())byId("repository-onboarding").open=true;
      availableRows=enrolled.available;
      for(const id of selectedRepos)if(!availableRows.some(r=>r.id===id))selectedRepos.delete(id);
      renderAvailable();
    }catch(e){if(version===refreshVersion){connectedRows=[];availableRows=[];selectedRepos.clear();selectionState();reposLoaded=false;stats();empty(connected,"Repository discovery unavailable.");empty(available,"Repository discovery unavailable.");message(e.message);}}
  })();
  const auditTask=(async()=>{
    try{
      const events=await request("/api/audit");if(version!==refreshVersion)return;
      audit.replaceChildren(...events.events.map(e=>entry(e.action,"Repository "+e.repository_id+" · "+date(e.occurred_at)+(e.actor?" · "+e.actor:"")+(e.details?.revision?" · "+e.details.from+" → "+e.details.to+" · r"+e.details.revision:""))));
      if(!events.events.length)empty(audit,"No workspace events yet.");
    }catch(e){if(version===refreshVersion){empty(audit,"Audit unavailable.");message(e.message);}}
  })();
  await Promise.all([repoTask,auditTask,refreshScans(),refreshPosture()]);
  if(version===refreshVersion)byId("last-refresh").textContent="Last refresh "+new Date().toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"});
}
async function refreshOperations(){
  const health=byId("service-health"),queue=byId("queue-health");
  try{
    const data=await request("/api/operations");
    const states=new Map(data.services.map(s=>[s.service,s]));
    health.replaceChildren(...[["cg_worker","Assessment worker"],["cg_discovery","GitHub discovery"],["cg_remediator","AI remediation worker"]].map(([key,label])=>{
      const state=states.get(key);
      return entry(label,state?"Last heartbeat "+date(state.last_seen):"No heartbeat recorded",badge(state?.online?"Online":state?"Stale":"Not running",state?.online?"good":"pending"));
    }));
    const q=data.queue;
    queue.replaceChildren(...[["Queued",q.queued],["Running",q.running],["Expired leases",q.expired_leases],["Pending GitHub delivery",q.pending_delivery],["Abandoned delivery",q.abandoned_delivery]].map(([label,count])=>entry(label,String(count??0))));
    if(q.oldest_queued)queue.append(entry("Oldest queued",date(q.oldest_queued)));
  }catch(e){empty(health,"Service health unavailable.");empty(queue,"Queue status unavailable.");message(e.message);}
}
byId("refresh-operations").addEventListener("click",refreshOperations);
function switchWorkspace(id){location.assign(id?"/?workspace="+encodeURIComponent(id):"/");}
async function loadWorkspaces(){
  const data=await request("/api/workspaces"),picker=byId("workspace-picker");
  picker.replaceChildren(...data.workspaces.map(w=>{
    const option=element("option",w.name);option.value=w.kind==="personal"?"":w.id;return option;
  }));
  picker.value=workspaceSelection;
}
function roleSelect(role){
  const picker=element("select");picker.setAttribute("aria-label","Member role");
  for(const name of ["admin","analyst","viewer"]){const option=element("option",name);option.value=name;picker.append(option);}
  picker.value=role;return picker;
}
async function refreshTeam(){
  show("team-panel",workspaceType==="team");show("team-activity-panel",workspaceType==="team");
  show("team-manage",workspaceType==="team"&&workspaceRole==="owner");
  byId("create-team").disabled=!githubConnected;byId("join-team").disabled=!githubConnected;
  byId("team-members-title").textContent=workspaceRole==="owner"?"Members":"Your membership";
  byId("team-role-description").textContent=workspaceType==="team"?"Your role: "+workspaceRole+". Owner manages membership; admins manage repositories and AI; analysts scan; viewers read. GitHub access is independently required.":"Create or join a shared workspace. Your personal repository history stays separate.";
  if(workspaceType!=="team")return;
  try{
    const data=await request("/api/team"),members=byId("team-members"),invites=byId("team-invitations"),activity=byId("team-activity");
    members.replaceChildren(...data.members.map(member=>{
      const controls=element("div",undefined,"actions");controls.append(badge(member.role));
      if(workspaceRole==="owner"&&member.role!=="owner"){
        const picker=roleSelect(member.role);controls.append(picker,button("Save role",async()=>{
          await request("/api/team/members/"+encodeURIComponent(member.member_id),"PATCH",{role:picker.value});
          await refreshTeam();message("Member role updated.",true);
        }),button("Remove",async()=>{
          if(!window.confirm("Remove this member from the workspace?"))return;
          await request("/api/team/members/"+encodeURIComponent(member.member_id),"DELETE");await refreshTeam();message("Member removed.",true);
        }));
      }
      return entry(member.github_login||"GitHub member","Joined "+date(member.joined_at),controls);
    }));
    invites.replaceChildren(...data.invitations.map(invite=>entry(invite.target_login,invite.role+" · Expires "+date(invite.expires_at),button("Revoke",async()=>{
      await request("/api/team/invitations/"+encodeURIComponent(invite.target_github_id),"DELETE");await refreshTeam();message("Invitation revoked.",true);
    }))));
    if(!data.invitations.length)empty(invites,"No pending invitations.");
    activity.replaceChildren(...data.activity.map(e=>entry(e.action,[e.actor,e.target,date(e.occurred_at),e.details?.role,e.details?.to].filter(Boolean).join(" · "))));
    if(!data.activity.length)empty(activity,"No team events yet.");
  }catch(e){message(e.message);}
}
byId("workspace-picker").addEventListener("change",()=>switchWorkspace(byId("workspace-picker").value));
byId("create-team").addEventListener("click",async()=>{
  const control=byId("create-team");control.disabled=true;
  try{const team=await request("/api/workspaces","POST",{name:byId("new-team-name").value.trim()});switchWorkspace(team.id);}
  catch(e){message(e.message);control.disabled=!githubConnected;}
});
byId("join-team").addEventListener("click",async()=>{
  const control=byId("join-team");control.disabled=true;
  try{const team=await request("/api/workspaces/join","POST",{code:byId("join-code").value.trim()});byId("join-code").value="";switchWorkspace(team.id);}
  catch(e){message(e.message);control.disabled=!githubConnected;}
});
byId("refresh-team").addEventListener("click",refreshTeam);
byId("invite-member").addEventListener("click",async()=>{
  const control=byId("invite-member");control.disabled=true;byId("invitation-code").value="";show("invitation-result",false);
  try{
    const invite=await request("/api/team/invitations","POST",{github_login:byId("invite-login").value.trim(),role:byId("invite-role").value});
    byId("invitation-code").value=invite.code;byId("invitation-description").textContent="Share privately with "+invite.github_login+". It is bound to this GitHub account and expires in 24 hours.";
    byId("invite-login").value="";show("invitation-result",true);await refreshTeam();
  }catch(e){message(e.message);}finally{control.disabled=false;}
});
byId("copy-invite").addEventListener("click",async()=>{
  try{await navigator.clipboard.writeText(byId("invitation-code").value);message("Invitation code copied.",true);}
  catch(e){message("Select and copy the code from the field.");}
});
function closeQuick(){
  const dialog=byId("quick-dialog");if(dialog.open)dialog.close();
}
function renderQuick(){
  const term=byId("quick-search").value.trim().toLowerCase(),results=byId("quick-results");
  results.replaceChildren();
  const match=(...values)=>values.some(value=>String(value||"").toLowerCase().includes(term));
  const group=(title,items)=>{
    if(!items.length)return;
    const label=element("p",title,"command-group");results.append(label);
    for(const [name,context,action] of items){
      const control=element("button",undefined,"command-item");control.type="button";
      control.append(element("strong",name),element("small",context));
      control.addEventListener("click",async()=>{closeQuick();try{await action();}catch(e){message(e.message);}});results.append(control);
    }
  };
  group("Pages",Object.entries(views).filter(([key,info])=>match(key,...info)).map(([key,info])=>[info[0],"Go to page",()=>navigate(key)]));
  if(term){
    group("Repositories",connectedRows.filter(r=>r.accessible&&match(r.full_name)).slice(0,8).map(r=>[r.full_name,"Connected repository",()=>{
      byId("connected-search").value=r.full_name;byId("connected-filter").value="all";connectedPage=0;navigate("repositories");renderConnected();
      byId("connected-search").focus();
    }]));
    group("Assessments",scanRows.filter(s=>match(s.full_name,s.commit_sha,s.branch_ref)).slice(0,8).map(s=>[s.full_name,branch(s.branch_ref)+" · "+s.commit_sha.slice(0,12)+" · "+outcome(s),()=>{
      byId("scan-search").value="";byId("scan-filter").value="all";scanPage=0;return scanDetails(s.id,true);
    }]));
  }
  if(!results.children.length)empty(results,"No matches in your current workspace.");
}
function openQuick(){
  if(byId("workspace").hidden)return;
  const dialog=byId("quick-dialog");
  if(dialog.open)return;
  byId("quick-search").value="";renderQuick();dialog.showModal();byId("quick-search").focus();
}
byId("quick-open").addEventListener("click",openQuick);
byId("quick-close").addEventListener("click",closeQuick);
byId("quick-search").addEventListener("input",renderQuick);
byId("quick-search").addEventListener("keydown",event=>{
  if(!["ArrowDown","Enter"].includes(event.key))return;
  const first=byId("quick-results").querySelector("button");
  if(first){event.preventDefault();if(event.key==="Enter")first.click();else first.focus();}
});
document.addEventListener?.("keydown",event=>{
  if((event.ctrlKey||event.metaKey)&&event.key.toLowerCase()==="k"&&!byId("workspace").hidden){
    event.preventDefault();openQuick();
  }
});
for(const button of document.querySelectorAll("nav [data-view]"))button.addEventListener("click",()=>navigate(button.dataset.view));
for(const button of document.querySelectorAll("[data-jump]"))button.addEventListener("click",()=>navigate(button.dataset.jump));
for(const control of document.querySelectorAll("[data-metric]"))control.addEventListener("click",()=>{
  if(control.dataset.metric==="repos"){
    byId("connected-search").value="";byId("connected-filter").value="all";connectedPage=0;navigate("repositories");renderConnected();
  }else{
    byId("scan-search").value="";byId("scan-filter").value=({allow:"ALLOW",deny:"DENY",active:"active"})[control.dataset.metric];
    scanPage=0;navigate("assessments");renderScans();
  }
});
byId("scan-search").addEventListener("input",()=>{scanPage=0;renderScans();});byId("scan-filter").addEventListener("change",()=>{scanPage=0;renderScans();});
byId("scan-prev").addEventListener("click",()=>{scanPage=Math.max(0,scanPage-1);renderScans();});
byId("scan-next").addEventListener("click",()=>{scanPage++;renderScans();});
byId("refresh-posture").addEventListener("click",refreshPosture);
byId("posture-search").addEventListener("input",()=>{posturePage=0;renderPosture();});byId("posture-filter").addEventListener("change",()=>{posturePage=0;renderPosture();});
byId("posture-prev").addEventListener("click",()=>{posturePage=Math.max(0,posturePage-1);renderPosture();});byId("posture-next").addEventListener("click",()=>{posturePage++;renderPosture();});
byId("refresh-scans").addEventListener("click",refreshScans);byId("refresh").addEventListener("click",refresh);
async function linkProvider(provider){try{const result=await request("/api/auth/"+provider+"/link","POST");location.assign(result.url);}catch(e){message(e.message);}}
byId("github-link").addEventListener("click",()=>linkProvider("github"));
byId("setup-github").addEventListener("click",()=>linkProvider("github"));
byId("setup-refresh").addEventListener("click",refresh);
byId("repo-search").addEventListener("input",renderAvailable);
byId("connected-search").addEventListener("input",()=>{connectedPage=0;renderConnected();});
byId("connected-filter").addEventListener("change",()=>{connectedPage=0;renderConnected();});
byId("connected-prev").addEventListener("click",()=>{connectedPage=Math.max(0,connectedPage-1);renderConnected();});
byId("connected-next").addEventListener("click",()=>{connectedPage++;renderConnected();});
byId("select-visible").addEventListener("click",()=>{for(const r of visibleRepositories()){if(selectedRepos.size>=50)break;selectedRepos.add(r.id);}renderAvailable();});
byId("clear-selection").addEventListener("click",()=>{selectedRepos.clear();renderAvailable();});
byId("connect-selected").addEventListener("click",connectSelection);
byId("google-link").addEventListener("click",()=>linkProvider("google"));
byId("logout").addEventListener("click",async()=>{try{await request("/api/logout","POST");signedOut();location.assign("/");}catch(e){message(e.message);}});
(async()=>{
  try{
    const providers=await request("/api/auth/providers");show("google-login",providers.google);
    const me=await request("/api/me"),identity=me.github_login||me.google_email||"Account";
    byId("identity").textContent=identity;byId("identity").title=identity;byId("avatar").textContent=identity.slice(0,1).toUpperCase();
    workspaceRole=me.role||"owner";workspaceType=me.workspace_type||"personal";githubConnected=!!me.github_authorized;
    byId("active-workspace-name").textContent=me.workspace_name||"Personal workspace";byId("active-workspace-role").textContent=workspaceRole;
    show("repository-onboarding",canManage());show("repository-setup",canManage());show("repository-selection",canManage());
    await loadWorkspaces();
    checksEnabled=!!me.checks_enabled;byId("github-checks-state").textContent=checksEnabled?"Inline GitHub annotations enabled by operator.":"Inline GitHub annotations are disabled. The required commit status still works.";
    byId("install").href=me.install_url;byId("setup-install").href=me.install_url;show("setup-install",me.github_authorized);show("setup-github",!me.github_authorized);
    byId("github-connection").textContent=me.github_authorized?"Connected as "+identity:"Connect GitHub to continue";show("install",me.github_authorized);show("github-link",!me.github_authorized);show("google-link",providers.google&&!me.google_email);
    show("workspace",true);show("quick-open",true);show("account",true);show("sidebar",true);show("breadcrumb",true);show("public-brand",false);
    navigate("overview");await refresh();
    if(!byId("workspace").hidden&&reposLoaded&&!connectedRows.length&&canManage())navigate("repositories");
  }catch(e){if(byId("login").hidden){message(e.message);if(workspaceSelection)show("personal-fallback",true);}}
})();
