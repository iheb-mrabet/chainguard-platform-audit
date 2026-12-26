// Dependency-free controller regression test. The browser layout is exercised separately.
const assert=require("node:assert/strict");
const fs=require("node:fs");
const path=require("node:path");
const root=path.join(__dirname,"../chainguard/cloud/web");
class Node {
  constructor(tag="div"){this.tag=tag;this.children=[];this.handlers={};this.attributes={};this.dataset={};this.value="";this.hidden=false;this.disabled=false;this.textContent="";}
  append(...nodes){this.children.push(...nodes);}
  replaceChildren(...nodes){this.children=nodes;this.textContent="";}
  addEventListener(name,fn){this.handlers[name]=fn;}
  setAttribute(name,value){this.attributes[name]=value;}
  removeAttribute(name){delete this.attributes[name];}
  focus(){}
  showModal(){this.open=true;}
  close(){this.open=false;}
  scrollIntoView(){}
  async click(){await this.handlers.click?.();}
  walk(){return [this,...this.children.flatMap(n=>n.walk())];}
}
const markup=fs.readFileSync(path.join(root,"index.html"),"utf8");
const nodes=Object.fromEntries([...markup.matchAll(/\bid="([^"]+)"/g)].map(m=>[m[1],new Node()]));
const nav=["overview","repositories","assessments","activity","vulnerabilities","teams"].map(view=>Object.assign(new Node("button"),{dataset:{view}}));
nodes["scan-filter"].value="all";
nodes["posture-filter"].value="all";
const metrics=["repos","allow","deny","active"].map(metric=>Object.assign(new Node("button"),{dataset:{metric}}));
global.document={documentElement:new Node("html"),getElementById:id=>{assert.ok(nodes[id],id);return nodes[id];},createElement:tag=>new Node(tag),querySelectorAll:selector=>selector==="nav [data-view]"?nav:selector==="[data-metric]"?metrics:[]};
let consent=true;
global.window={confirm:()=>consent};
global.location={assign:()=>{}};
const repo={id:"7",full_name:"owner/project",accessible:true,private:true,default_branch:"main"};
const scan={id:"scan-one",full_name:repo.full_name,commit_sha:"a".repeat(40),branch_ref:"refs/heads/main",status:"completed",outcome:"DENY",delivery_state:"sent",result:{policy_version:"0.4.0",outcome:"DENY",signed_evidence:{},reasons:["test policy"],scans:["baseline-code","baseline-secrets","baseline-config","gitleaks","semgrep","trivy"].map(scanner=>({scanner,status:"complete",findings:scanner==="semgrep"?1:0})),findings:[{scanner:"semgrep",severity:"HIGH",rule:"unsafe-call",file:"src/quantity.py",line:11}]}};
const proposal={id:"proposal-one",finding_index:0,status:"review",proposal_sha256:"b".repeat(64),proposal:{payload:{file:"src/quantity.py",rationale:"Use integer parsing",verification:"Check valid inputs",validation_contract:"functional-v2",scanner_validation_passed:true,runtime_validation:{language:"python",syntax:"passed",baseline_tests:"passed",candidate_tests:"passed",tests_executed:true},validation_passed:true,diff:"- old\n+ new"}}};
let repairs=[],connected=true,authorized=true,scheduledStatus="completed",freshScan=null,resolutionScan=null;
let nextPoll=null;
global.setTimeout=fn=>{nextPoll=fn;return 1;};
global.clearTimeout=()=>{nextPoll=null;};
const requests=[];
global.fetch=async (url,{method,body:payload})=>{
  requests.push([method,url]);
  let body,status=200;
  if(url==="/api/auth/providers")body={google:true};
  else if(url==="/api/me")body={github_login:"owner",github_authorized:true,install_url:"https://github.com/apps/chainguard/installations/new"};
  else if(!authorized)status=401;
  else if(url==="/api/workspaces")body={workspaces:[{id:"personal",name:"Personal workspace",kind:"personal",role:"owner"}]};
  else if(url==="/api/repositories")body={repositories:connected?[repo]:[],available:connected?[]:[repo]};
  else if(url==="/api/repositories/7"){connected=method==="POST";body={};}
  else if(url==="/api/repositories/connect"){assert.deepEqual(JSON.parse(payload).repository_ids,["7"]);connected=true;body={};}
  else if(url==="/api/repositories/7/policy"){assert.deepEqual(JSON.parse(payload),{profile:"strict",revision:1});repo.policy_profile="strict";repo.policy_revision=2;body={id:"scan-one",status:"queued",duplicate:false};}
  else if(url==="/api/repositories/7/pr-checks"){repo.pr_checks_enabled=JSON.parse(payload).enabled;body={enabled:repo.pr_checks_enabled};}
  else if(url==="/api/repositories/7/pull-requests")body={pull_requests:[{number:42,title:"Improve validation",commit:"a".repeat(40),branch:"refs/heads/feature",draft:false}]};
  else if(url==="/api/repositories/7/pull-requests/42/scan")body={id:"scan-one",status:"queued",duplicate:false};
  else if(url==="/api/repositories/7/scan"){
    const duplicate=!!freshScan;
    freshScan={...scan,id:"scan-new",assessment_attempt:2,status:"running",outcome:null,result:null,delivery_state:"waiting"};
    body={id:freshScan.id,status:freshScan.status,duplicate};
  }
  else if(url==="/api/posture")body={repositories:[{repository_id:"7",full_name:repo.full_name,branch:"main",assessment_id:"scan-one",commit:scan.commit_sha,status:"complete",outcome:"DENY",findings:1,severity_counts:{HIGH:1}}],repository_count:1,complete:1,incomplete:0,unassessed:0,active:0,severity_counts:{HIGH:1}};
  else if(url==="/api/repositories/7/vulnerabilities")body={full_name:repo.full_name,branch:"main",current:{id:"scan-one",commit:scan.commit_sha},previous:null,comparable:false,counts:{uncompared:1},findings:[{rule:"unsafe-call",scanner:"baseline-code",file:"app.py",line:2,state:"uncompared",severity:"HIGH"}]};
  else if(url==="/api/operations")body={services:[{service:"cg_worker",online:true}],queue:{queued:1,running:0,expired_leases:0,pending_delivery:0,abandoned_delivery:0}};
  else if(url==="/api/audit")body={events:[{action:"repository.connected",repository_id:"7"}]};
  else if(url==="/api/scans")body={scans:connected?[...(freshScan?[freshScan]:[]),scan,{...scan,id:"scan-two",outcome:"ALLOW",commit_sha:"c".repeat(40)}]:[]};
  else if(url==="/api/scans/scan-new")body=scheduledStatus==="completed"?{...scan,id:"scan-new",assessment_attempt:2}:freshScan;
  else if(url==="/api/scans/scan-new/remediations")body={enabled:true,provider:"groq",publish_enabled:true,proposals:[]};
  else if(url==="/api/scans/scan-one")body=scheduledStatus==="running"?{...scan,status:"running",outcome:null,result:null,delivery_state:"waiting"}:scan;
  else if(url==="/api/scans/scan-one/retry")body={id:"scan-one",status:"queued",duplicate:false};
  else if(url==="/api/scans/scan-one/resolve-dependencies?consent=true"){
    assert.equal(method,"POST");
    resolutionScan={...scan,id:"scan-resolution",resolution_available:false,assessment_attempt:3,result:{...scan.result,dependency_resolution:{
      state:"scanned",target:"CPython 3.11.0 / Linux x86_64",resolved_packages:5,scanned_packages:5,findings:[
        {scanner:"trivy",category:"dependency",rule:"CVE-2000-0001",severity:"HIGH",package:"example",installed_version:"1",fixed_version:"2",advisory_title:"Example dependency advisory",advisory_description:"Published advisory details"}]}}};
    body={id:resolutionScan.id,status:"completed",duplicate:false};
  }
  else if(url==="/api/scans/scan-resolution")body=resolutionScan;
  else if(url==="/api/scans/scan-resolution/remediations")body={enabled:true,provider:"groq",proposals:[]};
  else if(url==="/api/scans/scan-one/remediations")body={enabled:true,provider:"groq",publish_enabled:true,proposals:repairs};
  else if(url.startsWith("/api/scans/scan-one/remediations?")){assert.equal(method,"POST");repairs=[proposal];body={};}
  else if(url.startsWith("/api/scans/scan-one/remediations/proposal-one/publish?")){assert.equal(method,"POST");repairs=[{...proposal,status:"published",approved_sha256:proposal.proposal_sha256,pr_url:"https://github.com/owner/project/pull/1"}];body={};}
  else throw Error("Unexpected request "+url);
  return {status,ok:status===200,json:async()=>body};
};
const find=(id,label)=>{const item=nodes[id].walk().find(n=>n.textContent===label);assert.ok(item,label);return item;};
require(path.join(root,"cloud.js"));
(async()=>{
  for(let i=0;i<20&&nodes["metric-deny"].textContent!==1;i++)await new Promise(setImmediate);
  assert.equal(nodes["metric-allow"].textContent,1);
  assert.equal(nodes["metric-deny"].textContent,1);
  assert.equal(nodes["metric-repos"].textContent,1);
  find("next-action","Open assessment");
  assert.equal(document.documentElement.attributes["data-theme"],"light");
  await nodes["theme-toggle"].click();
  assert.equal(document.documentElement.attributes["data-theme"],"dark");
  await nodes["theme-toggle"].click();
  await nodes["nav-toggle"].click();
  assert.equal(nodes["sidebar"].attributes["data-menu"],"open");
  await metrics[2].click();
  assert.equal(nodes["sidebar"].attributes["data-menu"],"closed");
  assert.ok(nodes["coverage-overview"].walk().some(n=>n.className==="evidence-cell coverage-complete"));
  assert.ok(nodes["assessment-sequence"].walk().some(n=>n.className==="sequence-item sequence-deny"));
  assert.equal(nodes["scan-filter"].value,"DENY");
  await nodes["quick-open"].click();
  assert.ok(nodes["quick-dialog"].open);
  nodes["quick-search"].value="owner/project";nodes["quick-search"].handlers.input();
  assert.ok(nodes["quick-results"].walk().some(n=>n.textContent==="Connected repository"));
  await nodes["quick-close"].click();
  assert.equal(nodes["quick-dialog"].open,false);
  for(let i=0;i<20&&!nodes["posture-rows"].walk().some(n=>n.textContent==="Findings");i++)await new Promise(setImmediate);
  await nav[4].click();await find("posture-rows","Findings").click();
  find("vulnerability-detail","unsafe-call");
  await nav[2].click();
  nodes["scan-filter"].value="DENY";nodes["scan-filter"].handlers.change();
  assert.equal(nodes.scans.children.length,1);
  nodes["scan-search"].value="no-match";nodes["scan-search"].handlers.input();
  find("scans","No assessments match your filters.");
  nodes["scan-search"].value="project";nodes["scan-search"].handlers.input();
  await find("scans","Details").click();
  find("scan-detail","Review blocking finding");
  const dossier=nodes["scan-detail"].walk();
  const headingIndex=t=>dossier.findIndex(n=>n.textContent===t);
  assert.ok(headingIndex("Policy decision")<headingIndex("Findings (1)"));
  assert.ok(headingIndex("Findings (1)")<headingIndex("Assessment coverage"));
  assert.ok(headingIndex("Assessment coverage")<headingIndex("Scan stages"));
  find("scan-detail","SAST scope: bounded baseline analysis and configured Semgrep rules. Data flows across class methods, functions or files may be missed. No CodeQL evidence is collected.");
  assert.equal(nodes["scan-detail"].walk().filter(n=>n.className==="proof-step proof-done").length,1);
  scan.result.scans.find(stage=>stage.scanner==="trivy").status="error";
  await find("scan-detail","Refresh details").click();
  find("scan-detail","Assessment evidence incomplete");
  find("scan-detail","DENY");
  assert.ok(!nodes["scan-detail"].walk().some(n=>n.textContent==="Preview AI fix"));
  const trivy=scan.result.scans.find(stage=>stage.scanner==="trivy");
  Object.assign(trivy,{status:"incomplete",diagnostic:"dependency_inventory_missing",manifest_families:["python"],packages:0,package_targets:0});
  await find("scan-detail","Refresh details").click();
  find("scan-detail","Dependency inventory unavailable");
  find("scan-detail","Preview AI fix");
  assert.ok(nodes["scan-detail"].walk().some(n=>n.textContent.includes("pyproject.toml alone")));
  trivy.status="complete";delete trivy.diagnostic;delete trivy.packages;delete trivy.package_targets;delete trivy.manifest_families;
  await find("scan-detail","Refresh details").click();
  const severitySelect=nodes["scan-detail"].walk().find(n=>n.tag==="select"&&n.attributes["aria-label"]==="Severity");
  assert.ok(severitySelect,"Severity filter must expose an explicit accessible name");
  severitySelect.value="CRITICAL";severitySelect.handlers.change();
  find("scan-detail","0 of 1 displayed findings");
  severitySelect.value="HIGH";severitySelect.handlers.change();
  find("scan-detail","1 of 1 displayed findings");
  assert.equal(find("scan-detail","Download signed evidence").href,"/api/scans/scan-one/evidence");
  consent=false;await find("scan-detail","Propose AI fix").click();
  assert.ok(!requests.some(([method])=>method==="POST"));
  consent=true;await find("scan-detail","Propose AI fix").click();
  assert.ok(requests.some(([method,url])=>method==="POST"&&url.includes("consent=true")));
  assert.equal(nodes["scan-detail"].walk().filter(n=>n.className==="proof-step proof-done").length,4);
  // A scanner-only preview never gets a completed tests or approval link.
  const untested={...proposal,status:"blocked",proposal:{payload:{...proposal.proposal.payload,validation_passed:false,runtime_validation:{syntax:"passed",baseline_tests:"not_run",candidate_tests:"not_run",tests_executed:false}}}};
  repairs=[untested];await find("scan-detail","Refresh details").click();
  assert.equal(nodes["scan-detail"].walk().filter(n=>n.className==="proof-step proof-done").length,3);
  assert.ok(!nodes["scan-detail"].walk().some(n=>n.textContent==="Approve draft pull request"));
  repairs=[proposal];await find("scan-detail","Refresh details").click();
  await find("scan-detail","Approve draft pull request").click();
  assert.ok(requests.some(([method,url])=>method==="POST"&&url.includes("proposal_sha256="+proposal.proposal_sha256)&&url.includes("approve=true")));
  assert.equal(find("scan-detail","Review draft on GitHub").href,repairs[0].pr_url);
  assert.equal(nodes["scan-detail"].walk().filter(n=>n.className==="proof-step proof-done").length,6);
  find("scan-detail","Recorded on GitHub");
  assert.ok(nodes["scan-detail"].walk().some(n=>n.className==="proof-step proof-done"&&n.walk().some(x=>x.textContent==="Draft PR created")));
  const validUrl=repairs[0].pr_url;
  repairs[0].pr_url="https://example.invalid/pull/1";
  await find("scan-detail","Refresh details").click();
  find("scan-detail","Unverified proof");
  assert.equal(nodes["scan-detail"].walk().filter(n=>n.className==="proof-step proof-done").length,5);
  repairs[0].pr_url=validUrl;
  repairs[0].status="publish_failed";
  await find("scan-detail","Refresh details").click();
  find("scan-detail","Publication failed");
  assert.ok(nodes["scan-detail"].walk().some(n=>n.className==="proof-step proof-broken"&&n.walk().some(x=>x.textContent==="Draft PR created")));
  repairs[0].status="published";
  await nav[1].click();assert.equal(nodes["scan-detail"].hidden,true);
  scheduledStatus="running";await find("connected","Scan").click();
  assert.ok(requests.some(([method,url])=>method==="POST"&&url.endsWith("/7/scan")));
  assert.ok(requests.some(([method,url])=>method==="GET"&&url==="/api/scans/scan-new"));
  assert.equal(nodes["view-assessments"].hidden,false);
  assert.equal(nodes["scan-detail"].hidden,false);
  assert.equal(nodes.status.textContent,"New assessment submitted. Tracking its progress.");
  // A queued/running assessment follows itself until completion.
  await nav[1].click();scheduledStatus="running";
  await find("connected","Scan").click();
  assert.equal(nodes.status.textContent,"Assessment already in progress. Tracking the active scan.");
  assert.ok(nextPoll);
  find("scan-detail","Assessment running. Results refresh automatically while this detail is open.");
  scheduledStatus="completed";nextPoll();
  for(let i=0;i<20&&!nodes["scan-detail"].walk().some(n=>n.textContent==="Download signed evidence");i++)await new Promise(setImmediate);
  assert.equal(find("scan-detail","Download signed evidence").href,"/api/scans/scan-new/evidence");
  // Historical details still refer to the original immutable assessment.
  scan.retry_available=true;
  // Use the original row, not the fresh scan at the top.
  await nodes.scans.walk().filter(n=>n.textContent==="Details")[1].click();
  await find("scan-detail","Retry incomplete scan").click();
  assert.ok(requests.some(([method,url])=>method==="POST"&&url.endsWith("/retry")));
  scan.retry_available=false;
  scan.resolution_available=true;
  scan.result.scans=scan.result.scans.map(stage=>stage.scanner==="trivy"?{...stage,status:"incomplete",diagnostic:"dependency_inventory_missing",manifest_families:["python"]}:stage);
  await find("scan-detail","Refresh details").click();
  find("scan-detail","Potentially unsafe Python call");
  find("scan-detail","Technical details & recommended action");
  consent=false;await find("scan-detail","Resolve Python dependencies").click();
  assert.ok(!requests.some(([method,url])=>method==="POST"&&url.includes("resolve-dependencies")));
  consent=true;await find("scan-detail","Resolve Python dependencies").click();
  find("scan-detail","Dependency candidate");
  find("scan-detail","Example dependency advisory");
  find("scan-detail","Published advisory details");
  assert.equal(find("scan-detail","Download candidate requirements.txt").href,"/api/scans/scan-resolution/dependency-inventory");
  await nav[1].click();
  await find("connected","Disconnect").click();assert.equal(nodes["metric-repos"].textContent,0);
  await nodes["select-visible"].click();
  assert.equal(nodes["connect-selected"].textContent,"Connect selected (1)");
  await nodes["connect-selected"].click();assert.equal(nodes["metric-repos"].textContent,1);
  await find("connected","Enable auto PR scans").click();assert.equal(repo.pr_checks_enabled,true);
  nodes["connected-search"].value="nothing";nodes["connected-search"].handlers.input();
  find("connected","No connected repositories match your filters.");
  nodes["connected-search"].value="project";nodes["connected-search"].handlers.input();
  await find("connected","Policy").click();
  await find("policy-panel","Apply strict and reassess").click();
  assert.equal(repo.policy_profile,"strict");
  await nav[1].click();
  await find("connected","Pull requests").click();
  find("pull-request-panel","#42 Improve validation");
  await find("pull-request-panel","Scan PR").click();
  assert.ok(requests.some(([method,url])=>method==="POST"&&url.endsWith("/pull-requests/42/scan")));
  assert.equal(nodes["view-assessments"].hidden,false);
  authorized=false;await nodes.refresh.handlers.click();
  assert.equal(nodes.workspace.hidden,true);assert.equal(nodes.login.hidden,false);assert.equal(nodes.scans.children.length,0);
  console.log("Cloud controller regression checks passed.");
})().catch(error=>{console.error(error);process.exitCode=1;});
