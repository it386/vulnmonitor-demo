/* Explicitly synthetic UI preview; no API/server access, credentials, scanning, or writes. */
(() => {
  const now=new Date().toISOString();
  const assets=[
    {id:'sample1',name:'Serwer testowy A',host:'192.0.2.10',port:443},
    {id:'sample2',name:'Serwer testowy B',host:'100.100.10.1',port:22},
    {id:'sample3',name:'Węzeł testowy C',host:'192.168.10.20',port:443},
    {id:'sample4',name:'Host testowy D',host:'host.example',port:80}
  ];
  const completed=(id,n,critical)=>({id,finished_at:now,database_updated_at:now,os:{ID:'ubuntu',VERSION_ID:'24.04'},scanner_package_count:10,finding_count:n,critical_count:critical});
  const summaries=[{asset_id:'sample1',remediation_state:'none',latest:{id:'s1',status:'succeeded'},completed:completed('s1',2,1)},{asset_id:'sample2',remediation_state:'none',latest:{id:'s2',status:'succeeded'},completed:completed('s2',1,0)},{asset_id:'sample3',remediation_state:'blocked',latest:{id:'s3',status:'succeeded'},completed:completed('s3',0,0)}];
  const criticalFinding={id:'CVE-2099-1000',evidence_index:0,package:'example-package',installed:'1.0',fixed:'1.1',severity:'CRITICAL',priority:'urgent',priority_reasons:['critical'],cvss:9.8,kev:false,epss:null,epss_current:false,remediation_hint:'draft_available'};
  const highFinding={id:'CVE-2099-1001',evidence_index:1,package:'example-package',installed:'1.0',fixed:'1.2',severity:'HIGH',priority:'urgent',priority_reasons:['kev','high','epss_high'],cvss:8.1,kev:true,epss:0.73,epss_date:now.slice(0,10),epss_current:true,remediation_hint:'draft_available'};
  const plan={id:'example-plan',status:'reviewed',proposal:{cve:'CVE-2099-1000',package:'example-package',observed_version:'1.0',scanner_fixed_version:'1.1',distribution:'ubuntu',release:'24.04'},simulation_status:'succeeded',simulation_result:{candidate:'1.1'},approval:{id:'example-approval',status:'recorded',candidate:'1.1',approved_at:now,expires_at:new Date(Date.now()+300000).toISOString(),preflight_status:'succeeded',apply_status:'succeeded',verification_scan_id:'example-verification',verification_status:'not_reported'}};
  const incident={...plan,id:'example-incident-plan',proposal:{...plan.proposal,cve:'CVE-2099-1004'},approval:{...plan.approval,id:'example-incident-approval',apply_status:'unknown',execution_id:'demo-execution',verification_scan_id:'example-diagnostic',verification_status:'diagnostic_candidate_seen'}};
  const svc={identity:{vendor:'example',product:'example-service',version:'1.0'},findings:[{id:'CVE-2099-1002',match:'version_match',cvss:8.1,epss:0.2,known_exploited:true,description:'Example only / Przykład',nvd_url:'https://example.invalid'},{id:'CVE-2099-1003',match:'version_match',cvss:5.0,epss:null,known_exploited:false,description:'Example only / Przykład',nvd_url:'https://example.invalid'}],nvd_history_complete:true};
  const networkObservations=[{title:'Synthetic service observation',severity:8.6,cves:['CVE-2099-1001','CVE-2099-1005'],description:'Example only',solution:'Verify vendor advisory',oid:'example-1'},{title:'Synthetic configuration observation',severity:5.0,cves:[],description:'Example only',solution:'Review configuration',oid:'example-2'}];
  const networkPriority=[{...networkObservations[0],id:'CVE-2099-1001',evidence_index:0,severity:'HIGH',scanner_score:8.6,cvss:8.1,kev:true,epss:0.73,epss_current:true,epss_date:now.slice(0,10),priority:'urgent',priority_reasons:['kev','high','epss_high']},{...networkObservations[0],id:'CVE-2099-1005',evidence_index:0,severity:'HIGH',scanner_score:8.6,cvss:7.6,kev:false,epss:0.03,epss_current:true,epss_date:now.slice(0,10),priority:'high',priority_reasons:['high']},{...networkObservations[1],id:'',evidence_index:1,severity:'MEDIUM',scanner_score:5.0,cvss:null,kev:null,epss:null,epss_current:false,priority:'review',priority_reasons:[]}];
  const json=(body,status=200)=>Promise.resolve(new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json'}}));
  window.fetch=(input,init={})=>{
    const url=new URL(typeof input==='string'?input:input.url,location.origin);
    if(url.origin!==location.origin||!url.pathname.startsWith('/api/')||(init.method||'GET')!=='GET')return json({detail:'Read-only demonstration'},403);
    const p=url.pathname;
    if(p==='/api/setup/status')return json({required:false});
    if(p==='/api/workspaces')return json([{id:'demo',name:'Demo · sample data',role:'viewer'}]);
    if(p.endsWith('/assets'))return json(assets);
    if(p.endsWith('/asset-scan-results'))return json(summaries);
    if(p.endsWith('/asset-openvas-risks'))return json([{asset_id:'sample1',latest_id:'ov1',completed_id:'ov1',status:'succeeded',remote_state:'Done',cancel_requested:false,finished_at:now,critical:0,finding_count:2,truncated:false}]);
    if(p.endsWith('/asset-service-risks')||p.endsWith('/scans'))return json([]);
    if(p.endsWith('/notifications'))return json({items:[{id:'demo-notice',asset_name:assets[0].name,source:'linux',event_type:'initial_findings',severity:'CRITICAL',created_at:now,read_at:null,payload:{new_count:1,escalated_count:0}}],unread:1,next_offset:null});
    if(p.endsWith('/openvas-scan/ov1/prioritized-findings')){const items=url.searchParams.get('only_kev')==='true'?networkPriority.filter(x=>x.kev===true):networkPriority;const offset=Number(url.searchParams.get('offset')||0);return json({items:items.slice(offset,offset+25),total:items.length,observation_count:networkObservations.length,next_offset:offset+25<items.length?offset+25:null,catalog_freshness:{nvd:true,kev:true,epss:true},truncated:false})}
    if(p.endsWith('/openvas-scan/ov1/findings'))return json({items:networkObservations,total:networkObservations.length,next_offset:null,truncated:false});
    if(p.endsWith('/findings')){let items=p.includes('/s1/')?[criticalFinding,highFinding]:p.includes('/s2/')?[highFinding]:[];if(url.searchParams.get('order')==='priority')items=items.slice().sort((a,b)=>Number(b.kev===true)-Number(a.kev===true));if(url.searchParams.get('only_kev')==='true')items=items.filter(x=>x.kev===true);const offset=Number(url.searchParams.get('offset')||0),limit=Number(url.searchParams.get('limit')||50);return json({items:items.slice(offset,offset+limit),total:items.length,offset,next_offset:offset+limit<items.length?offset+limit:null,catalog_freshness:{nvd:true,kev:true,epss:true}})}
    if(p.endsWith('/remediation-plans'))return json({simulation_enabled:true,preflight_enabled:true,apply_enabled:false,remediation_state:p.includes('/sample3/')?'blocked':'none',next_offset:null,items:p.includes('/sample1/')?[plan]:p.includes('/sample3/')?[incident]:[]});
    if(p.endsWith('/service-identity'))return json(p.includes('/sample1/')?svc:{identity:null,findings:[]});
    if(p.endsWith('/service-schedule'))return json({enabled:false,interval_hours:24,scheme:null,pinned_ip:null,next_run_at:null,paused_reason:null});
    if(p.endsWith('/service-probe'))return json({job:null,matches:null});
    if(p.endsWith('/approvals'))return json({items:[],next_offset:null});
    if(p.endsWith('/openvas-diagnostics'))return json({enabled:true,state:'reported',checked_at:new Date().toISOString(),report:{manager_version:'22.7',metadata_complete:false,feeds:[{type:'NVT',version:'209901010000',state:'syncing'},{type:'CERT',version:'209901010000',state:'version_reported'},{type:'SCAP',version:null,state:'unknown'},{type:'GVMD_DATA',version:'209901010000',state:'version_reported'}],configuration:{visible:true,scan_usage_reported:true,nvt_count:42},scanner:{visible:true,operational_status:'not_checked'}}});
    if(p.endsWith('/openvas-schedule'))return json({profile_enabled:true,schedule:p.includes('/sample1/')?{enabled:true,interval_hours:24,next_run_at:new Date(Date.now()+300000).toISOString(),paused_reason:'waiting_for_metadata'}:null});
    if(p.endsWith('/openvas-scan'))return json({enabled:true,scope_allowed:p.includes('/sample1/'),job:null});
    return json({detail:'No demo data'},404);
  };
  const banner=()=>{document.getElementById('demo-notice').textContent=document.documentElement.lang==='en'?'DEMO · Sample data only · Read-only · No scans or patches':'DEMO · Wyłącznie dane przykładowe · Tylko do odczytu · Bez skanowania i napraw';};
  new MutationObserver(banner).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});
})();
