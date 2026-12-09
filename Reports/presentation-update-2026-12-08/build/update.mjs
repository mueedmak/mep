import fs from 'node:fs/promises';
import {FileBlob,PresentationFile} from 'file:///C:/Program%20Files/WindowsApps/OpenAI.CodexPrimaryRuntime.v26-1207-868-0_26.1207.868.0_x64__3k8sg7r9htsxt/dependencies/node/node_modules/@oai/artifact-tool/dist/artifact_tool.mjs';
import {makeNativeBulletParagraphs,makeSpeakerNotesParagraphs} from 'file:///C:/Users/Abdul%20Mueed/.codex/plugins/cache/openai-primary-runtime/presentations/26.1207.11428/skills/presentations/container_tools/artifact_tool_utils.mjs';

const root='A:/LATEST_FYP_MIDEVAL/FYP/Reports/presentation-update-2026-12-08';
const p=await PresentationFile.importPptx(await FileBlob.load(root+'/build/original.pptx'));
const original=[...p.slides.items];
const records=(await p.inspect({select:'$.slides[*]',include:['id','index','elements.id','elements.name','elements.kind','elements.text','elements.style','notes.text']})).records;
const blue='#005A9C',navy='#1C3E5D',ink='#172B3A';
const font='DM Sans';
const source={
 cvss:'https://www.first.org/cvss/v3.1/specification-document',
 guide:'https://www.first.org/cvss/v3.1/user-guide#2-1-CVSS-Measures-Severity-not-Risk',
 epss:'https://www.first.org/epss/',kev:'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
 nist:'https://csrc.nist.gov/pubs/sp/800/82/r3/final',
 regression:'Testing/reports/cleanup-final-2026-12-04.xml',
 equivalent:'Testing/reports/refactor-equivalence-2026-12-04.json',
 live:'Testing/reports/cleanup-live-2026-12-04.json',
 ai:'Testing/reports/cleanup-ai-2026-12-04.json',
 restore:'Testing/reports/cleanup-backup-2026-12-04.json',
 cleanup:'Reports/CODE_CLEANUP_RESULTS_2026-12-04.md',
 audit:'Reports/FORMULA_SOURCE_AUDIT_2026-12-04.md',
};
function object(index,name){const e=records[index].elements.filter(e=>e.name===name);if(e.length!==1)throw Error(`Ambiguous ${index}/${name}`);return p.resolve(e[0].id);}
function set(index,name,text,style={},position){const s=object(index,name);s.text=text;s.text.style={fontSize:'27pt',typeface:font,color:ink,autoFit:'none',...style};if(position)s.position=position;return s;}
function box(s,name,text,x,y,w,h,size=27,color=ink,bold=false){const b=s.shapes.add({name,geometry:'textbox',position:{left:x,top:y,width:w,height:h},fill:'none',line:{style:'solid',fill:'none',width:0}});b.text=text;b.text.style={typeface:font,fontSize:`${size}pt`,color,bold,verticalAlignment:'top',autoFit:'none',insets:0};return b;}
function title(s,text){return box(s,'Title',text,120,66,1680,100,46,blue,true);}
function foot(s,text){box(s,'Source',text,120,1020,1660,38,10.5,'#526575');}
function notes(s,cues,sources=[]){const old=String(s.speakerNotes.text||'').trim();s.speakerNotes.text=makeSpeakerNotesParagraphs({cues:[...cues,...(old?['Previous notes retained: '+old]:[])],sources});}
function list(s,name,items,x,y,w,h,size=27){const b=box(s,name,'',x,y,w,h,size);b.text=makeNativeBulletParagraphs(items,{marginLeftPoints:25,hangingPoints:13,spaceAfterPoints:16});return b;}
function fresh(){const s=p.slides.add({width:1920,height:1080,background:{fill:'#FFFFFF'}});return s;}
function styleTable(t,rows,cols,size=25){
 t.borders.assign({style:'solid',fill:'#243B4D',width:1.5});
 for(let r=0;r<rows;r++)for(let c=0;c<cols;c++){
  const cell=t.getCell(r,c);cell.fill='#FFFFFF';
  cell.text.style={typeface:font,fontSize:`${size}pt`,bold:c===0,color:c===0?navy:ink,alignment:'left',verticalAlignment:'middle',autoFit:'none',insets:18};
 }
}
function table(s,values,widths,x=120,y=250,w=1680,h=700,size=25){const t=s.tables.add({rows:values.length,columns:values[0].length,left:x,top:y,width:w,height:h,columnWidths:widths,values});styleTable(t,values.length,values[0].length,size);return t;}

// Cover: retain the supplied artwork, names and visual hierarchy.
set(0,'TextBox 9','Context-Aware Vulnerability Engine for\nIndustrial IT/OT Networks',{fontSize:'31pt',color:blue,alignment:'center'},{left:70,top:345,width:825,height:170});
set(0,'TextBox 10','CAVE-OT',{fontSize:'132pt',color:blue,bold:true,alignment:'center'},{left:20,top:75,width:930,height:243});
set(0,'TextBox 11','Team members',{fontSize:'30pt',bold:true,color:blue},{left:220,top:615,width:650,height:65});
set(0,'TextBox 12','Amna Asif 22I-8777',{fontSize:'29pt',color:blue},{left:220,top:690,width:680,height:55});
set(0,'TextBox 15','Abdul Mueed Malik 22I-1622',{fontSize:'29pt',color:blue},{left:220,top:747,width:700,height:55});
set(0,'TextBox 16','M. Nameer Khan 22I-1695',{fontSize:'29pt',color:blue},{left:220,top:804,width:700,height:55});
set(0,'TextBox 13','Supervisor',{fontSize:'30pt',bold:true,color:blue},{left:220,top:882,width:680,height:55});
set(0,'TextBox 14','Dr. Subhanullah',{fontSize:'29pt',color:blue},{left:220,top:945,width:680,height:55});
notes(original[0],["15 seconds. Introduce the team and the project as an analyst decision-support system for a simulated water-treatment network. Goals section including the next slide totals 1 minute 30 seconds.","Opening: We help analysts work out which vulnerability candidates deserve investigation on critical OT assets, then review evidence and remediation advice."],['Supplied presentation: project title, team and supervisor','README.md: current behavior and simulation limits']);

// Goals: keep the supplied three-column artwork, shorten the content.
set(1,'TextBox 26','Water-treatment operations depend on availability. Analysts need to identify which CVE candidates affect critical devices before planning a change.',{fontSize:'27pt',alignment:'left'},{left:110,top:595,width:400,height:360});
const goals=set(1,'TextBox 27','',{fontSize:'25pt'},{left:690,top:570,width:530,height:435});
goals.text=makeNativeBulletParagraphs(['Discover observed network assets','Retrieve and assess CVE candidates','Prioritize findings using OT context','Review policies and potential paths','Generate advice for human review'],{marginLeftPoints:22,hangingPoints:12,spaceAfterPoints:12});
set(1,'TextBox 31','Project scope',{fontSize:'39pt',color:blue,alignment:'center'},{left:1315,top:90,width:560,height:100});
set(1,'TextBox 30','Project goals',{fontSize:'39pt',color:blue,alignment:'center'},{left:570,top:90,width:650,height:100});
set(1,'TextBox 29','Motivation',{fontSize:'39pt',color:blue,alignment:'center'},{left:140,top:96,width:350,height:100});
const scope=set(1,'TextBox 28','',{fontSize:'26pt'},{left:1325,top:592,width:510,height:405});
scope.text=makeNativeBulletParagraphs(['Simulated IT/OT water-treatment testbed','Evidence review before confirmation','Human decisions, with advisory output'],{marginLeftPoints:22,hangingPoints:12,spaceAfterPoints:20});
notes(original[1],["75 seconds. Explain the operational problem, then the objectives. A severe CVE is only useful to an analyst when the product and version evidence support applicability.","Explain that passive traffic supplies observed endpoints. Configured vendor, product and firmware identities remain unverified until evidence supports them.","The platform recommends actions. It does not patch, isolate or reconfigure plant devices. Move to faculty feedback at elapsed 1:30."],['README.md','smart_discover.py','cve_applicability.py',source.nist]);

// Faculty feedback: preserve the supplied editable table.
set(2,'TextBox 3','Faculty feedback',{fontSize:'36pt',bold:true,color:blue,alignment:'center'});
set(2,'TextBox 4','Response and status',{fontSize:'36pt',bold:true,color:blue,alignment:'center'},{left:900,top:154,width:670,height:75});
const feedback=object(2,'Table 2');
const feedbackRows=[
 ['Readability','Larger text, clearer contrast and lighter metric colors'],
 ['Vulnerability matching','Vendor/product checks, firmware bounds and evidence review'],
 ['Scoring explanation','Separate published severity from custom prioritization'],
 ['Parameter sources','FIRST and CISA define inputs. NIST informs OT context'],
 ['Formula and weights','Source audit complete. Weight calibration remains pending'],
];
feedbackRows.forEach((row,r)=>row.forEach((v,c)=>feedback.cells.set(r,c,v)));styleTable(feedback,5,2,25);
foot(original[2],'Sources: project formula audit, current implementation and dashboard styles');
notes(original[2],["60 seconds. These feedback topics come from the supplied deck and our evaluation discussion. Do not claim the panel raised additional issues without a record.","Explain the visual changes with the live dashboard. CVE matches now retain evidence status and inclusive/exclusive version bounds.","The source audit resolves what each source means. Calibration of the custom weights still needs independent evaluation, so do not say that all formula feedback is fully resolved."],[source.audit,'Dashboard/static/readability.css','cve_applicability.py','Reports/report-review-2026-12-06/REVIEW.md']);

const provenance=fresh();title(provenance,'Scoring sources and remaining validation');
box(provenance,'Subtitle','Published inputs support the definitions. The combined score uses project assumptions',120,180,1680,60,27,navy);
table(provenance,[
 ['CVSS','Technical severity, with Environmental scoring when a full vector exists'],
 ['EPSS','Probability of exploitation in the next 30 days'],
 ['CISA KEV','Catalog evidence of known exploitation'],
 ['OT context','Plant criticality, recent IDS events and confirmed anomalies'],
 ['Custom combination','Version cave-ot-3. Coefficients require independent calibration'],
],[420,1260],120,290,1680,650,25);
foot(provenance,'Sources: FIRST CVSS v3.1 and EPSS, CISA KEV, NIST SP 800-82 Rev. 3, project formula audit');
notes(provenance,["45 seconds. CVSS expresses severity, EPSS estimates exploitation probability and KEV identifies known exploitation. Their published definitions do not prescribe our combination.","The current implementation uses configurable project constants and a capped display score. State clearly that these coefficients remain experimental and have not undergone independent calibration.","If asked for the exact calculation, use backup slide 11. No numerical weights were changed during the code cleanup. Feedback section totals 1:45, ending at elapsed 3:15."],[source.cvss,source.guide,source.epss,source.kev,source.nist,source.audit,'contextual_risk.py','risk_policy.py']);

// Progress: retain the original five-topic arrangement, correcting review states.
set(3,'TextBox 2','Work since the previous evaluation',{fontSize:'45pt',bold:true,color:blue,alignment:'center'},{left:120,top:65,width:1680,height:100});
box(original[3],'Subtitle','Evidence review and remediation now form an integrated analyst workflow',180,182,1560,70,29,navy);
const progress=[
 ['TextBox 3','Evidence review','Review identity, version and advisory evidence before confirming applicability',120,350,480,255],
 ['TextBox 4','AI remediation','Retrieve finding context, generate advice and apply deterministic checks',720,350,480,255],
 ['TextBox 5','Human decisions','Approve, reject or defer advice with an audit record',1320,350,480,255],
 ['TextBox 6','Integrated analysis','Connect assets, findings, policy results and potential paths',240,740,660,220],
 ['TextBox 7','Code and testing','Refactor core logic, document modules and record automated results',1060,740,660,220],
];
for(const [name,head,body,x,y,w,h]of progress){const b=set(3,name,'',{fontSize:'27pt'},{left:x,top:y,width:w,height:h});b.text=[{runs:[{run:head,style:{bold:true,color:navy,fontSize:'31pt'}}],spaceAfter:1700},{runs:[body]}];}
foot(original[3],'Sources: implementation status, code cleanup results and saved verification reports, 4 December 2026');
notes(original[3],["60 seconds. Describe the work since the previous evaluation without suggesting every feature was first created in this period. The advisor existed previously but was not demonstrated, and has since received integration and review safeguards.","Evidence review separates candidates from confirmed applicability. Advice generation requires a confirmed, current eligible finding.","Distinguish human advice decisions from policy recommendations: APPROVE/RESTRICT/REMEDIATE/NEEDS_REVIEW belongs to the policy engine. Advice review uses APPROVED/REJECTED/DEFERRED."],[source.cleanup,'Dashboard/evidence_api.py','Dashboard/remediation_api.py','policy_gatekeeper.py']);

const remediation=fresh();title(remediation,'Remediation advisor and human review');
box(remediation,'Subtitle','Advice stays attached to the finding and its supporting evidence',120,180,1680,65,29,navy);
const steps=[['1','Check eligibility','Use a confirmed, current finding'],['2','Retrieve context','Include CVE evidence and plant policy'],['3','Review advice','Check unsafe, unsupported or stale output'],['4','Record decision','Approve, reject or defer with a rationale']];
steps.forEach(([n,h,b],i)=>{const y=315+i*146;box(remediation,'Step '+n,n,135,y,80,80,39,blue,true);box(remediation,'Panel heading '+n,h,270,y,540,65,31,navy,true);box(remediation,'Step detail '+n,b,850,y+3,900,100,28);});
box(remediation,'Review boundary','The advisor never changes device configuration',270,930,1500,60,29,blue,true);
foot(remediation,'Sources: remediation API, gatekeeper rules and disposable real-provider integration test');
notes(remediation,["60 seconds. Show the distinction between evidence review and remediation review. First establish applicability, then request an advisory summary.","The gatekeeper returns ALLOW, BLOCK or NEEDS_REVIEW. Human review status is PENDING, APPROVED, REJECTED or DEFERRED. Approval rechecks evidence so an old recommendation cannot silently authorize a changed finding.","Safety checks implement project rules, not a guarantee of industrial safety. The recorded real-provider test used a deliberately fictional asset and CVE in a disposable database schema. It demonstrates integration, not advice accuracy."],['Dashboard/remediation_api.py','policy_gatekeeper.py',source.ai]);

// Actual validation replaces the placeholder test matrix.
set(6,'TextBox 3','Verification',{fontSize:'36pt',bold:true,color:blue,alignment:'center'},{left:165,top:155,width:420,height:70});
set(6,'TextBox 4','Recorded result',{fontSize:'36pt',bold:true,color:blue,alignment:'center'},{left:680,top:155,width:650,height:70});
set(6,'TextBox 5','Evidence date',{fontSize:'34pt',bold:true,color:blue,alignment:'center'},{left:1390,top:155,width:400,height:70});
const tests=object(6,'Table 2');tests.columnTracks=[{mode:'fr',value:1},{mode:'fr',value:1.7},{mode:'fr',value:.7}];
const testRows=[
 ['Regression suite','239 passed, zero failures or skips','4 Dec 2026'],
 ['Refactor equivalence','2,000 synthetic cases, zero mismatches','4 Dec 2026'],
 ['Monitoring integration','2 fresh cycles, 15 assets, 187 CVE candidates','4 Dec 2026'],
 ['AI integration','1 real provider call on a fictional finding','4 Dec 2026'],
 ['Decision audit','Review returned HTTP 200 and saved audit row','4 Dec 2026'],
 ['Encrypted restore','15 assets and 187 associations restored','4 Dec 2026'],
];
testRows.forEach((row,r)=>row.forEach((v,c)=>tests.cells.set(r,c,v)));styleTable(tests,6,3,22.5);
foot(original[6],'Source: saved local verification reports. These checks do not establish model accuracy or plant safety');
notes(original[6],["60 seconds. These are recorded local runs from 4 December, not fresh accuracy experiments or a claim that CI is green.","The regression suite passed all 239 cases. The 2,000 synthetic comparisons check preservation of behavior after refactoring, not whether the decisions are objectively correct.","The monitoring run observed 15 assets and 187 CVE candidates. Candidate count is not confirmed vulnerability count. The advisor call used fictional evidence and an isolated schema. Recovery also used a disposable target and left production records unchanged.","Code quality improvements include purpose docstrings across 156 Python modules, clearer core functions and separation of page scripts/styles. SRS performance and independent accuracy gaps remain open. Progress section totals 3 minutes, ending at elapsed 6:15."],[source.regression,source.equivalent,source.live,source.ai,source.restore,source.cleanup]);

// Demo handoff: retain source wave artwork, replace the oversized WordArt.
set(8,'TextBox 2','Live demonstration',{fontSize:'72pt',bold:true,color:blue,alignment:'center'},{left:280,top:230,width:1380,height:180});
set(8,'TextBox 3','Evidence review and remediation advisor',{fontSize:'39pt',bold:true,color:navy,alignment:'center'},{left:220,top:475,width:1480,height:95});
box(original[8],'Demo route','Select a finding, inspect evidence, generate advice and record a decision',280,655,1380,145,31,blue).text.alignment='center';
box(original[8],'Backup navigation','Technical backup follows for questions',570,860,780,60,23,'#526575').text.alignment='center';
notes(original[8],["15 seconds to hand over. Prepared introduction totals 6:30: goals 1:30, faculty feedback 1:45 and progress 3:00, plus this handoff. Leave the remaining allocated time for the development-project demo.","Demo route: show dashboard freshness, select an asset and candidate, explain identity/applicability evidence, then open an eligible confirmed finding in remediation. Explain the provider output and gatekeeper verdict before recording a human decision.","Use a clearly labeled prepared/disposable example when real applicability is unconfirmed. Never manufacture verification just to make a demo recommendation eligible.","Authentication is disabled in this local demo at the user's request. Do not claim the live session demonstrates access-control enforcement. Backup slides 9–13 support questions."],['Reports/DEMO_GUIDE.md','README.md','Dashboard/templates/base.html']);

// Architecture remains a backup. Update broad storage/ingestion descriptions.
set(4,'Title','System architecture',{fontSize:'45pt',bold:true,color:blue,alignment:'center'});
set(4,'Rounded Rectangle 35','Host snapshot ingestion',{fontSize:'24pt',alignment:'center'});
set(4,'Rounded Rectangle 36','Evidence and policy review',{fontSize:'24pt',alignment:'center'});
set(4,'Rounded Rectangle 37','On-demand advice and checks',{fontSize:'24pt',alignment:'center'});
set(4,'Rounded Rectangle 49','PostgreSQL assessments, local audit/accounts and model files',{fontSize:'24pt',alignment:'center'});
set(4,'Rounded Rectangle 54','Suricata fast.log',{fontSize:'24pt',alignment:'center'});
set(4,'Rounded Rectangle 55','Prepared CVE/threat data',{fontSize:'24pt',alignment:'center'});
foot(original[4],'Backup: logical layers. The engine analyzes traffic before the host ingests its complete snapshot');
notes(original[4],["Backup slide, outside the timed introduction. Explain this as a logical layered view, not a literal execution sequence.","Actual sequence: traffic capture and discovery, anomaly/CVE/risk/path analysis, atomic checksummed snapshot, host validation and ingestion, evidence reassessment, policy/path refresh, then analyst views. Remediation generation happens on demand.","The host watcher handles files, not packets. PostgreSQL stores assessments, local SQLite stores account/audit information, and models and manifests use file storage."],['README.md','docker/engine','file_watcher.py','Database/sync_db.py','Dashboard/remediation_api.py']);

set(5,'TextBox 3','Module',{fontSize:'36pt',bold:true,color:blue,alignment:'center'});
set(5,'TextBox 4','Implemented technique',{fontSize:'36pt',bold:true,color:blue,alignment:'center'},{left:800,top:155,width:760,height:75});
const techniques=object(5,'Table 2');
const techniqueRows=[['CVE applicability','TF-IDF retrieval, CPE/version checks and analyst evidence'],['Prioritization','Custom cave-ot-3 score with separate severity basis'],['Anomaly detection','Isolation Forest, prior baseline and confirmation guards'],['Policy checks','Deterministic rules with unknown/not-applicable outcomes'],['Potential paths','Bounded NetworkX search on configured topology'],['Remediation','Groq generation, gatekeeper checks and human review']];
techniqueRows.forEach((row,r)=>row.forEach((v,c)=>techniques.cells.set(r,c,v)));styleTable(techniques,6,2,24);
foot(original[5],'Backup: potential paths depend on configured connectivity and do not prove exploitation');
notes(original[5],["Backup slide. TF-IDF is candidate retrieval. Product/version checks require evidence and preserve unknown cases. Isolation Forest identifies deviations with project confirmation guards.","A trained risk classifier is not the deployed decision method. The optional historical classifier does not override deterministic policy.","Potential paths represent configured reachability assumptions. The search limits paths to seven edges and uses an inverse source-risk traversal cost. That cost is a heuristic, not an exploit probability."],['cve_applicability.py','anomaly_detector.py','contextual_risk.py','Policy_Compliance/policy_engine.py','attack_path.py',source.cleanup]);

const formula=fresh();title(formula,'Current prioritization formula');
box(formula,'Subtitle','Experimental project heuristic, version cave-ot-3',120,180,1680,60,29,navy);
box(formula,'Equation','T = S(0.5 + 0.5C) + 0.75E + 0.75K\n      + 1.5 min(W / 30, 1) + A\nP = round(min(T, 10), 1)',160,300,1600,245,38,blue,true);
table(formula,[['S, C','S: Environmental severity with full v3.1 vector, otherwise reported CVSS\nC: configured criticality, 0–1'],['E, K','E: EPSS, 0–1. K: KEV membership, 0 or 1'],['W, A','W: recent IDS events weighted 1, 0.6 or 0\nA: confirmed anomaly suspicion, 0–1']], [300,1380],120,610,1680,335,22.5);
foot(formula,'Source: contextual_risk.py and risk_policy.py. Constants are project choices and remain uncalibrated');
notes(formula,["Backup slide. This reproduces the implementation, not a formula prescribed by FIRST, NIST or IEC. The local window defaults to 300 seconds and IDS event weights are 1, 0.6 and 0 by severity. Unconfirmed anomalies do not contribute through the live caller.","Worked example, explicitly hypothetical: S=8, C=0.8, E=0.2, K=1, W=6 and A=0 gives 7.2+0.15+0.75+0.3=8.4. The uncapped total T is retained for sorting, while P is the capped one-decimal display.","The 0.5 floor moderates the criticality multiplier, while the caps bound signal contributions. These explain implementation intent, not empirical calibration. Independent labeled validation and sensitivity analysis remain pending.","Custom priority bands reuse 4/7/9 boundaries and place zero in LOW. They are display bands, not exploitation probabilities. Official CVSS treats zero severity separately as None."],['contextual_risk.py: score_details and get_risk_tier','risk_policy.py',source.audit,source.cvss,source.guide]);

// Remaining work uses the supplied future-work artwork.
set(9,'TextBox 27','Remaining validation and future work',{fontSize:'43pt',bold:true,color:blue,alignment:'center'});
const remaining=[['TextBox 30','Weight calibration'],['TextBox 29','Validate ranking on independently labeled OT cases'],['TextBox 36','SRS traceability'],['TextBox 35','Document remaining gaps and approve scope changes'],['TextBox 39','Plant and scale tests'],['TextBox 38','Measure latency, load and realistic operating behavior'],['TextBox 33','Report alignment'],['TextBox 32','Correct workflows, add actual results and readable figures']];
for(const[name,text]of remaining)set(9,name,text,{fontSize:name==='TextBox 29'||name==='TextBox 35'||name==='TextBox 38'||name==='TextBox 32'?'25.5pt':'26pt',bold:['TextBox 30','TextBox 36','TextBox 39','TextBox 33'].includes(name)});
for(const[name,text]of [['TextBox 40','01'],['TextBox 42','02'],['TextBox 43','03'],['TextBox 41','04']])set(9,name,text,{fontSize:'25pt',bold:true,color:'#FFFFFF',alignment:'center'});
notes(original[9],["Backup slide. State these as remaining tasks, not completed outcomes. The December report review found missing exact formula presentation, absent measured results and mismatched workflow terminology.","Code cleanup and automated tests establish maintainability and tested behavior, not independent prioritization accuracy or industrial safety. The original SRS still requires explicit delivery-gap tracking and approval for changes.","Semantic retrieval and wider rule coverage are possible later improvements, contingent on labeled evaluation. Do not imply that real-plant deployment or large-network performance has already been demonstrated."],['docs/SRS_TRACEABILITY.md','Reports/report-review-2026-12-06/REVIEW.md',source.audit]);

// References: keep editable, concise and linked. Detailed local evidence lives in notes.
set(7,'TextBox 2','References and evidence',{fontSize:'43pt',bold:true,color:blue},{left:120,top:70,width:1680,height:95});
const reference=object(7,'TextBox 3');reference.position={left:120,top:230,width:1680,height:735};
const refs=[
 ['FIRST, CVSS v3.1 specification and User Guide, section 2.1',source.guide],
 ['FIRST, Exploit Prediction Scoring System',source.epss],
 ['CISA, Known Exploited Vulnerabilities catalog',source.kev],
 ['NIST, SP 800-82 Rev. 3, Guide to OT Security, 2023',source.nist],
 ['Salton and Buckley, Term-Weighting Approaches, 1988','https://doi.org/10.1016/0306-4573(88)90021-0'],
 ['Liu, Ting and Zhou, Isolation Forest, ICDM 2008','https://doi.org/10.1109/ICDM.2008.17'],
 ['NetworkX Developers, documentation','https://networkx.org/documentation/stable/'],
 ['CAVE-OT, saved verification and formula audit, December 2026',null],
];
reference.text=refs.map(([label,uri],i)=>({spaceAfter:2400,runs:[{run:`[${i+1}] ${label}`,style:{fontSize:'25.5pt',color:blue},...(uri?{link:{uri,isExternal:true}}:{})}]}));
reference.text.style={typeface:font,fontSize:'25.5pt',color:blue,autoFit:'none',insets:0};
notes(original[7],["Backup reference slide. Source definitions and the custom implementation have separate provenance. The project's formula audit records the unsupported-weight limitation.","Published algorithm references establish the underlying retrieval and anomaly methods, not the correctness of custom thresholds. Local reports contain the exact recorded runs and their limits."],[source.cvss,source.guide,source.epss,source.kev,source.nist,source.regression,source.equivalent,source.live,source.ai,source.restore,source.audit]);

// Set narrative order. Backup slides stay visible for easy navigation after the demo.
const order=[original[0],original[1],original[2],provenance,original[3],remediation,original[6],original[8],original[4],original[5],formula,original[9],original[7]];
p.slides.reorder(order.map(s=>s.id));
for(let i=0;i<order.length;i++){
 order[i].hidden=false;
 if(i>0)box(order[i],'Slide number',String(i+1),1810,1020,70,35,11,'#526575').text.alignment='right';
 if(i>=8)box(order[i],'Backup label','BACKUP',1710,18,130,35,11,'#526575');
}

await fs.mkdir(root+'/build/updated',{recursive:true});
await (await PresentationFile.exportPptx(p)).save(root+'/build/candidate.pptx');
await fs.writeFile(root+'/build/updated-inspect.json',JSON.stringify((await p.inspect({select:'$.slides[*]',include:['id','index','elements.id','elements.name','elements.kind','elements.text','elements.position','elements.style','notes.text']})).records,null,2));
for(let i=0;i<order.length;i++){
 const blob=await p.export({slide:order[i],format:'png',scale:1});
 await fs.writeFile(root+`/build/updated/slide-${i+1}.png`,new Uint8Array(await blob.arrayBuffer()));
 const layout=await order[i].export({format:'layout'});await fs.writeFile(root+`/build/updated/slide-${i+1}.layout.json`,await layout.text());
 console.log('Rendered updated',i+1);
}
console.log('Saved 13 slides: 8 timed introduction/demo, 5 technical backups');
