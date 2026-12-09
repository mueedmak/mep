import fs from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {finalizePresentation} from 'file:///C:/Users/Abdul%20Mueed/.codex/plugins/cache/openai-primary-runtime/presentations/26.1207.11428/skills/presentations/container_tools/artifact_tool_utils.mjs';
const root='A:/LATEST_FYP_MIDEVAL/FYP/Reports/presentation-update-2026-12-08';
const skill='C:/Users/Abdul Mueed/.codex/plugins/cache/openai-primary-runtime/presentations/26.1207.11428/skills/presentations';
const runtime='C:/Program Files/WindowsApps/OpenAI.CodexPrimaryRuntime.v26-1207-868-0_26.1207.868.0_x64__3k8sg7r9htsxt/dependencies';
const original=root+'/build/original.pptx';
await fs.mkdir(root+'/output',{recursive:true});
const result=await finalizePresentation({
 workspaceDir:root,candidatePath:root+'/build/candidate.pptx',
 finalPath:root+'/output/CAVE-OT FYP-2 Final Presentation v4.pptx',
 pythonExecutable:runtime+'/python/python.exe',
 integrityValidatorPath:skill+'/container_tools/inspect_presentation_package_integrity.py',
 layoutValidatorPath:skill+'/container_tools/inspect_presentation_layout_geometry.py',
 layoutArgs:['--expected-slide-size-emu','18288000,10287000','--validate-bullet-geometry','--cover-role','cover',...[3,4,7,10,11].flatMap(n=>['--require-native-table-slide',String(n)])],
 requiredNativeTableOwnerSlides:[3,4,7,10,11],requiredNativeChartOwnerSlides:[],
 fontPolicy:{basis:'reference',families:['DM Sans','Aileron','Aileron Bold','TT Hoves Bold'],referencePath:original,referenceSha256:createHash('sha256').update(await fs.readFile(original)).digest('hex')},
 verifyArtifactToolImport:true,receiptPath:root+'/build/validation.json',
});
console.log(JSON.stringify(result));
