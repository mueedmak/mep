import fs from 'node:fs/promises';
import {FileBlob, PresentationFile} from 'file:///C:/Program%20Files/WindowsApps/OpenAI.CodexPrimaryRuntime.v26-1207-868-0_26.1207.868.0_x64__3k8sg7r9htsxt/dependencies/node/node_modules/@oai/artifact-tool/dist/artifact_tool.mjs';
const root='A:/LATEST_FYP_MIDEVAL/FYP/Reports/presentation-update-2026-12-08';
await fs.mkdir(root+'/build/original',{recursive:true});
await fs.copyFile('D:/Downloads/CAVE-OT FYP-2 Final Presentation v3.pptx',root+'/build/original.pptx');
const p=await PresentationFile.importPptx(await FileBlob.load(root+'/build/original.pptx'));
const data=await p.inspect({select:'$.slides[*]',include:['id','index','layout','elements.id','elements.name','elements.kind','elements.text','elements.position','elements.style','notes.text']});
await fs.writeFile(root+'/build/original-inspect.json',JSON.stringify(data.records,null,2));
for(let i=0;i<p.slides.items.length;i++){
 const blob=await p.export({slide:p.slides.getItem(i),format:'png',scale:1});
 await fs.writeFile(root+`/build/original/slide-${i+1}.png`,new Uint8Array(await blob.arrayBuffer()));
 console.log('Rendered original',i+1);
}
