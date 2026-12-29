// Unified picker/drop behavior, using the actual bundled worker, on hosted and standalone HTML.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { gzipSync, zstdCompressSync } from "node:zlib";
import { lz4 } from "./lz4.mjs";

export async function checkInputRouting(browser, base, root) {
  const upload = (name, buffer) => ({name, mimeType:"application/octet-stream", buffer:Buffer.from(buffer)});
  const pcap = readFileSync(join(root,"web/examples/nxdomain.pcap"));
  const pcapng = readFileSync(join(root,"corpus/loopback/http_small.pcapng"));
  const log = type => upload("renamed-"+type, ["#separator \\x09","#set_separator\t,","#empty_field\t(empty)","#unset_field\t-","#path\t"+type,"#fields\tcustom\tts","#types\tstring\ttime","test\t1.0"].join("\n"));
  const eve = upload("renamed-log", '{"event_type":"dns"}\n{"event_type":"alert","alert":{"severity":2,"signature":"test"}}\n');
  const choose = (page, files) => page.setInputFiles("#file", files);
  const drop = (page, files) => page.locator("#dropzone").evaluate((zone, inputs) => {
    const dataTransfer = new DataTransfer();
    for (const f of inputs) dataTransfer.items.add(new File([Uint8Array.from(f.bytes)],f.name));
    zone.dispatchEvent(new DragEvent("drop", { bubbles:true,cancelable:true,dataTransfer }));
  },files.map(f=>({name:f.name,bytes:[...f.buffer]})));
  const ready = (page, frames) => page.waitForFunction(n=>document.getElementById("status").textContent.startsWith(n+" frames parsed"),frames);
  for (const url of [base,pathToFileURL(join(root,"web/pkg/oxishark.html")).href]) {
    const page = await browser.newPage({serviceWorkers:"block",viewport:{width:390,height:844}});
    const errors=[], requests=[];
    page.on("pageerror", e=>errors.push(e.message));
    try {
      await page.goto(url,{waitUntil:"networkidle"});
      page.on("request",r=>{if (/^https?:/.test(r.url())) requests.push(r.resourceType());});
      await page.context().setOffline(true);
      assert.equal(await page.$eval("#welcome",e=>e.scrollWidth-e.clientWidth),0);
      assert.equal(await page.locator("#pick").count(),1);
      for (const [source,frames] of [[pcap,16],[pcapng,13]]) {
        for (const [name,encode] of [["plain",b=>b],["gzip",gzipSync],["lz4",lz4],["zstd",zstdCompressSync]]) {
          const file=upload("not-"+name+".log",encode(source));
          for (const send of [choose,drop]) {
            await send(page,[file]);
            await ready(page,frames);
            await page.waitForFunction(n=>document.getElementById("displayed").textContent.startsWith(n+" of "+n),frames);
            await page.click("#close");
            await page.waitForSelector("#welcome",{state:"visible"});
            await page.waitForFunction(()=>!document.getElementById("capture-name").textContent);
          }
        }
      }
      // Real capture worker opened event held at the UI edge: newer invalid
      // choice and log modal must survive the older capture's late completion.
      const holdOpened = () => page.evaluate(()=>{
          const descriptor=Object.getOwnPropertyDescriptor(Worker.prototype,"onmessage");
          Object.defineProperty(Worker.prototype,"onmessage",{
            ...descriptor,
            set(handler) {
              descriptor.set.call(this,event=>{
                if(event.data?.type==="opened" && !window.releaseOpened) {
                  window.releaseOpened=()=>{
                    Object.defineProperty(Worker.prototype,"onmessage",descriptor);
                    delete window.releaseOpened;
                    handler.call(this,event);
                  };
                } else handler.call(this,event);
              });
            },
          });
        });
      for (const kind of ["invalid", "logs", "eve"]) {
        await holdOpened();
        await choose(page,[upload("slow-capture",pcap)]);
        await page.waitForFunction(()=>typeof window.releaseOpened==="function");
        if (kind==="invalid") {
          await drop(page,[upload("unrecognized","not a capture")]);
          await page.waitForFunction(()=>document.getElementById("input-status").textContent.includes("Unrecognized"));
        } else {
          await drop(page,[kind==="logs"?log("dns"):eve]);
          await page.waitForSelector(kind==="logs"?"#logs-body tr":"#eve-body tr");
        }
        await page.evaluate(()=>window.releaseOpened());
        await ready(page,16);
        assert.ok(await page.isVisible("#welcome"));
        assert.ok(await page.isVisible("#pick"));
        if (kind==="invalid") {
          assert.match(await page.textContent("#input-status"),/Unrecognized/);
          assert.ok(await page.isVisible("#input-status"));
        } else {
          const id=kind==="logs"?"logs":"eve";
          assert.ok(await page.$eval("#"+id,e=>e.contains(document.activeElement)));
          await page.keyboard.press("Escape");
          await page.waitForSelector("#"+id,{state:"hidden"});
          assert.equal(await page.evaluate(()=>document.activeElement.id),"pick");
        }
        await page.keyboard.press("Escape");
        await page.waitForSelector("#welcome",{state:"hidden"});
        await page.click("#close");
        await page.waitForSelector("#welcome",{state:"visible"});
        await page.waitForFunction(()=>!document.getElementById("capture-name").textContent);
      }
      // Native chooser launch precedes its change/cancel event. If a
      // capture completes in that window, the origin must still be visible.
      const folderPath=mkdtempSync(join(tmpdir(),"oxishark-routing-folder-"));
      writeFileSync(join(folderPath,"dns.log"),log("dns").buffer);
      try {
        const testNative = async (picker,input,choice) => {
          await holdOpened();
          await choose(page,[upload("slow-capture",pcap)]);
          await page.waitForFunction(()=>typeof window.releaseOpened==="function");
          const pending=page.waitForEvent("filechooser");
          await page.locator(picker).click();
          const chooser=await pending;
          // Deliberately finish the real worker before providing any file.
          await page.evaluate(()=>window.releaseOpened());
          await ready(page,16);
          assert.ok(await page.isVisible("#welcome"));
          assert.ok(await page.isVisible(picker));
          if(choice===null) {
            // Playwright cannot dismiss the intercepted OS chooser itself;
            // deliver the actual cancel event to exercise its page handler.
            await page.locator(input).dispatchEvent("cancel");
            assert.ok(await page.isVisible(picker));
            assert.equal(await page.evaluate(()=>document.activeElement.id),picker.slice(1));
            assert.equal(await page.textContent("#input-status"),"");
          } else {
            await chooser.setFiles(choice);
            if(picker==="#pick"&&choice[0]?.name==="invalid") {
              await page.waitForFunction(()=>document.getElementById("input-status").textContent.includes("Unrecognized"));
              assert.ok(await page.isVisible("#input-status"));
              assert.ok(await page.isVisible("#pick"));
            } else {
              await page.waitForSelector("#logs-body tr");
              await page.keyboard.press("Escape");
              await page.waitForSelector("#logs",{state:"hidden"});
              assert.ok(await page.isVisible(picker));
              assert.equal(await page.evaluate(()=>document.activeElement.id),picker.slice(1));
            }
          }
          await page.keyboard.press("Escape");
          await page.waitForSelector("#welcome",{state:"hidden"});
          await page.click("#close");
          await page.waitForSelector("#welcome",{state:"visible"});
          await page.waitForFunction(()=>!document.getElementById("capture-name").textContent);
        };
        await testNative("#pick","#file",[upload("invalid","not a capture")]);
        await testNative("#pick","#file",[log("dns")]);
        await testNative("#pick","#file",null);
        if(await page.isVisible("#open-folder")) {
          await testNative("#open-folder","#input-folder",folderPath);
          await testNative("#open-folder","#input-folder",null);
        }
      } finally {rmSync(folderPath,{recursive:true,force:true});}
      // Keep the existing capture through routing errors and both local log viewers.
      await choose(page,[upload("renamed-capture",pcap)]);
      await ready(page,16);
      await page.click("#open-more");
      const fail = async (files,re) => {
        await drop(page,files);
        await page.waitForFunction(s=>document.getElementById("input-status").textContent.includes(s),re);
        assert.match(await page.textContent("#displayed"),/^16 of 16/);
        assert.ok(await page.isHidden("#logs"));
        assert.ok(await page.isHidden("#eve"));
      };
      await fail([upload("unknown.pcap","no capture")],"Unrecognized");
      await fail([upload("unknown.json",'{"not_eve":1}')],"not recognized");
      await fail([upload("truncated",Buffer.from("d4c3b2a1","hex"))],"truncated");
      await fail([log("dns"),eve],"Mixed file types");
      await fail([upload("capture",pcap),upload("capture2",pcap)],"one capture");
      await fail([eve,eve],"one Suricata");
      await fail([log("dns"),upload("bad","random")],"Unrecognized");
      for (const send of [choose,drop]) {
        await send(page,[log("dns"),log("conn")]);
        await page.waitForSelector("#logs-body tr");
        assert.equal(await page.locator("#logs-picker option").count(),2);
        assert.match(await page.textContent("#logs-body"),/test/);
        await page.keyboard.press("Escape");
        await page.waitForSelector("#logs",{state:"hidden"});
        await send(page,[eve]);
        await page.waitForSelector("#eve-body tr");
        assert.equal(await page.locator("#eve-body tr").count(),2);
        await page.keyboard.press("Escape");
        await page.waitForSelector("#eve",{state:"hidden"});
      }
      // Delay a real file read; a newer drop must win and never open the old EVE viewer.
      await page.locator("#dropzone").evaluate(zone=>{
        const sliced=File.prototype.slice;
        File.prototype.slice=function(start,end) {
          if(this.name==="slow-eve"&&start===0){
            const blob=sliced.call(this,start,end);
            return {arrayBuffer:()=>new Promise(resolve=>{
              window.releaseSlow=()=>blob.arrayBuffer().then(resolve);
              File.prototype.slice=sliced;
            })};
          }
          return sliced.call(this,start,end);
        };
        const dataTransfer=new DataTransfer();
        dataTransfer.items.add(new File(['{"event_type":"dns"}'],"slow-eve"));
        zone.dispatchEvent(new DragEvent("drop",{bubbles:true,cancelable:true,dataTransfer}));
      });
      await page.waitForFunction(()=>typeof window.releaseSlow==="function");
      await drop(page,[log("dns")]);
      await page.waitForSelector("#logs-body tr");
      await page.evaluate(()=>window.releaseSlow());
      await page.waitForFunction(()=>document.getElementById("input-status").textContent==="");
      assert.ok(await page.isHidden("#eve"));
      await page.keyboard.press("Escape");
      assert.match(await page.textContent("#displayed"),/^16 of 16/);
      assert.deepEqual(requests,[]);
      assert.deepEqual(errors,[]);
    } finally {await page.close();}
  }
  console.log("[input routing] picker and drop, all capture codecs, renamed, mixed, logs/EVE, stale read, offline and narrow layout");
}
