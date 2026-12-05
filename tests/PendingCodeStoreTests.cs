using System;
using System.IO;
using HermesBridge;
class PendingCodeStoreTests {
 static void Check(bool state,string text){if(!state)throw new Exception(text);}
 static int Main(){
  string root=Path.Combine(Path.GetTempPath(),"hermes-pending-code-"+Guid.NewGuid().ToString("N"));
  Directory.CreateDirectory(root);
  try{
   string path=Path.Combine(root,"pending-code");
   Check(PendingCodeStore.Read(path)=="","missing code not blank");
   PendingCodeStore.Write(path,"Ab12");
   Check(PendingCodeStore.Read(path)=="Ab12","pending code not recovered after restart");
   string stored=File.ReadAllText(path);
   Check(stored.StartsWith("dpapi:")&&!stored.Contains("Ab12"),"owner code stored unprotected");
   PendingCodeStore.Write(path,"Bc34");
   Check(PendingCodeStore.Read(path)=="Bc34","rotated code not persisted");
   File.WriteAllText(path,"invalid code");
   Check(PendingCodeStore.Read(path)=="","invalid code must not be shown");
   PendingCodeStore.Clear(path);
   Check(PendingCodeStore.Read(path)=="","revoke did not remove code");
   bool bad=false;try{PendingCodeStore.Write(path,"abc123");}catch(InvalidDataException){bad=true;}
   Check(bad,"malformed code accepted");
   Check(!ResidentStartupPolicy.ShouldMinimizeOnStart(true,true,false,false,false),"fresh resident silently hidden");
   Check(!ResidentStartupPolicy.ShouldMinimizeOnStart(true,true,false,true,false),"pending resident silently hidden");
   Check(!ResidentStartupPolicy.ShouldMinimizeOnStart(true,false,true,true,false),"pending direct launch silently hidden");
   Check(ResidentStartupPolicy.ShouldMinimizeOnStart(true,true,false,true,true),"approved resident not minimized to tray");
   Check(!ResidentStartupPolicy.ShouldMinimizeOnStart(false,true,true,true,true),"support unexpectedly hidden");
   Console.WriteLine("PASS: DPAPI pending code restores and clears; pending resident startup stays visible");
   return 0;
  }finally{Directory.Delete(root,true);}
 }
}
