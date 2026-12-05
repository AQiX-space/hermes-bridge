using System;
using System.IO;
using HermesBridge;
class EnrollmentClientTests {
 static void Check(bool b,string s){if(!b)throw new Exception("FAILED "+s);Console.WriteLine("PASS "+s);}
 static int Main(){
  Check(GatewayEndpoints.Stored(null,"gr2.touch01.top").AbsoluteUri==GatewayEndpoints.LegacyGr2,"approved legacy GR2 ticket remains on its original broker");
  Check(GatewayEndpoints.Stored("https://de2.nod.aqixnet.com:18512/",null).AbsoluteUri==GatewayEndpoints.LegacyDe2,"historic DE2 ticket origin remains pinned");
  Check(GatewayEndpoints.Stored("https://gr1.touch01.top:18512/",null).AbsoluteUri==GatewayEndpoints.LegacyGr1,"historic GR1 ticket retained for deliberate revoke");
  Check(GatewayEndpoints.Stored("https://untrusted.invalid/","brdg3.touch01.top").AbsoluteUri==GatewayEndpoints.Bridge3,"untrusted persisted URL rejected, known host used");
  bool unknownOriginRejected=false;
  try{GatewayEndpoints.Stored("https://untrusted.invalid/","untrusted.invalid");}
  catch(InvalidDataException){unknownOriginRejected=true;}
  Check(unknownOriginRejected,"unknown saved broker cannot silently migrate an approved ticket");
  Check(GatewayEndpoints.AutoGateways().Length==3,"Only three new BRDGs allowed for new approvals");
  Check(GatewayEndpoints.AutoGateways()[0]==GatewayEndpoints.Bridge1&&GatewayEndpoints.AutoGateways()[1]==GatewayEndpoints.Bridge2&&GatewayEndpoints.AutoGateways()[2]==GatewayEndpoints.Bridge3,"Only BRDG1/2/3 are new enrollment candidates");
  foreach(string m in new[]{"brdg1","brdg2","brdg3"}){
   var expected=GatewayEndpoints.ForMode(m);
   Check(GatewayEndpoints.ChooseAsync(m,u=>System.Threading.Tasks.Task.FromResult(u.AbsoluteUri==expected)).GetAwaiter().GetResult().AbsoluteUri==expected,"manual mode "+m+" requires live verified broker");
  }
  Check(GatewayEndpoints.ChooseAsync("auto",u=>System.Threading.Tasks.Task.FromResult(u.AbsoluteUri==GatewayEndpoints.Bridge3)).GetAwaiter().GetResult().AbsoluteUri==GatewayEndpoints.Bridge3,"automatic fallback to BRDG3");
  bool deprecatedMode=false;
  try{GatewayEndpoints.ForMode("gr2");}catch(InvalidDataException){deprecatedMode=true;}
  Check(deprecatedMode,"GR2 cannot be used for new manual registration");
  bool legacyAutoRejected=false;
  try{GatewayEndpoints.ChooseAsync("auto",u=>System.Threading.Tasks.Task.FromResult(u.AbsoluteUri==GatewayEndpoints.LegacyGr2)).GetAwaiter().GetResult();}
  catch(System.Net.WebException){legacyAutoRejected=true;}
  Check(legacyAutoRejected,"GR2 must never receive newly generated approval in auto mode");
  Check(GatewayMigration.ShouldMigrate("gr2",GatewayEndpoints.LegacyGr2,"gr2.touch01.top",false,false,false),"ticket-free Alex legacy config should migrate");
  Check(GatewayMigration.ShouldMigrate("auto",GatewayEndpoints.LegacyGr2,"gr2.touch01.top",false,false,false),"stale GR2 enrollment endpoint should migrate");
  Check(!GatewayMigration.ShouldMigrate("gr2",GatewayEndpoints.LegacyGr2,"gr2.touch01.top",true,false,false),"active legacy approval must remain pinned");
  Check(!GatewayMigration.ShouldMigrate("gr2",GatewayEndpoints.LegacyGr2,"gr2.touch01.top",false,true,false),"pinned SSH host without ticket requires review");
  Check(!GatewayMigration.ShouldMigrate("gr2",GatewayEndpoints.LegacyGr2,"gr2.touch01.top",false,false,true),"persisted approved session without ticket requires review");
  Check(!GatewayMigration.ShouldMigrate("brdg2",GatewayEndpoints.Bridge2,"brdg2.touch01.top",false,false,false),"new route must not be changed");
  Check(GatewayEndpoints.ChooseAsync("auto",u=>System.Threading.Tasks.Task.FromResult(true)).GetAwaiter().GetResult().AbsoluteUri==GatewayEndpoints.Bridge1,"prefer BRDG1 when healthy");
  bool noGates=false,manualDown=false;
  try{GatewayEndpoints.ChooseAsync("auto",u=>System.Threading.Tasks.Task.FromResult(false)).GetAwaiter().GetResult();}
  catch(System.Net.WebException){noGates=true;}
  try{GatewayEndpoints.ChooseAsync("brdg2",u=>System.Threading.Tasks.Task.FromResult(false)).GetAwaiter().GetResult();}
  catch(System.Net.WebException){manualDown=true;}
  Check(noGates&&manualDown,"fail closed if all brokers or selected manual broker unavailable");
  string b64=Convert.ToBase64String(new byte[]{0,0,0,11,115,115,104,45,101,100,50,53,53,49,57,0,0,0,32,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32});
  Check(EnrollmentClient.ShouldRenewPending("expired"),"expired pending ticket is automatically renewed");
  foreach(string terminal in new[]{"pending","approved","denied","revoked","not_found"})
   Check(!EnrollmentClient.ShouldRenewPending(terminal),"no automatic enrollment after "+terminal);
  var pendingResult=new System.Web.Script.Serialization.JavaScriptSerializer().Deserialize<EnrollmentResult>("{\"status\":\"pending\",\"code\":\"Aa12\"}");
  Check(pendingResult.status=="pending"&&pendingResult.code=="Aa12","pending code must be readable from upgraded broker");
  var oldBrokerResult=new System.Web.Script.Serialization.JavaScriptSerializer().Deserialize<EnrollmentResult>("{\"status\":\"pending\"}");
  Check(oldBrokerResult.status=="pending"&&oldBrokerResult.code==null,"legacy broker without code still supported");
  string json=EnrollmentClient.RequestJson("ALEXHUB","ssh-ed25519 harmless-key",true,0,
    "ALEXHUB","192.168.10.32","Alex","AlexHUB");
  Check(json.Contains("\"requested_mode\":\"resident\"")&&json.Contains("\"requested_lease_seconds\":0"),"resident report must request explicit unlimited approval");
  Check(json.Contains("\"windows_user\":\"Alex\"")&&json.Contains("\"windows_domain\":\"AlexHUB\""),"operator sees supplied current Windows user and domain (unverified)");
  Check(json.Contains("\"computer_name\":\"ALEXHUB\"")&&json.Contains("\"local_ipv4\":\"192.168.10.32\""),"operator sees client-supplied PC and LAN IP");
  string localIp=EnrollmentClient.LocalIPv4();
  if(localIp!=null){System.Net.IPAddress parsed;Check(System.Net.IPAddress.TryParse(localIp,out parsed)&&parsed.AddressFamily==System.Net.Sockets.AddressFamily.InterNetwork,"reported diagnostic IP is IPv4");}
  var c=new EnrollmentConfig{host="router-mgmt.aqixnet.com",port=22471,slot=23001,hostkey="ssh-ed25519 "+b64};
  Check(EnrollmentClient.Valid(c),"valid pinned Gateway configuration");
  c.slot=0;Check(!EnrollmentClient.Valid(c),"reject invalid slot");c.slot=23001;
  c.hostkey="ssh-rsa "+b64;Check(!EnrollmentClient.Valid(c),"reject unsupported host key");c.hostkey="ssh-ed25519 "+b64;
  string d=Path.Combine(Path.GetTempPath(),"hermes-enroll-test-"+Guid.NewGuid().ToString("N"));
  try{EnrollmentClient.SaveApproved(c,d);Check(File.ReadAllText(Path.Combine(d,"known_hosts")).Contains("[router-mgmt.aqixnet.com]:22471 ssh-ed25519"),"saved pinned known_hosts");
   Check(File.ReadAllText(Path.Combine(d,"approved-bridge.cfg")).Contains("slot=23001"),"approved reverse port stored");
   string ticket=new String('A',43);string f=Path.Combine(d,"approval-ticket");
   EnrollmentClient.SaveTicket(f,ticket);
   Check(!File.ReadAllText(f).Contains(ticket),"approval bearer ticket encrypted at rest");
   Check(EnrollmentClient.LoadTicket(f)==ticket,"DPAPI ticket roundtrip");
   File.WriteAllText(f,ticket);Check(EnrollmentClient.LoadTicket(f)==ticket,"legacy plaintext ticket migration");
   Check(File.ReadAllText(f).StartsWith("dpapi:"),"legacy ticket encrypted after migration");}
  finally{if(Directory.Exists(d))Directory.Delete(d,true);}
  return 0;
 }
}
