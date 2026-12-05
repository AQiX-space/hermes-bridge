using System;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace HermesBridge {
 public class EnrollmentTicket {public string ticket{get;set;}public string status{get;set;}public string code{get;set;}}
 public class EnrollmentResult {public string status{get;set;}public string code{get;set;}public EnrollmentConfig config{get;set;}}
 public class EnrollmentConfig {public string host{get;set;}public int port{get;set;}public int slot{get;set;}public string hostkey{get;set;}}
 public static class EnrollmentClient {
  static readonly JavaScriptSerializer Parser=new JavaScriptSerializer();
  public static bool Valid(EnrollmentConfig c) {
   if(c==null||c.host==null||!Regex.IsMatch(c.host,@"^[a-zA-Z0-9.-]{3,255}$")||c.port<1||c.port>65535||c.slot<1024||c.slot>65535)return false;
   if(c.hostkey==null||!Regex.IsMatch(c.hostkey,@"^ssh-ed25519 [a-zA-Z0-9+/]+={0,2}$"))return false;
   try {byte[] blob=Convert.FromBase64String(c.hostkey.Substring(12));byte[] prefix={0,0,0,11,115,115,104,45,101,100,50,53,53,49,57,0,0,0,32};
    if(blob.Length!=51)return false;for(int i=0;i<prefix.Length;i++)if(blob[i]!=prefix[i])return false;return true;}
   catch{return false;}
  }
  static void CheckEndpoint(Uri u){if(u==null||u.Scheme!="https"||u.UserInfo.Length>0||u.Fragment.Length>0)throw new InvalidDataException("Enrollment requires HTTPS");}
  public static bool ShouldRenewPending(string status){return status=="expired";}
  // Diagnostics only. Prefer an active adapter with IPv4 default gateway;
  // never treat the reported address as a verified authorization identity.
  public static string LocalIPv4(){
   try {
    string fallback=null;
    foreach(var nic in NetworkInterface.GetAllNetworkInterfaces()){
     if(nic.OperationalStatus!=OperationalStatus.Up||nic.NetworkInterfaceType==NetworkInterfaceType.Loopback||nic.NetworkInterfaceType==NetworkInterfaceType.Tunnel)continue;
     var props=nic.GetIPProperties();
     bool gateway=false;
     foreach(var entry in props.GatewayAddresses)if(entry.Address.AddressFamily==AddressFamily.InterNetwork&&!IPAddress.IsLoopback(entry.Address)){gateway=true;break;}
     foreach(var address in props.UnicastAddresses){
      var ip=address.Address;
      if(ip.AddressFamily!=AddressFamily.InterNetwork||IPAddress.IsLoopback(ip))continue;
      byte[] bytes=ip.GetAddressBytes();
      if(bytes[0]==169&&bytes[1]==254)continue; // APIPA is not routable.
      if(gateway)return ip.ToString();
      if(fallback==null)fallback=ip.ToString();
     }
    }
    return fallback;
   }catch{return null;}
  }
  // Diagnostics only: Windows logon identity is UNVERIFIED client metadata.
  // Operator must still confirm device key, code, scope and explicit consent.
  public static string RequestJson(string device,string publicKey,bool resident,int leaseSeconds,
      string computerName,string localIpv4,string windowsUser,string windowsDomain){
   if(!Regex.IsMatch(device??"",@"^[a-zA-Z0-9._-]{1,64}$"))throw new InvalidDataException("Bad device name");
   return Parser.Serialize(new{device=device,public_key=publicKey.Trim(),
     computer_name=computerName,local_ipv4=localIpv4,
     windows_user=windowsUser,windows_domain=windowsDomain,
     requested_mode=resident?"resident":"support",requested_lease_seconds=resident?0:leaseSeconds});
  }
  public static async Task<EnrollmentTicket> SubmitAsync(Uri endpoint,string device,string publicKey,bool resident=false,int leaseSeconds=7200){
   CheckEndpoint(endpoint);
   if(!Regex.IsMatch(device??"",@"^[a-zA-Z0-9._-]{1,64}$"))throw new InvalidDataException("Bad device name");
   return await Task.Run(()=>{
    ServicePointManager.SecurityProtocol|=SecurityProtocolType.Tls12;
    var req=(HttpWebRequest)WebRequest.Create(new Uri(endpoint,"/v1/enroll"));req.Method="POST";req.ContentType="application/json";req.Timeout=15000;
    var payload=Encoding.UTF8.GetBytes(RequestJson(device,publicKey,resident,leaseSeconds,
      Environment.MachineName,LocalIPv4(),Environment.UserName,Environment.UserDomainName));
    if(payload.Length>4096)throw new InvalidDataException("Public key request too long");
    using(var st=req.GetRequestStream())st.Write(payload,0,payload.Length);
    using(var res=(HttpWebResponse)req.GetResponse())using(var reader=new StreamReader(res.GetResponseStream())){
     var r=Parser.Deserialize<EnrollmentTicket>(reader.ReadToEnd());
     if(res.StatusCode!=HttpStatusCode.Accepted||r==null||r.status!="pending"||!Regex.IsMatch(r.ticket??"",@"^[a-zA-Z0-9_-]{40,60}$")||!Regex.IsMatch(r.code??"",@"^(?:[A-Z][a-z][0-9]{2}|[A-HJ-NP-Z2-9]{5})$"))throw new InvalidDataException("Enrollment response invalid");
     return r;
    }
   });
  }
  public static async Task<EnrollmentResult> PollAsync(Uri endpoint,string ticket){
   CheckEndpoint(endpoint);if(!Regex.IsMatch(ticket??"",@"^[a-zA-Z0-9_-]{40,60}$"))throw new InvalidDataException("Bad ticket");
   return await Task.Run(()=>{
    ServicePointManager.SecurityProtocol|=SecurityProtocolType.Tls12;
    var req=(HttpWebRequest)WebRequest.Create(new Uri(endpoint,"/v1/enroll/"+ticket));req.Timeout=15000;
    using(var response=(HttpWebResponse)req.GetResponse())using(var reader=new StreamReader(response.GetResponseStream())){
     var result=Parser.Deserialize<EnrollmentResult>(reader.ReadToEnd());
     if(result==null||result.status==null)throw new InvalidDataException("Invalid enrollment response");
     if(result.status=="approved"&&!Valid(result.config))throw new CryptographicException("Invalid approved gateway host key");
     return result;
    }
   });
  }
  // DPAPI: bearer ticket readable only in this Windows user's security context.
  // Legacy plaintext tickets are accepted only for one-time migration.
  public static void SaveTicket(string path,string ticket){
   if(!Regex.IsMatch(ticket??"",@"^[a-zA-Z0-9_-]{40,60}$"))throw new InvalidDataException("Invalid approval ticket");
   byte[] encrypted=ProtectedData.Protect(Encoding.ASCII.GetBytes(ticket),null,DataProtectionScope.CurrentUser);
   string temporary=path+"."+Guid.NewGuid().ToString("N")+".tmp";
   try{File.WriteAllText(temporary,"dpapi:"+Convert.ToBase64String(encrypted),Encoding.ASCII);
    if(File.Exists(path))File.Replace(temporary,path,null);else File.Move(temporary,path);
   }finally{if(File.Exists(temporary))File.Delete(temporary);}
  }
  public static string LoadTicket(string path){
   string stored=File.ReadAllText(path,Encoding.ASCII).Trim();
   if(stored.StartsWith("dpapi:",StringComparison.Ordinal)){
    var value=Encoding.ASCII.GetString(ProtectedData.Unprotect(Convert.FromBase64String(stored.Substring(6)),null,DataProtectionScope.CurrentUser));
    if(!Regex.IsMatch(value,@"^[a-zA-Z0-9_-]{40,60}$"))throw new InvalidDataException("Invalid decrypted ticket");
    return value;
   }
   if(!Regex.IsMatch(stored,@"^[a-zA-Z0-9_-]{40,60}$"))throw new InvalidDataException("Invalid legacy ticket");
   SaveTicket(path,stored);
   return stored;
  }
  public static async Task<bool> RevokeAsync(Uri endpoint,string ticket){
   CheckEndpoint(endpoint);if(!Regex.IsMatch(ticket??"",@"^[a-zA-Z0-9_-]{40,60}$"))throw new InvalidDataException("Bad revoke ticket");
   return await Task.Run(()=>{
    ServicePointManager.SecurityProtocol|=SecurityProtocolType.Tls12;
    var req=(HttpWebRequest)WebRequest.Create(new Uri(endpoint,"/v1/enroll/revoke"));req.Method="POST";req.ContentType="application/json";req.Timeout=15000;
    var payload=Encoding.UTF8.GetBytes(Parser.Serialize(new{ticket=ticket}));
    using(var st=req.GetRequestStream())st.Write(payload,0,payload.Length);
    using(var res=(HttpWebResponse)req.GetResponse())using(var reader=new StreamReader(res.GetResponseStream())){
     var result=Parser.Deserialize<EnrollmentResult>(reader.ReadToEnd());
     return res.StatusCode==HttpStatusCode.OK&&result!=null&&result.status=="revoked";
    }
   });
  }
  public static void SaveApproved(EnrollmentConfig config,string settingsDir){
   if(!Valid(config))throw new InvalidDataException("Untrusted enrollment configuration");
   Directory.CreateDirectory(settingsDir);
   string pin="["+config.host+"]:"+config.port+" "+config.hostkey+Environment.NewLine;
   string known=Path.Combine(settingsDir,"known_hosts");
   string pending=known+".new";File.WriteAllText(pending,pin,Encoding.ASCII);if(File.Exists(known))File.Delete(known);File.Move(pending,known);
   string cfg="host="+config.host+"\nport="+config.port+"\nslot="+config.slot+"\n";
   File.WriteAllText(Path.Combine(settingsDir,"approved-bridge.cfg"),cfg,Encoding.UTF8);
  }
 }

 public static class GatewayMigration {
  public static bool ShouldMigrate(string mode,string endpoint,string host,
    bool ticketPresent,bool pinnedKnownHosts,bool savedApproval){
   // A previous grant must remain with the issuer, even if its broker retired.
   if(ticketPresent||pinnedKnownHosts||savedApproval)return false;
   return mode=="gr2"||
    String.Equals(endpoint,GatewayEndpoints.LegacyGr2,StringComparison.Ordinal)||
    String.Equals(host,"gr2.touch01.top",StringComparison.OrdinalIgnoreCase);
  }
 }

 // Each enrollment belongs to exactly one broker; never switch an active ticket
 // to another domain just because a transport is unavailable.
 public static class GatewayEndpoints {
  // 2026-12-01 owner-approved touch01 identities, never hardcode node IPv4.
  // New enrollment uses only BRDG1/2/3. Legacy endpoints are retained solely
  // to resume/revoke an EXISTING ticket, never issue a new approval.
  public const string Bridge1="https://brdg1.touch01.top:18512/";
  public const string Bridge2="https://brdg2.touch01.top:18512/";
  public const string Bridge3="https://brdg3.touch01.top:18512/";
  public const string LegacyGr2="https://gr2.touch01.top:18512/";
  public const string LegacyGr1="https://gr1.touch01.top:18512/";
  public const string LegacyDe2="https://de2.nod.aqixnet.com:18512/";
  // Compatibility aliases for existing settings, not preferred new routes.
  public const string Primary=Bridge1;
  public const string Backup=LegacyGr2;
  public const string Legacy=LegacyDe2;
  public static string[] NewGateways(){return new[]{Bridge1,Bridge2,Bridge3};}
  public static string[] AutoGateways(){return NewGateways();}
  public static Uri Stored(string stored,string host){
   foreach(string item in new[]{Bridge1,Bridge2,Bridge3,LegacyGr2,LegacyGr1,LegacyDe2})
    if(String.Equals(stored,item,StringComparison.Ordinal))return new Uri(item);
   foreach(string item in new[]{Bridge1,Bridge2,Bridge3,LegacyGr2,LegacyGr1,LegacyDe2})
    if(String.Equals(host,new Uri(item).Host,StringComparison.OrdinalIgnoreCase))return new Uri(item);
   if(!String.IsNullOrWhiteSpace(stored)||!String.IsNullOrWhiteSpace(host))
    throw new InvalidDataException("Unknown approved Gate identity; do not migrate ticket implicitly");
   return new Uri(Bridge1);
  }
  public static string ForMode(string mode){
   switch(mode){
    case "brdg1":return Bridge1;
    case "brdg2":return Bridge2;
    case "brdg3":return Bridge3;
    case "auto":return Bridge1;
    default:throw new InvalidDataException("Invalid gateway mode");
   }
  }
  public static async Task<Uri> ChooseAsync(string mode,Func<Uri,Task<bool>> probe=null){
   if(probe==null)probe=ProbeAsync;
   if(mode!="auto"){
    Uri selected=new Uri(ForMode(mode));
    // Never submit an approval to an unverified endpoint in manual mode.
    if(await probe(selected))return selected;
    throw new WebException("Selected Hermes Gate is not ready: "+selected.Host);
   }
   foreach(string url in AutoGateways()){
    Uri target=new Uri(url);
    try{if(await probe(target))return target;}catch(Exception ex){
     if(!(ex is WebException||ex is IOException||ex is SocketException))throw;
    }
   }
   throw new WebException("Hermes Gate is unavailable (BRDG1/2/3)");
  }
  // Check the *upstream broker*, not a static nginx /healthz, and the actual
  // SSH Gate banner. A successful ping or HTTPS proxy alone is insufficient.
  public static async Task<bool> ProbeAsync(Uri gateway){
   return await Task.Run(()=>{
    try{
     ServicePointManager.SecurityProtocol|=SecurityProtocolType.Tls12;
     var req=(HttpWebRequest)WebRequest.Create(new Uri(gateway,"/v1/enroll/hermes-unregistered-probe"));
     req.Method="GET";req.Timeout=3500;req.ReadWriteTimeout=3500;
     try{using(var res=(HttpWebResponse)req.GetResponse()){return false;}}
     catch(WebException ex){
      using(var response=ex.Response as HttpWebResponse){
       if(response==null||response.StatusCode!=HttpStatusCode.NotFound)return false;
      }
     }
     using(var tcp=new TcpClient()){
      var pending=tcp.BeginConnect(gateway.Host,22471,null,null);
      try{if(!pending.AsyncWaitHandle.WaitOne(2500))return false;
       tcp.EndConnect(pending);
      }finally{pending.AsyncWaitHandle.Close();}
      var stream=tcp.GetStream();stream.ReadTimeout=2500;
      byte[] banner=new byte[32];int n=stream.Read(banner,0,banner.Length);
      return n>=7&&Encoding.ASCII.GetString(banner,0,n).StartsWith("SSH-2.0",StringComparison.Ordinal);
     }
    }catch(Exception ex){
     if(ex is WebException||ex is SocketException||ex is IOException||ex is InvalidOperationException)return false;
     return false;
    }
   });
  }
 }
}
