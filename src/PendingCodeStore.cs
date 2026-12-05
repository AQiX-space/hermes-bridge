using System;
using System.IO;
using System.Text.RegularExpressions;

namespace HermesBridge {
 // The short owner-facing code belongs to the encrypted bearer ticket for
 // this Windows user. It never grants access and is deleted on revoke/approve.
 static class PendingCodeStore {
  static bool Valid(string code){
   return !String.IsNullOrEmpty(code)&&Regex.IsMatch(code,@"^[A-Za-z]{2}[0-9]{2}$");
  }
  public static void Write(string path,string code){
   if(!Valid(code))throw new InvalidDataException("Invalid pending enrollment code");
   TicketStore.Write(path,code); // Windows DPAPI CurrentUser, atomic replace.
  }
  public static string Read(string path){
   if(!File.Exists(path))return "";
   try{
    string code=TicketStore.Read(path);
    return Valid(code)?code:"";
   }catch(System.Security.Cryptography.CryptographicException){return "";}
   catch(FormatException){return "";}
   catch(IOException){return "";}
  }
  public static void Clear(string path){
   if(File.Exists(path))File.Delete(path);
  }
 }
 // Distinguish an APPROVED resident user agent from a mere pending request.
 // Never conceal a pending owner approval on initial startup/restart.
 public static class ResidentStartupPolicy {
  public static bool ShouldMinimizeOnStart(bool residentEnabled,bool autoStartup,
    bool launchResident,bool ticketPresent,bool approvedConfigPresent){
   return residentEnabled&&(autoStartup||launchResident)&&ticketPresent&&approvedConfigPresent;
  }
 }
}
