using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace HermesBridge {
 // Public diagnostics on the PIN-locked screen. A short fingerprint of the
 // persistent *public* device key distinguishes equally named customer PCs.
 // Never expose a bearer ticket, private key, PIN or enrollment auth token.
 public static class ResidentIdentity {
  static string Safe(string value,string fallback){
   if(String.IsNullOrWhiteSpace(value))return fallback;
   value=Regex.Replace(value,@"[\x00-\x1f\x7f]+"," ").Trim();
   return value.Length>56?value.Substring(0,56)+"…":value;
  }
  public static string DeviceId(string publicKey){
   if(String.IsNullOrWhiteSpace(publicKey))return "ключ ещё не создан";
   string[] parts=publicKey.Trim().Split(new[]{' ','\t'},StringSplitOptions.RemoveEmptyEntries);
   if(parts.Length<2||parts[0]!="ssh-ed25519")return "ключ не определён";
   try{
    byte[] blob=Convert.FromBase64String(parts[1]);
    using(var sha=SHA256.Create()){
     string digest=Convert.ToBase64String(sha.ComputeHash(blob)).TrimEnd('=').Replace('+','-').Replace('/','_');
     return digest.Substring(0,Math.Min(16,digest.Length));
    }
   }catch(FormatException){return "ключ не определён";}
  }
  public static string Summary(string device,string computer,string user,string publicKey,string requestCode){
   string code=Regex.IsMatch(requestCode??"",@"^[A-Za-z]{2}[0-9]{2}$")?requestCode.ToUpperInvariant():"нет ожидающей заявки";
   return "Устройство: "+Safe(device,"не задано")+"\n"+
    "Компьютер: "+Safe(computer,"не определён")+"\n"+
    "Пользователь: "+Safe(user,"не определён")+"\n"+
    "ID Моста: "+DeviceId(publicKey)+"\n"+
    "Код заявки МОСТ: "+code;
  }
 }
}
