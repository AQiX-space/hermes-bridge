using System;
using HermesBridge;
class ResidentIdentityTests {
 static void Check(bool yes,string msg){if(!yes)throw new Exception(msg);}
 static int Main(){
  string publicKey="ssh-ed25519 "+Convert.ToBase64String(new byte[]{1,2,3,4,5,6})+" example";
  string id=ResidentIdentity.DeviceId(publicKey);
  Check(id.Length==16,"A stable short ID must fit in PIN window");
  Check(id==ResidentIdentity.DeviceId(publicKey),"Same device key changed ID");
  Check(id!=ResidentIdentity.DeviceId("ssh-ed25519 "+Convert.ToBase64String(new byte[]{1,2,3,4,5,7})),"Different PCs collide");
  string s=ResidentIdentity.Summary("Customer-12","DESKTOP-01","DOMAIN\\Operator",publicKey,"Ab12");
  Check(s.Contains("Код заявки МОСТ: AB12")&&s.Contains("ID Моста: "+id),"PIN screen omits device ID or request code");
  Check(s.Contains("Устройство: Customer-12")&&s.Contains("Компьютер: DESKTOP-01"),"Missing host identity");
  Check(!s.Contains(publicKey)&&!s.Contains("private")&&!s.Contains("ticket"),"Accidentally exposed credentials");
  string idle=ResidentIdentity.Summary("a","b","c",publicKey,"");
  Check(idle.Contains("нет ожидающей заявки"),"Must not invent an enrollment code");
  Check(ResidentIdentity.Summary("a\r\nADMIN","b","c",publicKey,"fake-ticket").Contains("Устройство: a ADMIN"),"Control characters not sanitized");
  Check(!ResidentIdentity.Summary("a","b","c",publicKey,"fake-ticket").Contains("fake-ticket"),"Unverified code exposed");
  Console.WriteLine("PASS: PIN identity screen displays request code, PC and stable key ID but no bearer ticket");
  return 0;
 }
}
