using System;
using HermesBridge;
class SshMaintenanceTests {
 static void Check(bool yes,string msg){if(!yes)throw new Exception(msg);}
 static int Main(){
  try{
   string fix=SshMaintenance.RepairScript();
   Check(fix.Contains("Get-Service -Name 'sshd'"),"Existing service not checked");
   Check(fix.Contains("if(-not $service){throw"),"Missing server silently installed");
   Check(fix.Contains("Set-Service -Name sshd -StartupType Automatic"),"Startup policy missing");
   Check(fix.Contains("Start-Service -Name sshd"),"Service startup missing");
   Check(fix.Contains("New-NetFirewallRule"),"Firewall setup missing");
   Check(fix.Contains("-RemoteAddress LocalSubnet"),"LAN scope missing");
   Check(fix.Contains("-Profile Domain,Private"),"Firewall rule unexpectedly public");
   Check(fix.Contains("if($existing.Direction -ne 'Inbound'"),"Existing managed firewall configuration not validated");
   Check(!fix.Contains("Set-NetFirewallRule -Name 'OpenSSH-Server-In-TCP'"),"Unrelated firewall rule mutated");
   Check(!fix.Contains("Remove-NetFirewallRule")&&!fix.Contains("Stop-Service"),"Repair script can break existing connectivity");
   string probe=SshMaintenance.FirewallProbeScript();
   Check(probe.Contains("RULE_MISSING")&&probe.Contains("RULE_PRESENT"),"Read-only rule probe missing");
   Check(!probe.Contains("Set-NetFirewallRule")&&!probe.Contains("New-NetFirewallRule"),"Probe modifies firewall");
   Console.WriteLine("PASS: SSH repair requires server and only adds LAN-private rule or starts SSHD with UAC");
   return 0;
  }catch(Exception e){Console.Error.WriteLine(e);return 1;}
 }
}
