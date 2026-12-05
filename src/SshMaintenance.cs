using System;
using System.Diagnostics;
using System.Text;
using System.Threading.Tasks;

namespace HermesBridge {
 // Separate from the signed remote-command agent. Local operator must click,
 // confirm the LAN-only SSH exposure, then consent to Windows UAC.
 public static class SshMaintenance {
  public const string OwnRule="Hermes-OpenSSH-Server-LAN";
  public static string RepairScript(){
   return "$ErrorActionPreference='Stop';"+
    "$service=Get-Service -Name 'sshd' -ErrorAction SilentlyContinue;"+
    "if(-not $service){throw 'OpenSSH Server is not installed; install it first'};"+
    "$existing=Get-NetFirewallRule -Name '"+OwnRule+"' -ErrorAction SilentlyContinue;"+
    "if($existing){"+
      "$port=$existing|Get-NetFirewallPortFilter;"+
      "$addr=$existing|Get-NetFirewallAddressFilter;"+
      "if($existing.Direction -ne 'Inbound' -or $existing.Action -ne 'Allow' -or " +
       "$port.Protocol -ne 'TCP' -or [string]$port.LocalPort -ne '22' -or " +
       "$addr.RemoteAddress -notcontains 'LocalSubnet'){throw 'Existing Hermes firewall rule differs: manual review required'};"+
      "if($existing.Enabled -ne 'True'){Enable-NetFirewallRule -Name '"+OwnRule+"' -ErrorAction Stop};"+
    "}else{"+
      "$default=Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue;"+
      "$defaultOk=$false;"+
      "if($default -and $default.Enabled -eq 'True' -and $default.Direction -eq 'Inbound' -and $default.Action -eq 'Allow'){"+
       "$defaultPort=$default|Get-NetFirewallPortFilter;"+
       "$defaultOk=($defaultPort.Protocol -eq 'TCP' -and [string]$defaultPort.LocalPort -eq '22')"+
      "};"+
      "if(-not $defaultOk){"+
       "New-NetFirewallRule -Name '"+OwnRule+"' -DisplayName 'Hermes SSH (private LAN only)' " +
       "-Direction Inbound -Enabled True -Action Allow -Protocol TCP -LocalPort 22 " +
       "-Profile Domain,Private -RemoteAddress LocalSubnet -ErrorAction Stop|Out-Null}"+
    "};"+
    "$startup=(Get-CimInstance Win32_Service -Filter \"Name='sshd'\").StartMode;"+
    "if($startup -ne 'Auto'){Set-Service -Name sshd -StartupType Automatic -ErrorAction Stop};"+
    "$service=Get-Service -Name sshd -ErrorAction Stop;"+
    "if($service.Status -ne 'Running'){Start-Service -Name sshd -ErrorAction Stop};"+
    "if((Get-Service -Name sshd).Status -ne 'Running'){throw 'sshd did not start'};"+
    "exit 0";
  }
  public static string FirewallProbeScript(){
   return "$ErrorActionPreference='Stop';"+
    "$names=@('OpenSSH-Server-In-TCP','"+OwnRule+"');"+
    "$found=$false;"+
    "foreach($name in $names){"+
      "$r=Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue;"+
      "if($r -and $r.Enabled -eq 'True' -and $r.Direction -eq 'Inbound' -and $r.Action -eq 'Allow'){"+
       "$p=$r|Get-NetFirewallPortFilter;"+
       "if($p.Protocol -eq 'TCP' -and [string]$p.LocalPort -eq '22'){$found=$true}"+
      "}"+
    "};"+
    "if($found){Write-Output 'RULE_PRESENT'}else{Write-Output 'RULE_MISSING'}";
  }
  static string Encoded(string script){return Convert.ToBase64String(Encoding.Unicode.GetBytes(script));}
  public static async Task<int> RepairAsync(){
   var info=new ProcessStartInfo("powershell.exe","-NoProfile -NonInteractive -EncodedCommand "+Encoded(RepairScript())){
    UseShellExecute=true,Verb="runas"};
   using(var process=Process.Start(info)){
    if(process==null)throw new InvalidOperationException("Не удалось запустить исправление SSH через UAC");
    await Task.Run(()=>process.WaitForExit());
    return process.ExitCode;
   }
  }
  public static async Task<string> ProbeFirewallAsync(){
   return await Task.Run(()=>{
    var info=new ProcessStartInfo("powershell.exe","-NoProfile -NonInteractive -EncodedCommand "+Encoded(FirewallProbeScript())){
      UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};
    using(var process=Process.Start(info)){
     if(process==null)return "не проверено";
     if(!process.WaitForExit(7000)){
      try{process.Kill();}catch{}return "проверка недоступна";
     }
     string output=process.StandardOutput.ReadToEnd();
     if(process.ExitCode!=0)return "проверка недоступна";
     if(output.Contains("RULE_PRESENT"))return "разрешающее правило найдено (внешний доступ не проверен)";
     if(output.Contains("RULE_MISSING"))return "нет разрешающего правила TCP/22";
     return "не проверено";
    }
   });
  }
 }
}
