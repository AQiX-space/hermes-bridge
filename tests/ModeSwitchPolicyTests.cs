using System;
using HermesBridge;
class ModeSwitchPolicyTests {
 static void Check(bool state,string text){if(!state)throw new Exception(text);}
 static int Main(){
  Check(ModeSwitchPolicy.Evaluate(false,false,false,false,false)==ModeTransition.Ready,"Fresh PC must enable resident before connecting");
  Check(ModeSwitchPolicy.Evaluate(false,true,false,false,false)==ModeTransition.WaitForSubmission,"In-flight POST must not be orphaned");
  Check(ModeSwitchPolicy.Evaluate(false,true,true,false,false)==ModeTransition.InspectAndRevoke,"Pending ticket must be canceled before resident re-request");
  Check(ModeSwitchPolicy.Evaluate(false,false,true,false,false)==ModeTransition.InspectAndRevoke,"Persistent ticket must not silently change mode");
  Check(ModeSwitchPolicy.Evaluate(true,false,true,false,false)==ModeTransition.InspectAndRevoke,"Live tunnel needs explicit revoke before switching scope");
  Check(ModeSwitchPolicy.Evaluate(false,false,false,true,false)==ModeTransition.Blocked,"During revoke cannot duplicate grant");
  Check(ModeSwitchPolicy.Evaluate(false,false,true,false,true)==ModeTransition.Blocked,"Pending failed revoke cannot be bypassed");
  Check(ModeSwitchPolicy.NeedsNewAuthorization(false,true),"Resident requires distinct authorization");
  Check(!ModeSwitchPolicy.NeedsNewAuthorization(true,true),"Resident reconnect does not need fresh approval");
  Console.WriteLine("PASS: resident activation before connection, pending cancellation, grant scope and revocation safety");
  return 0;
 }
}
