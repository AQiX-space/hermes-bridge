using System;
using HermesBridge;
class ResidentActionPolicyTests {
 static void Check(bool state,string text){if(!state)throw new Exception(text);}
 static int Main(){
  foreach(ResidentAction action in new[]{ResidentAction.ChooseTemporaryMode,ResidentAction.ChangeGateway,
    ResidentAction.EditRegistration,ResidentAction.ImportRegistration,
    ResidentAction.ReopenRegistration,ResidentAction.InstallSsh,ResidentAction.RemoveProgram}){
   Check(ResidentActionPolicy.NeedsPin(true,action,false),"Resident bypass: "+action);
   Check(ResidentActionPolicy.NeedsPin(true,action,true),"Approved resident bypass: "+action);
   Check(!ResidentActionPolicy.NeedsPin(false,action,false),"Support action incorrectly PIN locked: "+action);
  }
  Check(ResidentActionPolicy.NeedsPin(true,ResidentAction.RequestNewEnrollment,false),"Stopped resident must not request new grant without PIN");
  Check(!ResidentActionPolicy.NeedsPin(true,ResidentAction.RequestNewEnrollment,true),"Reconnect of same approved ticket should be automatic");
  foreach(ResidentAction action in new[]{ResidentAction.StopAndRevoke,ResidentAction.ExitAfterRevoke,ResidentAction.ViewStatus})
   Check(!ResidentActionPolicy.NeedsPin(true,action,true),"Local user lost right to stop access: "+action);
  Console.WriteLine("PASS: resident PIN gates mode, gate, registration and new grant; stop/revoke always available");
  return 0;
 }
}
