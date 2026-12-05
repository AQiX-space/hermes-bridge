namespace HermesBridge {
 // PIN protects reconfiguration of a resident connector, not the user's right
 // to stop remote access. No cached unlock from an earlier GUI operation.
 public enum ResidentAction { StopAndRevoke, ExitAfterRevoke, ViewStatus,
  ChooseTemporaryMode, ChangeGateway, EditRegistration, ImportRegistration,
  ReopenRegistration, InstallSsh, RemoveProgram, RequestNewEnrollment }
 public static class ResidentActionPolicy {
  public static bool NeedsPin(bool resident,ResidentAction action,bool existingTicket){
   if(!resident)return false;
   switch(action){
    case ResidentAction.StopAndRevoke:
    case ResidentAction.ExitAfterRevoke:
    case ResidentAction.ViewStatus:return false;
    case ResidentAction.RequestNewEnrollment:return !existingTicket;
    default:return true;
   }
  }
 }
}
