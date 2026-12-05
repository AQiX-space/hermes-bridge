namespace HermesBridge {
 public enum ModeTransition { Ready, WaitForSubmission, InspectAndRevoke, Blocked }
 public static class ModeSwitchPolicy {
  // Pending enrollment is NOT a tunnel, but its bearer ticket must be revoked
  // before requesting a different authorization duration or consent scope.
  public static ModeTransition Evaluate(bool running,bool enrolling,bool ticketPresent,
      bool revoking,bool revocationPending){
   if(revoking||revocationPending)return ModeTransition.Blocked;
   if(enrolling&&!ticketPresent)return ModeTransition.WaitForSubmission;
   if(running||ticketPresent)return ModeTransition.InspectAndRevoke;
   return ModeTransition.Ready;
  }
  public static bool NeedsNewAuthorization(bool priorResident,bool nextResident){
   return priorResident!=nextResident;
  }
 }
}
