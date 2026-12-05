using System;

namespace HermesBridge {
 // Contract CANDIDATE. Owner's Bridge_Quality_Agent.md; API not yet agreed
 // with Quality Core in Techraz26. Nothing invokes this module in production.
 public static class QualityAgentBoundary {
  // Deliberately hard-disabled pending Core API, local LAN path proof and
  // separate opt-in by the operator of each Russian admin workstation.
  public const bool FeatureEnabled=false;
  public const string AgentType="bridge";
  public static bool IsVpnFailureAllowed(bool? controlOk,bool? pathVerified){
   return controlOk==true&&pathVerified==true;
  }
  public static bool IsVpnSuccessAllowed(bool? dnsOk,bool? integrityOk,
     bool? egressMatch,bool? pathVerified,long? bytesUp,long? bytesDown){
   return dnsOk==true&&integrityOk==true&&egressMatch==true&&
     pathVerified==true&&bytesUp>0&&bytesDown>0;
  }
  public static bool IsResultValid(string status,bool? controlOk,bool? dnsOk,
     bool? integrityOk,bool? egressMatch,bool? pathVerified,
     long? bytesUp,long? bytesDown){
   if(bytesUp<0||bytesDown<0)return false;
   if(status=="fail")return IsVpnFailureAllowed(controlOk,pathVerified);
   if(status=="pass")return IsVpnSuccessAllowed(dnsOk,integrityOk,
     egressMatch,pathVerified,bytesUp,bytesDown);
   // An agent error, absent report or unverified path cannot mark VPN down.
   return status=="error"||status=="skipped";
  }
 }
 // Names mirror the owner's preliminary report-v1 proposal. Types, API and
 // authentication must be agreed with Core BEFORE any report is transmitted.
 public sealed class QualityReportCandidate {
  public string schema_version,report_id,agent_id,agent_type,observed_at;
  public string route_id,ingress_id,egress_id,transport,test_level,status,stage;
  public long? duration_ms,bytes_up,bytes_down;
  public bool? integrity_ok,dns_ok,egress_match,path_verified,control_ok;
  public string error_code;
  public bool IsValid(){
   return agent_type==QualityAgentBoundary.AgentType&&
     !String.IsNullOrWhiteSpace(report_id)&&
     !String.IsNullOrWhiteSpace(agent_id)&&
     !String.IsNullOrWhiteSpace(route_id)&&
     !String.IsNullOrWhiteSpace(schema_version)&&
     !String.IsNullOrWhiteSpace(observed_at)&&observed_at.EndsWith("Z",StringComparison.Ordinal)&&
     (!duration_ms.HasValue||duration_ms.Value>=0)&&
     QualityAgentBoundary.IsResultValid(status,control_ok,dns_ok,integrity_ok,
       egress_match,path_verified,bytes_up,bytes_down);
  }
 }
}
