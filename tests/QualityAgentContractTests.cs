using System;
using HermesBridge;
class QualityAgentContractTests {
 static void Check(bool state,string text){if(!state)throw new Exception(text);}
 static int Main(){
  try{
   Check(!QualityAgentBoundary.FeatureEnabled,"Quality Agent must remain OFF until owner/Core approval");
   Check(!QualityAgentBoundary.IsVpnFailureAllowed(null,true),"Unknown control incorrectly counted as VPN failure");
   Check(!QualityAgentBoundary.IsVpnFailureAllowed(false,true),"Broken control incorrectly counted as VPN failure");
   Check(!QualityAgentBoundary.IsVpnFailureAllowed(true,false),"Unproven LAN path incorrectly counted as VPN failure");
   Check(QualityAgentBoundary.IsVpnFailureAllowed(true,true),"Proven failure was excluded");
   Check(!QualityAgentBoundary.IsVpnSuccessAllowed(true,true,true,true,0,120),"Zero uplink counted as success");
   Check(!QualityAgentBoundary.IsVpnSuccessAllowed(true,true,true,true,150,0),"Zero downlink counted as success");
   Check(!QualityAgentBoundary.IsVpnSuccessAllowed(true,true,true,false,150,120),"Unproven test path passed");
   Check(!QualityAgentBoundary.IsVpnSuccessAllowed(true,true,false,true,150,120),"Wrong egress passed");
   Check(QualityAgentBoundary.IsVpnSuccessAllowed(true,true,true,true,150,120),"Valid bidirectional dataplane not accepted");
   Check(QualityAgentBoundary.IsResultValid("skipped",null,null,null,null,false,null,null),"Unproven path not skippable");
   Check(QualityAgentBoundary.IsResultValid("error",null,null,null,null,null,null,null),"Broken test control must be error");
   Check(!QualityAgentBoundary.IsResultValid("fail",null,null,null,null,true,null,null),"Unproven VPN outage accepted");
   Check(!QualityAgentBoundary.IsResultValid("pass",true,true,true,true,true,-1,50),"Negative bytes accepted");
   Check(!QualityAgentBoundary.IsResultValid("unknown",true,true,true,true,true,25,50),"Unknown status accepted");
   var r=new QualityReportCandidate{schema_version="candidate",report_id="r-123",agent_id="pc-pseudonym",agent_type="bridge",
    observed_at="2026-12-05T00:00:00Z",route_id="route-sample",status="pass",duration_ms=300,
    bytes_up=120,bytes_down=140,integrity_ok=true,dns_ok=true,egress_match=true,path_verified=true};
   Check(r.IsValid(),"Valid candidate rejected");
   r.agent_type="router";Check(!r.IsValid(),"Wrong agent type accepted");
   r.agent_type="bridge";r.status="error";r.duration_ms=null;r.bytes_up=null;r.bytes_down=null;
   r.control_ok=null;r.path_verified=null;r.integrity_ok=null;r.dns_ok=null;r.egress_match=null;
   Check(r.IsValid(),"Unmeasured fields cannot be null for an agent error");
   Console.WriteLine("PASS: Quality Agent OFF; false-failure, unverified-path, egress and bidirectional-body guards");
   return 0;
  }catch(Exception e){Console.Error.WriteLine(e);return 1;}
 }
}
