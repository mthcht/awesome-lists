rule HackTool_MSIL_Jalapeno_A_2147983789_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:MSIL/Jalapeno.A!MTB"
        threat_id = "2147983789"
        type = "HackTool"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Jalapeno"
        severity = "High"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "GetEdgeCredentialStorePaths" ascii //weight: 40
        $x_30_2 = "GetScheduledActionReferencedPaths" ascii //weight: 30
        $x_20_3 = "winPEAS._3rdParty.BouncyCastle.crypto.engines" ascii //weight: 20
        $x_10_4 = "winPEAS.Info.UserInfo.SAM" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

