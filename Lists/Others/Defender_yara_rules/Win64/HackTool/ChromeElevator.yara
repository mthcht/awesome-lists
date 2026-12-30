rule HackTool_Win64_ChromeElevator_A_2147985678_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/ChromeElevator.A!MTB"
        threat_id = "2147985678"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "ChromeElevator"
        severity = "High"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "150"
        strings_accuracy = "High"
    strings:
        $x_50_1 = "ofx_abe_in.bin" ascii //weight: 50
        $x_40_2 = "ofx_abe_out.bin" ascii //weight: 40
        $x_30_3 = "ofx_abe_status.txt" ascii //weight: 30
        $x_20_4 = "susp_resume:inject_fail" ascii //weight: 20
        $x_10_5 = "launch_scan:create_fail" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

