rule HackTool_Win64_Malgent_2147985006_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/Malgent!atmn"
        threat_id = "2147985006"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Skipping MAC spoof (not collected by this AC per VM analysis)." ascii //weight: 3
        $x_3_2 = "%s\\wmi_hook.dll" ascii //weight: 3
        $x_3_3 = "centerac.exe" ascii //weight: 3
        $x_3_4 = "CRITICAL: Injection failed, resuming anyway." ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

