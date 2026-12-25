rule HackTool_Win64_SalatStealer_2147985352_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/SalatStealer!atmn"
        threat_id = "2147985352"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "SalatStealer"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "payload: native (peconv)" ascii //weight: 3
        $x_3_2 = "--elevated-eff65f53" ascii //weight: 3
        $x_3_3 = "SearchMyFiles.exe" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

