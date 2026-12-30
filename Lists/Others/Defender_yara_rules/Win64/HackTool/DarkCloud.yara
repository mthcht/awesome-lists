rule HackTool_Win64_DarkCloud_2147985585_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/DarkCloud!atmn"
        threat_id = "2147985585"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "DarkCloud"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "LAB_BYOVD_BEFORE_HOLLOW_MS" ascii //weight: 4
        $x_3_2 = "LAB_COAJA_SEIF_AUDIT" ascii //weight: 3
        $x_3_3 = "LAB_SEIF_RUNTIME_TRACE" ascii //weight: 3
        $x_2_4 = "credential.blob" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

