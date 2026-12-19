rule HackTool_Win64_LummaStealer_2147984787_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/LummaStealer!atmn"
        threat_id = "2147984787"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "LummaStealer"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "[abe] %s: key via SYSTEM com (%zu bytes)" ascii //weight: 3
        $x_3_2 = "[abe] %s: inject into pid=%lu (live=%d)" ascii //weight: 3
        $x_2_3 = "LUXI_NOINJECT" ascii //weight: 2
        $x_2_4 = "file.grabber" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

