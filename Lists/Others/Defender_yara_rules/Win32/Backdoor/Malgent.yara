rule Backdoor_Win32_Malgent_2147985349_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win32/Malgent!atmn"
        threat_id = "2147985349"
        type = "Backdoor"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "/rat/poll" wide //weight: 3
        $x_3_2 = "/rat/result" wide //weight: 3
        $x_3_3 = "/rat/upload" wide //weight: 3
        $x_3_4 = "BefundViewer" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

