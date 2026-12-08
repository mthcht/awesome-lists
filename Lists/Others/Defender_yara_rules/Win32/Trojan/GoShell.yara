rule Trojan_Win32_GoShell_C_2147983680_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GoShell.C!MTB"
        threat_id = "2147983680"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GoShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b6 0c 10 c7 04 24 00 00 00 00 0f b6 54 24 ?? 31 ca 0f b6 ca 89 4c 24 04 c7 44 24 08}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

