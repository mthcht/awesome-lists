rule Trojan_Win32_PapRat_AP_2147984462_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/PapRat.AP!MTB"
        threat_id = "2147984462"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "PapRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {80 3c 11 50 74 1d 8b ce 83 f8 0f 76 02 8b 0e 83 7f 14 0f 8d 04 11 8b cf 76 02 8b 0f 8a 00 34 50 88 04 11}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

