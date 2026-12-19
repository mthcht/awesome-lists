rule Trojan_Win64_SuomiRat_BA_2147984816_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SuomiRat.BA!MTB"
        threat_id = "2147984816"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SuomiRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 c1 ca 08 4c 01 d2 49 c1 c2 03 48 31 c2 49 31 d2 4c 89 54 c6 08 48 83 c0 01 48 83 f8 1f 75}  //weight: 2, accuracy: High
        $x_2_2 = {41 89 d1 46 8b 04 8c 41 31 c0 46 89 04 8c 83 c2 01 83 fa 08 75}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

