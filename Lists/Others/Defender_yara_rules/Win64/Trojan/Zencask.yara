rule Trojan_Win64_Zencask_AM_2147983320_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zencask.AM!MTB"
        threat_id = "2147983320"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zencask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 89 d1 41 83 e1 ?? 46 8a 8c 0c ?? ?? ?? ?? 44 30 0c 11 48 ff c2 48 3b d0 75}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

