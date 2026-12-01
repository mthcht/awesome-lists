rule Trojan_Win64_RavenStealer_AZ_2147983130_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RavenStealer.AZ!MTB"
        threat_id = "2147983130"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RavenStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {41 89 c3 66 45 33 1c 08 44 8b 15 ?? ?? ?? ?? 65 4c 8b 0c 25 ?? ?? ?? ?? 4f 8b 14 d1 66 47 89 9c 02 ?? ?? ?? ?? ff c2 49 83 c0}  //weight: 11, accuracy: Low
        $x_9_2 = {8b d0 83 e2 ?? 8a 94 14 ?? ?? ?? ?? 30 14 07 48 83 c0 01 48 39 e8 75}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

