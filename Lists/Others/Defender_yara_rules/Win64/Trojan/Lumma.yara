rule Trojan_Win64_Lumma_AY_2147985752_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lumma.AY!MTB"
        threat_id = "2147985752"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lumma"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {44 8a 84 04 ?? ?? ?? ?? 44 30 04 01 48 ff c0 48 39 c2 75}  //weight: 5, accuracy: Low
        $x_10_2 = {44 8a 4c 24 0f 44 32 0c 02 44 88 0c 01 48 ff c0 41 39 c0 7f}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

