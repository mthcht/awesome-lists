rule Trojan_Win64_NightStrikeRAT_AK_2147984271_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/NightStrikeRAT.AK!MTB"
        threat_id = "2147984271"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "NightStrikeRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {65 4c 8b 04 25 ?? ?? ?? ?? 41 80 78 02 00 0f 85 ?? ?? ?? ?? ff 15}  //weight: 10, accuracy: Low
        $x_20_2 = {48 8b c1 83 e0 3f 0f b6 44 04 ?? 41 30 04 08 48 ff c1 48 3b ca 72}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

