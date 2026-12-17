rule Trojan_Win64_CastleBot_MK_2147984533_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CastleBot.MK!MTB"
        threat_id = "2147984533"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CastleBot"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c7 45 d6 24 00 a1 00 c7 45 da 4b 00 67 00 c7 45 de 25 00 b7 00 c7 45 e2 69 00 4e 00 c7 45 e6 34 00 8d}  //weight: 20, accuracy: High
        $x_15_2 = {8b c8 83 e1 03 0f b6 89 c0 01 43 00 66 31 4c 45 c2 40 83 f8 17}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

