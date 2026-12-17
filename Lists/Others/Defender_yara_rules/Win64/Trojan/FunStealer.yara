rule Trojan_Win64_FunStealer_AY_2147984460_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/FunStealer.AY!MTB"
        threat_id = "2147984460"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "FunStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {4c 8b c9 49 c1 e1 11 4c 33 c9 49 8b c9 48 c1 e9 20 f7 e1 d1 ea 8d 04 d2 2b c8 42 0f b6 44 11 28 41 88 42 30 49 8b c1 46 88 44 11 28 41 0f b6 52 2f 48 c1 e0 0d 49 33 c1 48 8b c8 48 c1 e9 07 48 33 c8 4c 8b c1 49 c1 e0 11 4c 33 c1 49 8b c8}  //weight: 6, accuracy: High
        $x_4_2 = {48 89 5c 24 08 65 48 8b 04 25 60 00 00 00 8b d9 48 8b 50 18 48 85 d2}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

