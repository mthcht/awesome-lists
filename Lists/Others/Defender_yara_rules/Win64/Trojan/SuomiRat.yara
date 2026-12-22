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

rule Trojan_Win64_SuomiRat_DA_2147984961_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SuomiRat.DA!MTB"
        threat_id = "2147984961"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SuomiRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {74 51 66 d1 e8 0f b7 c0 41 39 c0 75 46 31 c9 eb 09 48 83 c1 01 44 39 c1 73 47 41 0f b7 14 4a 41 0f b6 04 09 8d 5a bf 83 f0 93 44 8d 5a 20 80 fb 1a 8d 58 bf 41 0f 42 d3 44 8d 58 20 80 fb 1a 41 0f 42 c3 38 c2 74 ca 66 2e}  //weight: 10, accuracy: High
        $x_10_2 = {ff eb 0f 66 0f 1f 44 00 00 48 83 c6 02 49 39 f5 74 69 41 0f b7 3c 31 45 0f b7 04 34 44 8d 7f bf 44 8d 5f 20 41 80 ff 1a 45 8d 78 bf 44 0f 43 df 41 8d 78 20 41 80 ff 1a 44 0f 42 c7 45 38 c3 74 c8 4c 8b ad 50 ff ff ff}  //weight: 10, accuracy: High
        $x_10_3 = {0f b6 41 01 84 c0 75 cf 49 8d 04 59 42 0f b7 14 28 48 89 d0 41 3b 50 14 73 c6 41 8b 50 1c 49 8d 04 81 8b 14 10 85 d2 74 b7 89 d0 4c 01 c8 44 39 da 72 af 41 01 fb 44 39 da 73 a7 0f b6 08 84 c9 0f}  //weight: 10, accuracy: High
        $x_10_4 = {c1 f6 f4 d0 ff fc e0 f6 d8 f6 ea 00 00 00 00 00 c1 f6 f4 c0 f6 e7 c5 f2 ff e6 f6 d6 eb d2 00 00 c1 f6 f4 dc e3 f6 fd d8 f6 ea d6 eb d2 00 00 00 f2 f7 e5 f2 e3 fa a0 a1 bd f7 ff ff f7 fa e1}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

