rule Trojan_Win64_Babar_LMA_2147954708_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Babar.LMA!MTB"
        threat_id = "2147954708"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Babar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {8b ec 81 ec e8 00 00 00 c6 85 3f ff ff ff 31 c6 85 4b ff ff ff 2e c7 85 4c ff ff ff 1d 00 00 00 c7 85 30 ff ff ff 2c 00 00 00 c7 45 f0 2f 00 00 00 c7 85 78 ff ff ff 2f 00 00 00 0f b7 85 28 ff ff ff 0f b6 8d 72 ff ff ff 03 45 b8 03 c8 33 8d 40 ff ff ff}  //weight: 10, accuracy: High
        $x_20_2 = {8b 4d 80 83 c1 59 2b 4d c8 03 8d 24 ff ff ff 03 8d 38 ff ff ff 88 8d 5f ff ff ff 8b 55 80 83 c2 1f 0f b7 85 58 ff ff ff 8b 8d 64 ff ff ff 2b c8 0b d1 66 89 95 58 ff ff ff}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Babar_LR_2147984505_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Babar.LR!MTB"
        threat_id = "2147984505"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Babar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {45 69 c1 b1 79 37 9e 41 8b c0 41 33 c3 c1 e8 0d 44 33 c0 45 33 c3 41 69 c0 6b ca eb 85 8b c8 c1 e9 10 33 c8 41 32 0c 11 43 88 0c 11 49 ff c1 49 83 f9 04}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

