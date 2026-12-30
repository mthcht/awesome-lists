rule Trojan_Win64_XMRigEmbed_A_2147984864_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/XMRigEmbed.A"
        threat_id = "2147984864"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "XMRigEmbed"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {b8 78 00 00 00 48 b9 4c 44 4d 45 4d 42 44 21 66 90 48 39 8c 05 ?? ?? ?? ?? 74 0b 48 83 c0 ff 72 f0 e9 ?? ?? ?? ?? 48 8b b4 05 ?? ?? ?? ?? 48 8d 8e 00 00 00 fc 48 81 f9 01 10 00 fc 0f 82 ?? ?? ?? ?? 41 01 c6 41 29 f6 41 81 c6 78 ff ff ff}  //weight: 20, accuracy: Low
        $x_20_2 = {48 ba 15 7c 4a 7f b9 79 37 9e 31 c0 66 2e 0f 1f 84 00 00 00 00 00 66 90 49 89 d0 49 c1 e0 0d 49 31 d0 4c 89 c2 48 c1 ea 07 4c 31 c2 49 89 d0 49 c1 e0 11 49 31 d0 4c 89 c2 4d 89 c1 49 c1 e9 20 44 30 0c 03 48 c1 e2 0d 4c 31 c2 49 89 d0 49 c1 e8 07 49 31 d0 4c 89 c2 48 c1 e2 11 4c 31 c2 49 89 d0 49 c1 e8 20 44 30 44 03 01 48 83 c0 02 48 39 c1 75 a4 40 f6 c6 01 74 ?? 48 89 d1 48 c1 e1 0d 48 31 d1 48 89 ca 48 c1 ea 07 48 31 ca 48 89 d1 48 c1 e1 11 48 31 d1 48 c1 e9 20 30 0c 03}  //weight: 20, accuracy: Low
        $x_20_3 = {0f b7 0b b8 06 00 00 00 81 f9 4d 5a 00 00 0f 85 ?? ?? ?? ?? 4c 63 73 3c b8 07 00 00 00 42 81 3c 33 50 45 00 00 75 ?? 49 01 de 41 8b 76 50 31 c9 48 89 f2 41 b8 00 30 00 00 41 b9 40 00 00 00 ff 15 ?? ?? ?? ?? 48 85 c0 0f 84 ?? ?? ?? ?? 49 89 c5 45 8b 46 54 48 89 c1 48 89 da e8}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (2 of ($x*))
}

