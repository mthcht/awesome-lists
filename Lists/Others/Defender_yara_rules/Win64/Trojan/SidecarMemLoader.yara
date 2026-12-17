rule Trojan_Win64_SidecarMemLoader_A_2147984546_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SidecarMemLoader.A"
        threat_id = "2147984546"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SidecarMemLoader"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {6c 6f 61 64 65 72 3a 20 25 73 20 25 73 0a 00 00 6d 6f 64 70 61 74 68 00 73 65 6c 66 00 6f 70 65 6e 00 73 69 7a 65 00}  //weight: 1, accuracy: High
        $x_1_2 = {7a 69 6e 69 74 00 69 6e 66 6c 61 74 65 00 70 65 00 76 61 6c 6c 6f 63 00 6e 6f 72 65 6c 6f 63 00 72 65 6c 6f 63 00 69 6d 70 6f 72 74 00 74 6c 73 00 6c 69 62 00 73 79 6d 00 74 6c 73 62 69 67}  //weight: 1, accuracy: High
        $x_1_3 = {49 b8 13 8b 3f be 41 2a a0 fe 31 d2 31 c0 0f 1f 44 00 00 8d 0c d5 00 00 00 00 4c 89 c7 83 c2 01 48 d3 ef 41 30 3c 07 48 83 c0 01 83 fa 07}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (2 of ($x*))
}

