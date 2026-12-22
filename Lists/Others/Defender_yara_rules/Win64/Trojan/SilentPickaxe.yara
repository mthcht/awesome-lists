rule Trojan_Win64_SilentPickaxe_A_2147984962_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SilentPickaxe.A"
        threat_id = "2147984962"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SilentPickaxe"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {6d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 65 00 64 00 67 00 65 00 75 00 70 00 64 00 61 00 74 00 65 00 74 00 61 00 73 00 6b 00 6d 00 61 00 63 00 68 00 69 00 6e 00 65 00 63 00 6f 00 72 00 65 00 00 00}  //weight: 1, accuracy: High
        $x_1_2 = {2d 00 2d 00 70 00 75 00 72 00 67 00 65 00 2d 00 64 00 69 00 72 00 00 00}  //weight: 1, accuracy: High
        $x_1_3 = {2d 00 2d 00 6b 00 69 00 6c 00 6c 00 2d 00 6e 00 61 00 6d 00 65 00 00 00}  //weight: 1, accuracy: High
        $x_1_4 = {2d 00 2d 00 64 00 65 00 6c 00 2d 00 74 00 61 00 73 00 6b 00 00 00}  //weight: 1, accuracy: High
        $x_1_5 = {2d 00 2d 00 62 00 6c 00 6f 00 63 00 6b 00 2d 00 68 00 6f 00 73 00 74 00 00 00}  //weight: 1, accuracy: High
        $x_1_6 = {6d 00 69 00 6e 00 65 00 72 00 5f 00 68 00 75 00 6e 00 74 00 65 00 72 00 5f 00 73 00 69 00 6c 00 65 00 6e 00 74 00 2e 00 65 00 78 00 65 00 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (5 of ($x*))
}

