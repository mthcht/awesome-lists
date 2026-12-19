rule Trojan_Win64_MistyWeaver_A_2147984782_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/MistyWeaver.A"
        threat_id = "2147984782"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "MistyWeaver"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4d 4d 53 5f 55 53 45 52 5f 44 41 54 41 5f 44 49 52 00}  //weight: 1, accuracy: High
        $x_1_2 = {5b 54 45 53 54 5d 20 54 65 73 74 69 6e 67 20 25 73 2e 2e 2e 0a 00}  //weight: 1, accuracy: High
        $x_1_3 = {43 72 65 61 74 65 46 69 6c 65 57 20 66 61 69 6c 65 64 20 67 6c 65 3d 25 6c 75 00}  //weight: 1, accuracy: High
        $x_1_4 = {72 6d 64 69 72 3a 20 6d 69 73 73 69 6e 67 20 6f 70 65 72 61 6e 64 0a 00}  //weight: 1, accuracy: High
        $x_1_5 = {6b 69 6c 6c 3a 20 75 73 61 67 65 3a 20 6b 69 6c 6c 20 5b 2d 39 5d 20 3c 70 69 64 3e 2e 2e 2e 0a 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (4 of ($x*))
}

