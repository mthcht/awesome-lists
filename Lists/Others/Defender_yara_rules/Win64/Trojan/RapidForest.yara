rule Trojan_Win64_RapidForest_A_2147984780_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RapidForest.A"
        threat_id = "2147984780"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RapidForest"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {5b 73 76 63 5d 20 73 74 6f 70 70 65 64 3a 20 25 73 0a 00}  //weight: 1, accuracy: High
        $x_1_2 = "[kill] %-44ls PID=%-6lu ... " wide //weight: 1
        $x_1_3 = {5b 00 63 00 6c 00 65 00 61 00 6e 00 5d 00 20 00 53 00 79 00 73 00 74 00 65 00 6d 00 20 00 6c 00 6f 00 67 00 20 00 63 00 6c 00 65 00 61 00 72 00 65 00 64 00 20 00 28 00 6c 00 65 00 67 00 61 00 63 00 79 00 20 00 66 00 61 00 6c 00 6c 00 62 00 61 00 63 00 6b 00 29 00 0a 00 00 00}  //weight: 1, accuracy: High
        $x_1_4 = {5b 00 63 00 6c 00 65 00 61 00 6e 00 5d 00 20 00 57 00 41 00 52 00 4e 00 3a 00 20 00 6c 00 6f 00 63 00 61 00 6c 00 20 00 25 00 6c 00 73 00 20 00 65 00 72 00 72 00 3d 00 25 00 6c 00 75 00 0a 00 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

