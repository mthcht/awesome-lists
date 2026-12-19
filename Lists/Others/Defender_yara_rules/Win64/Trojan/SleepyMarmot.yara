rule Trojan_Win64_SleepyMarmot_A_2147984781_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SleepyMarmot.A"
        threat_id = "2147984781"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SleepyMarmot"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {5b 76 5d 20 49 4f 43 54 4c 20 6f 6b 3d 25 64 20 6f 75 74 62 75 66 3d 30 78 25 6c 58 20 72 65 74 75 72 6e 65 64 3d 25 6c 75 20 65 72 72 3d 25 6c 75 0a 00}  //weight: 1, accuracy: High
        $x_1_2 = {5b 2a 5d 20 4d 6f 64 65 3a 20 65 6e 63 6f 64 65 64 20 28 58 4f 52 2b 62 61 73 65 36 34 2b 72 65 76 65 72 73 65 29 0a 00}  //weight: 1, accuracy: High
        $x_1_3 = {5b 2a 5d 20 52 65 63 75 72 73 69 76 65 20 64 65 6c 65 74 65 3a 20 25 73 0a 00}  //weight: 1, accuracy: High
        $x_1_4 = {5b 21 5d 20 53 74 61 72 74 53 65 72 76 69 63 65 3a 20 25 6c 75 0a 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

