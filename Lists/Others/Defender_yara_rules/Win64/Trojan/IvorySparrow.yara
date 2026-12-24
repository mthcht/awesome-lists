rule Trojan_Win64_IvorySparrow_A_2147985185_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/IvorySparrow.A"
        threat_id = "2147985185"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "IvorySparrow"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {63 6d 64 2e 65 78 65 20 2f 63 20 70 69 6e 67 20 2d 6e 20 32 20 31 32 37 2e 30 2e 30 2e 31 20 3e 6e 75 6c 20 26 20 64 65 6c 20 2f 66 20 2f 71 20 22 25 73 22 00}  //weight: 1, accuracy: High
        $x_1_2 = {62 3d 25 73 26 73 3d 25 73 26 65 3d 25 73 26 72 3d 25 73 26 6b 3d 25 73 26 69 3d 25 73 26 6d 3d 25 73 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

