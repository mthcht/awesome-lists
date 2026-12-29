rule Backdoor_Win32_RotatingC2_A_2147985478_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win32/RotatingC2.A"
        threat_id = "2147985478"
        type = "Backdoor"
        platform = "Win32: Windows 32-bit platform"
        family = "RotatingC2"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {68 74 74 70 3a 2f 2f 63 72 75 74 6f 70 2e 6e 75 2f 69 6e 64 65 78 2e 70 68 70}  //weight: 1, accuracy: Low
        $x_1_2 = {68 74 74 70 3a 2f 2f 63 72 75 74 6f 70 2e 72 75 2f 69 6e 64 65 78 2e 70 68 70}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

