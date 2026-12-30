rule Virus_Win32_FileInfector_A_2147985535_0
{
    meta:
        author = "defender2yara"
        detection_name = "Virus:Win32/FileInfector.A"
        threat_id = "2147985535"
        type = "Virus"
        platform = "Win32: Windows 32-bit platform"
        family = "FileInfector"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8d 85 f0 5d ff ff ba c0 91 40 00 b9 03 00 00 00 e8 b9 bf ff ff 8b 95 f0 5d ff ff 8b 45 fc e8 9b fd ff ff 84 c0 0f 84 15 02 00 00}  //weight: 1, accuracy: High
        $x_1_2 = {8b 45 f4 e8 c6 dc ff ff 8b d0 81 ea 00 a2 00 00 8b 45 f4 e8 ae dc ff ff 8d 95 f0 5d ff ff 8b 45 f4 b9 00 a2 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

