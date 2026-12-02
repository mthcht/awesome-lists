rule TrojanDropper_Win64_AzaleaRAT_A_2147983225_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDropper:Win64/AzaleaRAT.A!AMTB"
        threat_id = "2147983225"
        type = "TrojanDropper"
        platform = "Win64: Windows 64-bit platform"
        family = "AzaleaRAT"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {41 89 c0 41 c1 e0 0e 41 31 c0 45 89 c2 41 c1 ea 15 45 31 c2 44 89 d0 c1 e0 11 44 31 d0 44 69 c0 fd 43 03 00 41 81 c0 13 1e f7 3c 46 0f b6 14 09 41 c1 e8 18 45 31 d0 46 88 04 09 44 31 d0 c1 c0 07 49 ff c1 4c 39 ca 75}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

