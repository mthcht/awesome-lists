rule TrojanDownloader_Win32_PackedStageLoader_A_2147984209_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win32/PackedStageLoader.A"
        threat_id = "2147984209"
        type = "TrojanDownloader"
        platform = "Win32: Windows 32-bit platform"
        family = "PackedStageLoader"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "95"
        strings_accuracy = "High"
    strings:
        $x_40_1 = {bb 94 72 3f 37 be 00 10 40 00 b9 a0 63 00 00 8a 06 30 d8 88 06 c1 cb 08 46 49 75 f3 68 1b 10 40 00 c3}  //weight: 40, accuracy: High
        $x_55_2 = "jobucculmujjb" ascii //weight: 55
        $x_55_3 = {ac 5d 16 99 1f c0 2f e5 96 5d 0e 99 0b c0 4b e5 09 0a 63 81 cd 9c f7 91 00 00 00 00 55 0a 2b 81 b8 9c 98 91 7b 0a 0c 81 a3 9c 90 91 55 0a 30 81 b4 9c 84 91 6d 0a 0a 81 ac 9c 90 91 55 0a 01 81 a4 9c 99 91 55 0a 2b 81 a4 9c 87 91 7a 0a 27 81 ac 9c 92 91 64 0a 0c 81 a3 9c d9 91 6c 0a 1b 81 a8 9c f7 91 f5 f7 63 8a 44 e5 6f e8 00 00 00 00 00 00 00 00 00 00}  //weight: 55, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_55_*) and 1 of ($x_40_*))) or
            ((2 of ($x_55_*))) or
            (all of ($x*))
        )
}

