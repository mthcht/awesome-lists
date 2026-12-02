rule TrojanDownloader_Win64_Valley_MK_2147983211_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Valley.MK!MTB"
        threat_id = "2147983211"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Valley"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 8d 74 24 70 48 89 0e 4c 8d 7c 24 68 41 83 27 00 48 8d 7c 24 60 48 c7 07 08 00 00 00 48 8b ?? ?? ?? ?? ?? 48 83 c0 60 4c 89 7c 24 20 48 c7 c1 ff ff ff ff}  //weight: 20, accuracy: Low
        $x_15_2 = {48 8b 44 24 28 44 8b 14 81 44 03 14 91 41 c1 c2 07 46 33 14 81 46 89 14 81 44 03 14 91 41 c1 c2 09 46 33 14 89 46 89 14 89 46 03 14 81 41 c1 c2 0d 44 33 14 81 44 89 14 81 46 03 14 89 41 c1 c2 12 44 31 14 91}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

