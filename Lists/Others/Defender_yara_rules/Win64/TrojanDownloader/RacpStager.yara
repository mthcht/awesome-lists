rule TrojanDownloader_Win64_RacpStager_EZ_2147984710_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/RacpStager.EZ!MTB"
        threat_id = "2147984710"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "RacpStager"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {48 8d 0c 32 48 ff c2 48 03 4c 24 70 80 31 99 39 c2 72}  //weight: 3, accuracy: High
        $x_2_2 = {4d 89 d8 48 01 c2 31 c0 44 39 d8 73 ?? 44 8d 14 01 41 83 e2 0f 46 8a 14 13 44 32 14 02 45 88 14 01 48 ff c0 eb}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

