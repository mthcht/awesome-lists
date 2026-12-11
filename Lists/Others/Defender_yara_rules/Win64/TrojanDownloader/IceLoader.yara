rule TrojanDownloader_Win64_IceLoader_A_2147984030_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/IceLoader.A!MTB"
        threat_id = "2147984030"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "IceLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {48 8b 4d 18 48 01 cf 48 89 c2 48 29 ca 48 ff c0 48 89 45 20 48 89 45 18}  //weight: 30, accuracy: High
        $x_20_2 = {0f b6 8d 62 12 00 00 c1 e1 10 0f b7 85 60 12 00 00 09 c8 49 83 c6 04 eb}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

