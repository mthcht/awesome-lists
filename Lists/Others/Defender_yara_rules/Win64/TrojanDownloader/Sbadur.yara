rule TrojanDownloader_Win64_Sbadur_ARAD_2147983594_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Sbadur.ARAD!MTB"
        threat_id = "2147983594"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Sbadur"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {44 8d 40 fe 41 83 e0 1f 45 0f b6 04 10 44 32 44 08 fe 44 88 44 06 fe 44 8d 40 ff 41 83 e0 1f 45 0f b6 04 10 41 89 c1 41 83 e1 1f 45 0f b6 0c 11 44 32 44 08 ff 44 32 0c 08 44 88 44 06 ff 44 88 0c 06 48 83 c0 03 48 83 f8 4a 75 b4}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

