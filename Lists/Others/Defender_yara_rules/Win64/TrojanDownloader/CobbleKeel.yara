rule TrojanDownloader_Win64_CobbleKeel_C_2147985493_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/CobbleKeel.C!dha"
        threat_id = "2147985493"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "CobbleKeel"
        severity = "Critical"
        info = "dha: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 83 7b 18 07 44 0f b7 0c 4e 76 ?? 4c 8b 03 eb ?? 4c 8b c3 33 d2 48 8b c1 48 f7 73 10 48 8d 44 24 ?? 66 45 33 0c 50 48 83 7c 24 ?? 07 48 0f 47 44 24 ?? 66 44 89 0c 48 48 ff c1 48 3b cd 72}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

