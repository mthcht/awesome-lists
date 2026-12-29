rule TrojanDownloader_Win32_StagedLoader_A_2147985476_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win32/StagedLoader.A"
        threat_id = "2147985476"
        type = "TrojanDownloader"
        platform = "Win32: Windows 32-bit platform"
        family = "StagedLoader"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {4e 8a 06 30 d8 88 06 c1 c3 08 49 75 f3}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

