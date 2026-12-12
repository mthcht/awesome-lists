rule TrojanDownloader_Win64_VikingLongboat_A_2147984062_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/VikingLongboat.A"
        threat_id = "2147984062"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "VikingLongboat"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {77 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 74 00 65 00 6d 00 70 00 5c 00 [0-255] 2e 00 65 00 78 00 65 00}  //weight: 1, accuracy: Low
        $x_1_2 = {61 00 70 00 70 00 64 00 61 00 74 00 61 00 5c 00 6c 00 6f 00 63 00 61 00 6c 00 5c 00 74 00 65 00 6d 00 70 00 5c 00 [0-255] 2e 00 65 00 78 00 65 00}  //weight: 1, accuracy: Low
        $x_1_3 = "efsrpc" wide //weight: 1
        $x_1_4 = "lsarpc" wide //weight: 1
        $x_1_5 = "samr" wide //weight: 1
        $x_1_6 = "netlogon" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (2 of ($x*))
}

