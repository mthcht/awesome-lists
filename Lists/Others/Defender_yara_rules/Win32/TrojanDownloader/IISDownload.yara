rule TrojanDownloader_Win32_IISDownload_A_2147984812_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win32/IISDownload.A"
        threat_id = "2147984812"
        type = "TrojanDownloader"
        platform = "Win32: Windows 32-bit platform"
        family = "IISDownload"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {5c 00 63 00 6d 00 64 00 2e 00 65 00 78 00 65 00 00 00}  //weight: 2, accuracy: High
        $x_2_2 = "http" wide //weight: 2
        $x_1_3 = "curl" wide //weight: 1
        $x_1_4 = "wget" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

