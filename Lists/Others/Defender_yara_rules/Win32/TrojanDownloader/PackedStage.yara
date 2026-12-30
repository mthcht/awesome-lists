rule TrojanDownloader_Win32_PackedStage_A_2147985537_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win32/PackedStage.A"
        threat_id = "2147985537"
        type = "TrojanDownloader"
        platform = "Win32: Windows 32-bit platform"
        family = "PackedStage"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {89 ec bb 87 a9 2e 77 be f0 79 40 00 b9 f0 69 00 00 4e 8a 06 30 d8 88 06 c1 c3 08 49 75 f3 68 1b 10 40 00 c3}  //weight: 1, accuracy: High
        $x_1_2 = "at next sign-in." wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

