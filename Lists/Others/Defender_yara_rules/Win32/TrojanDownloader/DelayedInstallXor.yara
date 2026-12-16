rule TrojanDownloader_Win32_DelayedInstallXor_A_2147984334_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win32/DelayedInstallXor.A"
        threat_id = "2147984334"
        type = "TrojanDownloader"
        platform = "Win32: Windows 32-bit platform"
        family = "DelayedInstallXor"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "95"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "[1/4] installed (no execution). Starts at next sign-in." wide //weight: 15
        $x_15_2 = "[2/4] diag role, delay done" wide //weight: 15
        $x_15_3 = "[2/4] main role, delay done" wide //weight: 15
        $x_50_4 = {bb 87 a9 2e 77 be f0 79 40 00 b9 f0 69 00 00 4e 8a 06 30 d8 88 06 c1 c3 08 49 75 f3 68 1b 10 40 00 c3}  //weight: 50, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

