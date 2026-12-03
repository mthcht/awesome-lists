rule VirTool_Win32_SuspPyUrlExec_A_2147983319_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win32/SuspPyUrlExec.A"
        threat_id = "2147983319"
        type = "VirTool"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspPyUrlExec"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "ssl._create_default_https_context = ssl._create_unverified_context" wide //weight: 1
        $x_1_2 = "= urllib.request.urlopen('http" wide //weight: 1
        $x_1_3 = {2f 00 74 00 69 00 6d 00 65 00 72 00 [0-4] 27 00 29 00 2e 00 72 00 65 00 61 00 64 00 28 00 29 00 2e 00 64 00 65 00 63 00 6f 00 64 00 65 00 28 00 27 00}  //weight: 1, accuracy: Low
        $x_1_4 = {74 00 69 00 6d 00 65 00 2e 00 73 00 6c 00 65 00 65 00 70 00 28 00 [0-8] 29 00 [0-8] 65 00 78 00 65 00 63 00 28 00 [0-2] 29 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

