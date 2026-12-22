rule Trojan_Win32_IISNemesStager_A_2147984977_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/IISNemesStager.A!cmd"
        threat_id = "2147984977"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "IISNemesStager"
        severity = "Critical"
        info = "cmd: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "curl" wide //weight: 1
        $x_1_2 = "ftp://" wide //weight: 1
        $x_1_3 = " -u " wide //weight: 1
        $x_1_4 = " --user " wide //weight: 1
        $x_1_5 = {5c 00 75 00 73 00 65 00 72 00 73 00 5c 00 70 00 75 00 62 00 6c 00 69 00 63 00 5c 00 [0-96] 2e 00 65 00 78 00 65 00}  //weight: 1, accuracy: Low
        $x_1_6 = {25 00 70 00 75 00 62 00 6c 00 69 00 63 00 25 00 5c 00 [0-96] 2e 00 65 00 78 00 65 00}  //weight: 1, accuracy: Low
        $n_10_7 = "\\program files" wide //weight: -10
    condition:
        (filesize < 20MB) and
        (not (any of ($n*))) and
        (3 of ($x*))
}

