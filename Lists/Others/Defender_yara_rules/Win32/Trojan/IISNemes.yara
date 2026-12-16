rule Trojan_Win32_IISNemes_A_2147984243_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/IISNemes.A!cmd"
        threat_id = "2147984243"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "IISNemes"
        severity = "Critical"
        info = "cmd: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "nemesiis-end" wide //weight: 1
        $x_1_2 = "nemesiis-cmd-begin" wide //weight: 1
        $x_1_3 = {65 00 63 00 68 00 6f 00 20 00 6e 00 65 00 6d 00 65 00 73 00 69 00 69 00 73 00 [0-16] 4f 00 4e 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

