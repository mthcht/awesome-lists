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
        strings_accuracy = "High"
    strings:
        $x_1_1 = "nemesiis-end" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

