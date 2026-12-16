rule Worm_Win32_IISNemes_A_2147984387_0
{
    meta:
        author = "defender2yara"
        detection_name = "Worm:Win32/IISNemes.A"
        threat_id = "2147984387"
        type = "Worm"
        platform = "Win32: Windows 32-bit platform"
        family = "IISNemes"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "NEMESIIS-RCE" ascii //weight: 10
        $x_10_2 = "NemesIIS Autohunt" ascii //weight: 10
        $x_1_3 = "random country loop" ascii //weight: 1
        $x_1_4 = "payload=" ascii //weight: 1
        $x_1_5 = "www.ipdeny.com" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_10_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

