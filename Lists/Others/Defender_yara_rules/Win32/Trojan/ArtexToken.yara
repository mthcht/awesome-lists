rule Trojan_Win32_ArtexToken_A_2147985624_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ArtexToken.A"
        threat_id = "2147985624"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ArtexToken"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "artx" wide //weight: 1
        $x_1_2 = "artex" wide //weight: 1
        $x_1_3 = "pm_i" wide //weight: 1
        $x_1_4 = "zz_i" wide //weight: 1
        $x_1_5 = "zzz_i" wide //weight: 1
        $x_1_6 = "mini_i" wide //weight: 1
        $x_1_7 = "race_i" wide //weight: 1
        $x_1_8 = "rce_i" wide //weight: 1
        $x_1_9 = "mf_i" wide //weight: 1
        $x_1_10 = "_srv" wide //weight: 1
        $x_1_11 = "_trg" wide //weight: 1
        $x_1_12 = "_who" wide //weight: 1
        $x_1_13 = "_ask" wide //weight: 1
        $n_100_14 = "startexperiences" wide //weight: -100
        $n_100_15 = "kpartx" wide //weight: -100
        $n_100_16 = "temporary asp.net files" wide //weight: -100
    condition:
        (filesize < 20MB) and
        (not (any of ($n*))) and
        (1 of ($x*))
}

