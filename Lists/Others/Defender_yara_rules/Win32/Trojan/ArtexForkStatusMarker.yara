rule Trojan_Win32_ArtexForkStatusMarker_A_2147985626_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ArtexForkStatusMarker.A"
        threat_id = "2147985626"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ArtexForkStatusMarker"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "_ok" wide //weight: 1
        $x_1_2 = "-ok" wide //weight: 1
        $x_1_3 = "-hello" wide //weight: 1
        $x_1_4 = "_hello" wide //weight: 1
        $x_1_5 = "_done" wide //weight: 1
        $x_1_6 = "-done" wide //weight: 1
        $x_1_7 = "_live" wide //weight: 1
        $x_1_8 = "-live" wide //weight: 1
        $x_1_9 = "_ready" wide //weight: 1
        $x_1_10 = "-ready" wide //weight: 1
        $x_1_11 = "_bye" wide //weight: 1
        $x_1_12 = "-bye" wide //weight: 1
        $x_1_13 = "_alive" wide //weight: 1
        $x_1_14 = "-alive" wide //weight: 1
        $x_1_15 = "-mark" wide //weight: 1
        $x_1_16 = "unique-" wide //weight: 1
        $x_1_17 = "artx_live" wide //weight: 1
        $x_1_18 = "artx_ready" wide //weight: 1
        $x_1_19 = "artx_bye" wide //weight: 1
        $x_1_20 = "artx_revshell" wide //weight: 1
        $x_1_21 = "_mark" wide //weight: 1
        $x_1_22 = "_marker" wide //weight: 1
        $n_100_23 = "git grep" wide //weight: -100
        $n_100_24 = "select-string" wide //weight: -100
        $n_100_25 = "findstr" wide //weight: -100
    condition:
        (filesize < 20MB) and
        (not (any of ($n*))) and
        (1 of ($x*))
}

