rule TrojanDownloader_Win32_Clickfix_DB_2147984256_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win32/Clickfix.DB"
        threat_id = "2147984256"
        type = "TrojanDownloader"
        platform = "Win32: Windows 32-bit platform"
        family = "Clickfix"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "101"
        strings_accuracy = "High"
    strings:
        $x_100_1 = "cmd.exe" wide //weight: 100
        $x_100_2 = "conhost.exe" wide //weight: 100
        $x_100_3 = "%comspec%" wide //weight: 100
        $x_1_4 = "^a" wide //weight: 1
        $x_1_5 = "^b" wide //weight: 1
        $x_1_6 = "^c" wide //weight: 1
        $x_1_7 = "^d" wide //weight: 1
        $x_1_8 = "^e" wide //weight: 1
        $x_1_9 = "^f" wide //weight: 1
        $x_1_10 = "^g" wide //weight: 1
        $x_1_11 = "^h" wide //weight: 1
        $x_1_12 = "^i" wide //weight: 1
        $x_1_13 = "^j" wide //weight: 1
        $x_1_14 = "^k" wide //weight: 1
        $x_1_15 = "^l" wide //weight: 1
        $x_1_16 = "^m" wide //weight: 1
        $x_1_17 = "^n" wide //weight: 1
        $x_1_18 = "^o" wide //weight: 1
        $x_1_19 = "^p" wide //weight: 1
        $x_1_20 = "^q" wide //weight: 1
        $x_1_21 = "^r" wide //weight: 1
        $x_1_22 = "^s" wide //weight: 1
        $x_1_23 = "^t" wide //weight: 1
        $x_1_24 = "^u" wide //weight: 1
        $x_1_25 = "^v" wide //weight: 1
        $x_1_26 = "^w" wide //weight: 1
        $x_1_27 = "^x" wide //weight: 1
        $x_1_28 = "^y" wide //weight: 1
        $x_1_29 = "^z" wide //weight: 1
        $x_1_30 = "a^" wide //weight: 1
        $x_1_31 = "b^" wide //weight: 1
        $x_1_32 = "c^" wide //weight: 1
        $x_1_33 = "d^" wide //weight: 1
        $x_1_34 = "e^" wide //weight: 1
        $x_1_35 = "f^" wide //weight: 1
        $x_1_36 = "g^" wide //weight: 1
        $x_1_37 = "h^" wide //weight: 1
        $x_1_38 = "i^" wide //weight: 1
        $x_1_39 = "j^" wide //weight: 1
        $x_1_40 = "k^" wide //weight: 1
        $x_1_41 = "l^" wide //weight: 1
        $x_1_42 = "m^" wide //weight: 1
        $x_1_43 = "n^" wide //weight: 1
        $x_1_44 = "o^" wide //weight: 1
        $x_1_45 = "p^" wide //weight: 1
        $x_1_46 = "q^" wide //weight: 1
        $x_1_47 = "r^" wide //weight: 1
        $x_1_48 = "s^" wide //weight: 1
        $x_1_49 = "t^" wide //weight: 1
        $x_1_50 = "u^" wide //weight: 1
        $x_1_51 = "v^" wide //weight: 1
        $x_1_52 = "w^" wide //weight: 1
        $x_1_53 = "x^" wide //weight: 1
        $x_1_54 = "y^" wide //weight: 1
        $x_1_55 = "z^" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_100_*) and 1 of ($x_1_*))) or
            ((2 of ($x_100_*))) or
            (all of ($x*))
        )
}

