rule Trojan_Win64_XmrigMod_A_2147984396_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/XmrigMod.A"
        threat_id = "2147984396"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "XmrigMod"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "cryptonight-monerov8" ascii //weight: 1
        $x_1_2 = "argon2/ninja" ascii //weight: 1
        $x_1_3 = "cn-heavy/tube" ascii //weight: 1
        $x_1_4 = "XMRIG_DATA_DIR" ascii //weight: 1
        $x_1_5 = "46kyC81NbUMbteDKs475qeQT4ke3MVwo6Lmj7hnh5GEGhWZrMfygfy5DWvF2d3EUJBdefSrAgMAdvcc4pAaaWmH4Qp3ePLS.windows/mail@example.com" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

