rule Trojan_Win32_guloader_2147983011_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/guloader!atmn"
        threat_id = "2147983011"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "guloader"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "22"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "cmd.exe" wide //weight: 10
        $x_10_2 = "echo" wide //weight: 10
        $x_2_3 = "%Akrostikaenes%" wide //weight: 2
        $x_2_4 = "%Porkin%" wide //weight: 2
        $x_2_5 = "%Repotted%" wide //weight: 2
        $x_2_6 = "%Terningeslaget%" wide //weight: 2
        $x_2_7 = "%Clemmy%" wide //weight: 2
        $x_2_8 = "%Nde%" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 6 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

