rule Trojan_Win32_ArtexForkTokenOk_A_2147985629_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ArtexForkTokenOk.A"
        threat_id = "2147985629"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ArtexForkTokenOk"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "ok &" wide //weight: 1
        $x_1_2 = "ok&" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

