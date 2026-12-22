rule Trojan_Win32_ArtexForkB64Stage_A_2147984975_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ArtexForkB64Stage.A"
        threat_id = "2147984975"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ArtexForkB64Stage"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = ".b64" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

