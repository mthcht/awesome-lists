rule Trojan_Win32_ArtexForkNumberedHiveSave_A_2147984976_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ArtexForkNumberedHiveSave.A"
        threat_id = "2147984976"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ArtexForkNumberedHiveSave"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "\\sam" wide //weight: 1
        $x_1_2 = "\\system" wide //weight: 1
        $x_1_3 = "\\security" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

