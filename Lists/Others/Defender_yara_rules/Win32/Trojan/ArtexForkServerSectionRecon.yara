rule Trojan_Win32_ArtexForkServerSectionRecon_A_2147985630_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ArtexForkServerSectionRecon.A"
        threat_id = "2147985630"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ArtexForkServerSectionRecon"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "echo ==" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

