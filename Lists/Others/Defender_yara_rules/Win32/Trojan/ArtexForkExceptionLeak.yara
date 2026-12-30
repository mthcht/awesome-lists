rule Trojan_Win32_ArtexForkExceptionLeak_A_2147985625_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ArtexForkExceptionLeak.A"
        threat_id = "2147985625"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ArtexForkExceptionLeak"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = ".exception.message" wide //weight: 1
        $x_1_2 = ".exception.innerexception" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

