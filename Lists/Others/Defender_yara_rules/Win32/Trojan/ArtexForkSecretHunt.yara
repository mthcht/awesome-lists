rule Trojan_Win32_ArtexForkSecretHunt_A_2147985628_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ArtexForkSecretHunt.A"
        threat_id = "2147985628"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ArtexForkSecretHunt"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "validationkey" wide //weight: 1
        $x_1_2 = "decryptionkey" wide //weight: 1
        $x_1_3 = "encryptedsecretkey" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

