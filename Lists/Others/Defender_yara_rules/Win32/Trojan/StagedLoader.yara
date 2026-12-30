rule Trojan_Win32_StagedLoader_A_2147985536_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/StagedLoader.A"
        threat_id = "2147985536"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "StagedLoader"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {4e 8a 06 30 d8 88 06 c1 c3 08 49 75 f3}  //weight: 2, accuracy: High
        $x_2_2 = "[1/4] installed (no execution). Starts at next sign-in." wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

