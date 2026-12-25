rule Trojan_Win32_WeedStealer_2147985328_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/WeedStealer!atmn"
        threat_id = "2147985328"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "WeedStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Software\\WeedStealer\\mc" ascii //weight: 3
        $x_3_2 = "were encrypted with <b>AES-256</b>" ascii //weight: 3
        $x_3_3 = "ransom" ascii //weight: 3
        $x_3_4 = "Decrypting your files - do not close this window." ascii //weight: 3
        $x_3_5 = "Payment confirmed" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

