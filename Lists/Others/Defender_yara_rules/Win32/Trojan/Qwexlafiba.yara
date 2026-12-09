rule Trojan_Win32_Qwexlafiba_2147983861_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Qwexlafiba!atmn"
        threat_id = "2147983861"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Qwexlafiba"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "7za.exe" wide //weight: 10
        $x_10_2 = {2d 00 70 00 4b 00 56 00 4f 00 42 00 70 00 32 00 32 00 6d 00 55 00 62 00 47 00 59 00 42 00 6e 00 6a 00 46 00 7a 00 59 00 76 00 4b 00 5a 00 59 00 45 00 79 00 50 00 75 00 77 00 45 00 7a 00 51 00 33 00 70 00 47 00 43 00 47 00 20 00 2d 00 6f 00 [0-1] 43 00 3a 00 5c 00 67 00 4b 00 64 00 6c 00 77 00 48 00 65 00 41 00 43 00 33 00}  //weight: 10, accuracy: Low
        $x_10_3 = "-y inner.7z" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

