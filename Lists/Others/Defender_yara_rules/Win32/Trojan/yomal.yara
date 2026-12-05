rule Trojan_Win32_yomal_2147983583_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/yomal!atmn"
        threat_id = "2147983583"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "yomal"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "powershell.exe" wide //weight: 10
        $x_10_2 = "-NoProfile" wide //weight: 10
        $x_10_3 = "-ExecutionPolicy Bypass" wide //weight: 10
        $x_10_4 = "-STA" wide //weight: 10
        $x_10_5 = "-WindowStyle Hidden" wide //weight: 10
        $x_10_6 = {2d 00 46 00 69 00 6c 00 65 00 20 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 4c 00 6f 00 63 00 61 00 6c 00 5c 00 48 00 6f 00 54 00 72 00 6f 00 4d 00 61 00 79 00 54 00 69 00 6e 00 68 00 5c 00 61 00 70 00 70 00 5c 00 32 00 30 00 32 00 36 00 31 00 31 00 32 00 32 00 2d 00 31 00 37 00 33 00 32 00 33 00 33 00 5c 00 48 00 6f 00 54 00 72 00 6f 00 4d 00 61 00 79 00 54 00 69 00 6e 00 68 00 2e 00 70 00 73 00 31 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

