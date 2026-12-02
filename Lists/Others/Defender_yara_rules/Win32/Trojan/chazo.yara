rule Trojan_Win32_chazo_2147983238_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/chazo!atmn"
        threat_id = "2147983238"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "chazo"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "curl" wide //weight: 10
        $x_10_2 = {3a 00 2f 00 2f 00 64 00 6f 00 77 00 6e 00 2e 00 70 00 7a 00 63 00 68 00 61 00 6f 00 2e 00 63 00 6f 00 6d 00 3a 00 31 00 38 00 35 00 35 00 39 00 2f 00 [0-12] 2e 00 65 00 78 00 65 00}  //weight: 10, accuracy: Low
        $x_10_3 = "-u 123:456" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_chazo_2147983238_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/chazo!atmn"
        threat_id = "2147983238"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "chazo"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "70"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/create" wide //weight: 10
        $x_10_3 = {2f 00 74 00 6e 00 20 00 [0-1] 41 00 64 00 6f 00 62 00 65 00 20 00 46 00 6c 00 61 00 73 00 68 00 20 00 55 00 70 00 64 00 61 00 74 00 65 00 72 00 73 00}  //weight: 10, accuracy: Low
        $x_10_4 = {2f 00 74 00 72 00 20 00 [0-1] 43 00 3a 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 74 00 65 00 6d 00 70 00 5c 00 77 00 69 00 6e 00 33 00 32 00 73 00 68 00 65 00 6c 00 6c 00 2e 00 62 00 61 00 74 00 20 00 64 00 6f 00 77 00 6e 00}  //weight: 10, accuracy: Low
        $x_10_5 = "/sc daily" wide //weight: 10
        $x_10_6 = "/mo 2" wide //weight: 10
        $x_10_7 = "/st 03:00:00" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

