rule Trojan_Win32_remus_2147983009_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/remus!atmn"
        threat_id = "2147983009"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "remus"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "/delayed" wide //weight: 10
        $x_10_2 = "/elevated" wide //weight: 10
        $x_10_3 = "/force" wide //weight: 10
        $x_10_4 = {5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 4c 00 6f 00 63 00 61 00 6c 00 5c 00 54 00 65 00 6d 00 70 00 5c 00 78 00 39 00 30 00 01 00 08 00 2e 00 65 00 78 00 65 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_remus_2147983009_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/remus!atmn"
        threat_id = "2147983009"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "remus"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/Create" wide //weight: 10
        $x_10_3 = "/TN StorageHealth_Health_Audit" wide //weight: 10
        $x_10_4 = {2f 00 54 00 52 00 20 00 27 00 [0-23] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 4c 00 6f 00 63 00 61 00 6c 00 5c 00 4d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 53 00 74 00 6f 00 72 00 61 00 67 00 65 00 48 00 65 00 61 00 6c 00 74 00 68 00 5c 00 73 00 74 00 6f 00 72 00 61 00 67 00 65 00 68 00 65 00 61 00 6c 00 74 00 68 00 2e 00 65 00 78 00 65 00 27 00 20 00 2d 00 2d 00 77 00 69 00 6e 00 2d 00 73 00 74 00 6f 00 72 00 61 00 67 00 65 00 2d 00 68 00 65 00 61 00 6c 00 74 00 68 00 2d 00 76 00 34 00}  //weight: 10, accuracy: Low
        $x_10_5 = "/SC MINUTE" wide //weight: 10
        $x_10_6 = "/RL HIGHEST" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

