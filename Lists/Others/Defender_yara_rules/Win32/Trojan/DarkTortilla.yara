rule Trojan_Win32_DarkTortilla_PA_2147926043_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/DarkTortilla.PA!MTB"
        threat_id = "2147926043"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "DarkTortilla"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "\\Release\\exebak.pdb" ascii //weight: 3
        $x_1_2 = {25 00 30 00 38 00 6c 00 58 00 2d 00 25 00 30 00 34 00 58 00 2d 00 25 00 30 00 34 00 78 00 2d 00 25 00 30 00 32 00 58 00 25 00 30 00 32 00 58 00 2d 00 25 00 30 00 32 00 58 00 25 00 30 00 32 00 58 00 25 00 30 00 32 00 58 00 25 00 30 00 32 00 58 00 25 00 30 00 32 00 58 00 25 00 30 00 32 00 58}  //weight: 1, accuracy: High
        $x_1_3 = "RestartByRestartManager" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_DarkTortilla_2147983010_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/DarkTortilla!atmn"
        threat_id = "2147983010"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "DarkTortilla"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "tasklist.exe" wide //weight: 10
        $x_10_2 = {2f 00 46 00 49 00 20 00 [0-1] 49 00 4d 00 41 00 47 00 45 00 4e 00 41 00 4d 00 45 00 20 00 65 00 71 00 20 00 73 00 61 00 6e 00 64 00 62 00 6f 00 78 00 69 00 65 00 72 00 70 00 63 00 73 00 73 00 2e 00 65 00 78 00 65 00}  //weight: 10, accuracy: Low
        $x_10_3 = {2f 00 46 00 49 00 20 00 [0-1] 53 00 45 00 53 00 53 00 49 00 4f 00 4e 00 20 00 65 00 71 00 20 00 31 00}  //weight: 10, accuracy: Low
        $x_10_4 = "/FO CSV" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_DarkTortilla_2147983010_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/DarkTortilla!atmn"
        threat_id = "2147983010"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "DarkTortilla"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "/c ping" wide //weight: 10
        $x_10_2 = "127.0.0.1" wide //weight: 10
        $x_10_3 = "copy" wide //weight: 10
        $x_10_4 = "\\AppData\\Local\\Temp\\Avast.exe.exe" wide //weight: 10
        $x_10_5 = "\\AppData\\Roaming\\svchost.exe" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

