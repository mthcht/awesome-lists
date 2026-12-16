rule Trojan_Win32_CrealStealer_2147984406_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/CrealStealer!atmn"
        threat_id = "2147984406"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "CrealStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "67"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "powershell.exe" wide //weight: 10
        $x_10_2 = "-ExecutionPolicy Bypass" wide //weight: 10
        $x_10_3 = "UgBlAGcAaQBzAHQAZQByAC0AUwBjAGgAZQBkAHUAbABlAGQAVABhAHMAaw" wide //weight: 10
        $x_10_4 = "0AVABhAHMAawBOAGEAbQBlACAAJwB" wide //weight: 10
        $x_2_5 = "OAGUAdwAtAFMAYwBoAGUAZAB1AGwAZQBkAFQAYQBzAGsAQQBjAHQAaQBvAG4A" wide //weight: 2
        $x_2_6 = "TgBlAHcALQBTAGMAaABlAGQAdQBsAGUAZABUAGEAcwBrAEEAYwB0AGkAbwBuA" wide //weight: 2
        $x_3_7 = {74 00 41 00 45 00 55 00 41 00 65 00 41 00 42 00 6c 00 41 00 47 00 4d 00 41 00 64 00 51 00 42 00 30 00 41 00 47 00 55 00 41 00 49 00 41 00 41 00 6e 00 41 00 45 00 4d 00 41 00 4f 00 67 00 42 00 63 00 41 00 46 00 55 00 41 00 63 00 77 00 42 00 6c 00 41 00 48 00 49 00 41 00 63 00 77 00 42 00 63 00 41 00 [0-16] 58 00 41 00 42 00 42 00 41 00 48 00 41 00 41 00 63 00 41 00 42 00 45 00 41 00 47 00 45 00 41 00 64 00 41 00 42 00 68 00 41 00 46 00 77 00 41 00 55 00 67 00 42 00 76 00 41 00 47 00 45 00 41 00 62 00 51 00 42 00 70 00 41 00 47 00 34 00 41 00 5a 00 77 00 42 00 63 00 41 00 47 00}  //weight: 3, accuracy: Low
        $x_3_8 = {4c 00 51 00 42 00 46 00 41 00 48 00 67 00 41 00 5a 00 51 00 42 00 6a 00 41 00 48 00 55 00 41 00 64 00 41 00 42 00 6c 00 41 00 43 00 41 00 41 00 4a 00 77 00 42 00 44 00 41 00 44 00 6f 00 41 00 58 00 41 00 42 00 56 00 41 00 48 00 4d 00 41 00 5a 00 51 00 42 00 79 00 41 00 48 00 4d 00 41 00 58 00 41 00 [0-17] 77 00 41 00 51 00 51 00 42 00 77 00 41 00 48 00 41 00 41 00 52 00 41 00 42 00 68 00 41 00 48 00 51 00 41 00 59 00 51 00 42 00 63 00 41 00 46 00 49 00 41 00 62 00 77 00 42 00 68 00 41 00 47 00 30 00 41 00 61 00 51 00 42 00 75 00 41 00 47 00 63 00 41 00 58 00 41 00 42 00}  //weight: 3, accuracy: Low
        $x_4_9 = "OAGUAdwAtAFMAYwBoAGUAZAB1AGwAZQBkAFQAYQBzAGsAVAByAGkAZwBnAGUAcg" wide //weight: 4
        $x_4_10 = "4AZQB3AC0AUwBjAGgAZQBkAHUAbABlAGQAVABhAHMAawBUAHIAaQBnAGcAZQByA" wide //weight: 4
        $x_5_11 = "tAFUAcwBlAHIAIAAkAGUAbgB2ADoAVQBzAGUAcgBOAGEAbQBlA" wide //weight: 5
        $x_5_12 = "0AVQBzAGUAcgAgACQAZQBuAHYAOgBVAHMAZQByAE4AYQBtAGUA" wide //weight: 5
        $x_6_13 = "LQBSAHUAbgBMAGUAdgBlAGwAIABIAGkAZwBoAGUAcwB0A" wide //weight: 6
        $x_6_14 = "tAFIAdQBuAEwAZQB2AGUAbAAgAEgAaQBnAGgAZQBzAHQA" wide //weight: 6
        $x_7_15 = "4AZQB3AC0AUwBjAGgAZQBkAHUAbABlAGQAVABhAHMAawBTAGUAdAB0AGkAbgBnAHMAUwBlAHQA" wide //weight: 7
        $x_7_16 = "TgBlAHcALQBTAGMAaABlAGQAdQBsAGUAZABUAGEAcwBrAFMAZQB0AHQAaQBuAGcAcwBTAGUAdA" wide //weight: 7
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_4_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_4_*) and 1 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*))) or
            ((4 of ($x_10_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_5_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_3_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_4_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_4_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_5_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_5_*) and 2 of ($x_4_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_5_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_5_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_5_*) and 1 of ($x_4_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_4_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_4_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_CrealStealer_2147984406_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/CrealStealer!atmn"
        threat_id = "2147984406"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "CrealStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "67"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "powershell.exe" wide //weight: 10
        $x_10_2 = "-ExecutionPolicy Bypass" wide //weight: 10
        $x_10_3 = "UgBlAGcAaQBzAHQAZQByAC0AUwBjAGgAZQBkAHUAbABlAGQAVABhAHMAaw" wide //weight: 10
        $x_10_4 = "0AVABhAHMAawBOAGEAbQBlACAAJwB" wide //weight: 10
        $x_2_5 = "OAGUAdwAtAFMAYwBoAGUAZAB1AGwAZQBkAFQAYQBzAGsAQQBjAHQAaQBvAG4A" wide //weight: 2
        $x_2_6 = "TgBlAHcALQBTAGMAaABlAGQAdQBsAGUAZABUAGEAcwBrAEEAYwB0AGkAbwBuA" wide //weight: 2
        $x_3_7 = {74 00 41 00 45 00 55 00 41 00 65 00 41 00 42 00 6c 00 41 00 47 00 4d 00 41 00 64 00 51 00 42 00 30 00 41 00 47 00 55 00 41 00 49 00 41 00 41 00 6e 00 41 00 45 00 4d 00 41 00 4f 00 67 00 42 00 63 00 41 00 46 00 55 00 41 00 63 00 77 00 42 00 6c 00 41 00 48 00 49 00 41 00 63 00 77 00 42 00 63 00 41 00 [0-16] 58 00 41 00 42 00 42 00 41 00 48 00 41 00 41 00 63 00 41 00 42 00 45 00 41 00 47 00 45 00 41 00 64 00 41 00 42 00 68 00 41 00 46 00 77 00 41 00 55 00 67 00 42 00 76 00 41 00 47 00 45 00 41 00 62 00 51 00 42 00 70 00 41 00 47 00 34 00 41 00 5a 00 77 00 42 00 63 00 41 00 47 00}  //weight: 3, accuracy: Low
        $x_3_8 = {4c 00 51 00 42 00 46 00 41 00 48 00 67 00 41 00 5a 00 51 00 42 00 6a 00 41 00 48 00 55 00 41 00 64 00 41 00 42 00 6c 00 41 00 43 00 41 00 41 00 4a 00 77 00 42 00 44 00 41 00 44 00 6f 00 41 00 58 00 41 00 42 00 56 00 41 00 48 00 4d 00 41 00 5a 00 51 00 42 00 79 00 41 00 48 00 4d 00 41 00 58 00 41 00 [0-17] 77 00 41 00 51 00 51 00 42 00 77 00 41 00 48 00 41 00 41 00 52 00 41 00 42 00 68 00 41 00 48 00 51 00 41 00 59 00 51 00 42 00 63 00 41 00 46 00 49 00 41 00 62 00 77 00 42 00 68 00 41 00 47 00 30 00 41 00 61 00 51 00 42 00 75 00 41 00 47 00 63 00 41 00 58 00 41 00 42 00 74 00 41 00 48 00 4d 00 41 00}  //weight: 3, accuracy: Low
        $x_4_9 = "OAGUAdwAtAFMAYwBoAGUAZAB1AGwAZQBkAFQAYQBzAGsAVAByAGkAZwBnAGUAcg" wide //weight: 4
        $x_4_10 = "4AZQB3AC0AUwBjAGgAZQBkAHUAbABlAGQAVABhAHMAawBUAHIAaQBnAGcAZQByA" wide //weight: 4
        $x_5_11 = "tAFUAcwBlAHIAIAAkAGUAbgB2ADoAVQBzAGUAcgBOAGEAbQBlA" wide //weight: 5
        $x_5_12 = "0AVQBzAGUAcgAgACQAZQBuAHYAOgBVAHMAZQByAE4AYQBtAGUA" wide //weight: 5
        $x_6_13 = "LQBSAHUAbgBMAGUAdgBlAGwAIABIAGkAZwBoAGUAcwB0A" wide //weight: 6
        $x_6_14 = "tAFIAdQBuAEwAZQB2AGUAbAAgAEgAaQBnAGgAZQBzAHQA" wide //weight: 6
        $x_7_15 = "4AZQB3AC0AUwBjAGgAZQBkAHUAbABlAGQAVABhAHMAawBTAGUAdAB0AGkAbgBnAHMAUwBlAHQA" wide //weight: 7
        $x_7_16 = "TgBlAHcALQBTAGMAaABlAGQAdQBsAGUAZABUAGEAcwBrAFMAZQB0AHQAaQBuAGcAcwBTAGUAdA" wide //weight: 7
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_4_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_4_*) and 1 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*))) or
            ((4 of ($x_10_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_5_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_3_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_4_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_4_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((4 of ($x_10_*) and 1 of ($x_7_*) and 2 of ($x_6_*) and 2 of ($x_5_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_5_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_5_*) and 2 of ($x_4_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_5_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_5_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_5_*) and 1 of ($x_4_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 2 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_4_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 1 of ($x_6_*) and 2 of ($x_5_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_3_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_4_*))) or
            ((4 of ($x_10_*) and 2 of ($x_7_*) and 2 of ($x_6_*) and 1 of ($x_5_*))) or
            (all of ($x*))
        )
}

