rule VirTool_Win32_SuspClickFix_M_2147954202_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win32/SuspClickFix.M"
        threat_id = "2147954202"
        type = "VirTool"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspClickFix"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "http" wide //weight: 5
        $x_1_2 = "powershell" wide //weight: 1
        $x_1_3 = "msiexec" wide //weight: 1
        $x_1_4 = "mshta" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule VirTool_Win32_SuspClickFix_M_2147954202_1
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win32/SuspClickFix.M"
        threat_id = "2147954202"
        type = "VirTool"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspClickFix"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 53 00 79 00 73 00 74 00 65 00 6d 00 33 00 32 00 5c 00 66 00 69 00 6e 00 67 00 65 00 72 00 2e 00 65 00 78 00 65 00 00 00}  //weight: 1, accuracy: High
        $x_1_2 = {66 00 69 00 6e 00 67 00 65 00 72 00 [0-8] 20 00 [0-48] 40 00 [0-64] 2e 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule VirTool_Win32_SuspClickFix_M_2147954202_2
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win32/SuspClickFix.M"
        threat_id = "2147954202"
        type = "VirTool"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspClickFix"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 53 00 79 00 73 00 74 00 65 00 6d 00 33 00 32 00 5c 00 66 00 69 00 6e 00 67 00 65 00 72 00 2e 00 65 00 78 00 65 00 00 00}  //weight: 2, accuracy: High
        $x_1_2 = {66 00 69 00 6e 00 67 00 65 00 72 00 20 00 [0-32] 40 00 [0-64] 2e 00}  //weight: 1, accuracy: Low
        $x_1_3 = {66 00 69 00 6e 00 67 00 65 00 72 00 2e 00 65 00 78 00 65 00 20 00 [0-32] 40 00 [0-64] 2e 00}  //weight: 1, accuracy: Low
        $x_3_4 = "copy C:\\Windows\\system32\\finger.exe C:\\Users\\" wide //weight: 3
        $x_3_5 = {66 00 6f 00 72 00 20 00 [0-64] 20 00 69 00 6e 00 20 00 [0-32] 66 00 69 00 6e 00 67 00 65 00 72 00 [0-48] 40 00 [0-32] 2e 00 [0-32] 2e 00}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule VirTool_Win32_SuspClickFix_O_2147955818_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win32/SuspClickFix.O"
        threat_id = "2147955818"
        type = "VirTool"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspClickFix"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {5c 00 6d 00 73 00 65 00 64 00 67 00 65 00 2e 00 65 00 78 00 65 00 00 00}  //weight: 2, accuracy: High
        $x_1_2 = {20 00 2d 00 2d 00 67 00 70 00 75 00 2d 00 6c 00 61 00 75 00 6e 00 63 00 68 00 65 00 72 00 3d 00 [0-2] 43 00 3a 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 53 00 79 00 73 00 74 00 65 00 6d 00 33 00 32 00 5c 00 63 00 6d 00 64 00 2e 00 65 00 78 00 65 00}  //weight: 1, accuracy: Low
        $x_1_3 = {20 00 2d 00 2d 00 67 00 70 00 75 00 2d 00 6c 00 61 00 75 00 6e 00 63 00 68 00 65 00 72 00 3d 00 [0-2] 63 00 6d 00 64 00}  //weight: 1, accuracy: Low
        $x_1_4 = " --disable-gpu-sandbox " wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 2 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule VirTool_Win32_SuspClickFix_L_2147958625_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win32/SuspClickFix.L"
        threat_id = "2147958625"
        type = "VirTool"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspClickFix"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {63 00 75 00 72 00 6c 00 [0-8] 20 00 68 00 74 00 74 00 70 00}  //weight: 1, accuracy: Low
        $x_1_2 = " | " wide //weight: 1
        $x_1_3 = "Invoke-Expression" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule VirTool_Win32_SuspClickFix_P_2147959459_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win32/SuspClickFix.P"
        threat_id = "2147959459"
        type = "VirTool"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspClickFix"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "wscript" wide //weight: 1
        $x_1_2 = " //E:VBScript" wide //weight: 1
        $x_1_3 = {20 00 43 00 3a 00 5c 00 55 00 73 00 65 00 72 00 73 00 5c 00 [0-32] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 [0-64] 5c 00 [0-32] 2e 00 76 00 62 00 73 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (2 of ($x*))
}

rule VirTool_Win32_SuspClickFix_M2_2147961780_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win32/SuspClickFix.M2"
        threat_id = "2147961780"
        type = "VirTool"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspClickFix"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {5c 00 66 00 69 00 6e 00 67 00 65 00 72 00 2e 00 65 00 78 00 65 00 20 00 [0-32] 40 00 [0-64] 2e 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule VirTool_Win32_SuspClickFix_M3_2147962014_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win32/SuspClickFix.M3"
        threat_id = "2147962014"
        type = "VirTool"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspClickFix"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 53 00 79 00 73 00 74 00 65 00 6d 00 33 00 32 00 5c 00 63 00 6d 00 64 00 2e 00 65 00 78 00 65 00 00 00}  //weight: 5, accuracy: High
        $x_5_2 = " /c start /m" wide //weight: 5
        $x_1_3 = {63 00 6d 00 64 00 [0-8] 20 00 2f 00 ?? ?? 20 00 66 00 69 00 6e 00 67 00 65 00 72 00 [0-8] 20 00 [0-32] 40 00 [0-64] 2e 00 [0-32] 7c 00 [0-4] 43 00 3a 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 73 00 79 00 73 00 74 00 65 00 6d 00 33 00 32 00 5c 00 63 00 6d 00 64 00 2e 00 65 00 78 00 65 00}  //weight: 1, accuracy: Low
        $x_1_4 = {63 00 6d 00 64 00 [0-8] 20 00 2f 00 ?? ?? 20 00 66 00 69 00 6e 00 67 00 65 00 72 00 [0-8] 20 00 [0-32] 40 00 [0-64] 2e 00 [0-32] 7c 00 [0-4] 63 00 6d 00 64 00}  //weight: 1, accuracy: Low
        $x_1_5 = {20 00 26 00 20 00 66 00 69 00 6e 00 67 00 65 00 72 00 [0-8] 20 00 [0-32] 40 00 [0-64] 2e 00 [0-32] 7c 00 [0-4] 43 00 3a 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 73 00 79 00 73 00 74 00 65 00 6d 00 33 00 32 00 5c 00 63 00 6d 00 64 00 2e 00 65 00 78 00 65 00}  //weight: 1, accuracy: Low
        $x_1_6 = {20 00 26 00 20 00 66 00 69 00 6e 00 67 00 65 00 72 00 [0-8] 20 00 [0-32] 40 00 [0-64] 2e 00 [0-32] 7c 00 [0-4] 63 00 6d 00 64 00}  //weight: 1, accuracy: Low
        $x_1_7 = {20 00 63 00 6f 00 70 00 79 00 20 00 43 00 3a 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 73 00 79 00 73 00 74 00 65 00 6d 00 33 00 32 00 5c 00 66 00 69 00 6e 00 67 00 65 00 72 00 2e 00 65 00 78 00 65 00 20 00 43 00 3a 00 5c 00 55 00 73 00 65 00 72 00 73 00 5c 00 [0-240] 7c 00 [0-4] 43 00 3a 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 73 00 79 00 73 00 74 00 65 00 6d 00 33 00 32 00 5c 00 63 00 6d 00 64 00 2e 00 65 00 78 00 65 00}  //weight: 1, accuracy: Low
        $x_1_8 = {20 00 63 00 6f 00 70 00 79 00 20 00 43 00 3a 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 73 00 79 00 73 00 74 00 65 00 6d 00 33 00 32 00 5c 00 66 00 69 00 6e 00 67 00 65 00 72 00 2e 00 65 00 78 00 65 00 20 00 43 00 3a 00 5c 00 55 00 73 00 65 00 72 00 73 00 5c 00 [0-240] 7c 00 [0-4] 63 00 6d 00 64 00}  //weight: 1, accuracy: Low
        $x_1_9 = {20 00 69 00 6e 00 20 00 28 00 27 00 77 00 68 00 65 00 72 00 65 00 20 00 66 00 69 00 6e 00 67 00 65 00 72 00 27 00 29 00 20 00 64 00 6f 00 20 00 66 00 6f 00 72 00 20 00 2f 00 66 00 20 00 64 00 65 00 6c 00 69 00 6d 00 73 00 3d 00 20 00 25 00 62 00 20 00 69 00 6e 00 20 00 28 00 [0-64] 40 00 [0-64] 2e 00}  //weight: 1, accuracy: Low
        $x_1_10 = {20 00 66 00 6f 00 72 00 20 00 2f 00 66 00 20 00 64 00 65 00 6c 00 69 00 6d 00 73 00 3d 00 [0-8] 20 00 25 00 [0-8] 20 00 69 00 6e 00 20 00 28 00 [0-64] 66 00 23 02 02 01 5e 69 00 23 02 02 01 5e 6e 00 23 02 02 01 5e 67 00 23 02 02 01 5e 65 00 23 02 02 01 5e 72 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 6 of ($x_1_*))) or
            ((2 of ($x_5_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule VirTool_Win32_SuspClickFix_M5_2147982438_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win32/SuspClickFix.M5"
        threat_id = "2147982438"
        type = "VirTool"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspClickFix"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 53 00 79 00 73 00 74 00 65 00 6d 00 33 00 32 00 5c 00 66 00 69 00 6e 00 67 00 65 00 72 00 2e 00 65 00 78 00 65 00 00 00}  //weight: 3, accuracy: High
        $x_2_2 = {5c 00 69 00 70 00 79 00 77 00 33 00 32 00 2e 00 65 00 78 00 65 00 00 00}  //weight: 2, accuracy: High
        $x_2_3 = {5c 00 69 00 70 00 79 00 33 00 32 00 2e 00 65 00 78 00 65 00 00 00}  //weight: 2, accuracy: High
        $x_2_4 = {5c 00 70 00 79 00 74 00 68 00 6f 00 6e 00 77 00 2e 00 65 00 78 00 65 00 00 00}  //weight: 2, accuracy: High
        $x_1_5 = "zlib.decompress(base64.b64decode('" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((2 of ($x_2_*))) or
            ((1 of ($x_3_*))) or
            (all of ($x*))
        )
}

