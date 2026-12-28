rule Trojan_Win64_Valleyrat_YBE_2147960012_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Valleyrat.YBE!MTB"
        threat_id = "2147960012"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Valleyrat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 83 ec 28 e8 ?? ?? ?? ?? 48 83 c4 28 e9}  //weight: 1, accuracy: Low
        $x_1_2 = "%s-%04d%02d%02d-%02d%02d%02d.dmp" wide //weight: 1
        $x_1_3 = "VenkernalData_info" wide //weight: 1
        $x_1_4 = "C:\\Users\\Public\\venwin.lock" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Valleyrat_YBG_2147960013_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Valleyrat.YBG!MTB"
        threat_id = "2147960013"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Valleyrat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 83 ec 28 e8 ?? ?? ?? ?? 48 83 c4 28 e9}  //weight: 1, accuracy: Low
        $x_1_2 = "Global\\xfolder32_svchost64_mutex" wide //weight: 1
        $x_1_3 = "C:\\ProgramData\\xfolder32\\svchost64.exe" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Valleyrat_LR_2147967096_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Valleyrat.LR!MTB"
        threat_id = "2147967096"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Valleyrat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "156.240.3." ascii //weight: 1
        $x_1_2 = "licensed by Dinkumware" ascii //weight: 1
        $x_1_3 = {43 3a 5c 55 73 65 72 73 5c [0-16] 5c 41 70 70 44 61 74 61 5c 52 6f 61 6d 69 6e 67 [0-80] 2e 65 78 65}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Valleyrat_LR_2147967096_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Valleyrat.LR!MTB"
        threat_id = "2147967096"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Valleyrat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "32"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {4c 89 b4 24 e8 04 00 00 4c 89 bc 24 e0 04 00 00 c7 85 70 02 00 00 68 00 74 00 c7 85 74 02 00 00 74 00 70 00 c7 85 78 02 00 00 3a 00 2f 00 c7 85 7c 02 00 00 2f 00 32 00 c7 85 80 02 00 00 33 00 2e 00 c7 85 84 02 00 00 32 00 32 00 c7 85 88 02 00 00 36 00 2e 00 c7 85 8c 02 00 00 35 00 37 00 c7 85 90 02 00 00 2e 00 36 00 c7 85 94 02 00 00 39 00 3a 00 c7 85 98 02 00 00 37 00 37 00 c7 85 9c 02 00 00 38 00 39 00 c7 85 a0 02 00 00 2f 00 70 00 c7 85 a4 02 00 00 6f 00 63 00 c7 85 a8 02 00 00 6b 00 65 00}  //weight: 20, accuracy: High
        $x_1_2 = "URLDownloadToFileW" ascii //weight: 1
        $x_2_3 = "IsDebuggerPresent" ascii //weight: 2
        $x_4_4 = "CreateToolhelp32Snapshot" ascii //weight: 4
        $x_5_5 = "SetUnhandledExceptionFilter" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Valleyrat_ARY_2147969123_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Valleyrat.ARY!MTB"
        threat_id = "2147969123"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Valleyrat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4d 0f af c2 4d 31 c8 4c 89 44 24 60 48 83 c2 01 48 89 54 24 68 4c 8b 44 24 68 42 8a 14 01 4c 8b 4c 24 60 45 88 ca 44 30 d2 44 0f b6 d2}  //weight: 1, accuracy: High
        $x_2_2 = {8b 44 24 30 48 8b 4c 24 58 8a 54 24 37 44 8a 44 24 2d 41 30 d0 44 88 44 24 27 48 63 d0 44 88 04 11 83 c0 01 89 44 24 28 83 f8 14 74 15}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Valleyrat_YBD_2147982146_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Valleyrat.YBD!MTB"
        threat_id = "2147982146"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Valleyrat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {c7 45 e0 50 22 55 53 c7 45 e4 27 25 22 56 c7 45 e8 50 57 56 23 c7 45 ec 53 20 55 57}  //weight: 10, accuracy: High
        $x_10_2 = {8a 44 15 d0 34 66 0f b6 c8 48 8d 05 ?? ?? ?? ?? 66 89 0c 50 48 ff c2 48 83 fa 20 7c e3}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

