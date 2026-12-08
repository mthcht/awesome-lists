rule Trojan_Win64_NjRat_NEBG_2147838654_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/NjRat.NEBG!MTB"
        threat_id = "2147838654"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "NjRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8d 41 96 30 44 0c ?? 48 ff c1 48 83 f9 ?? 72 f0 c6}  //weight: 10, accuracy: Low
        $x_1_2 = "71.DLL" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_NjRat_AB_2147965797_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/NjRat.AB!MTB"
        threat_id = "2147965797"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "NjRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {57 56 48 83 ec 38 48 8d 35 e3 2c 00 00 31 c0 48 8d 7c 24 0f 49 89 c8 b9 21 00 00 00 f3 a4 48 39 d0 74 13 48 89 c1 83 e1 1f 8a 4c 0c 0f 41 30 0c 00 48 ff c0 eb e8}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_NjRat_ARR_2147967500_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/NjRat.ARR!MTB"
        threat_id = "2147967500"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "NjRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "reg add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Spynet' /v DisableBlockAtFirstSeen /t REG_DWORD /d 1 /f" ascii //weight: 4
        $x_8_2 = "reg add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Spynet' /v SpynetReporting /t REG_DWORD /d 0 /f" ascii //weight: 8
        $x_5_3 = "reg add 'HKCU\\Software\\Policies\\Microsoft\\Windows\\Explorer' /v DisableNotificationCenter /t REG_DWORD /d 1 /f" ascii //weight: 5
        $x_3_4 = "reg add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\PushNotifications' /v ToastEnabled /t REG_DWORD /d 0 /f" ascii //weight: 3
        $x_10_5 = "powershell.exe -Command \"Set-MpPreference -DisableRealtimeMonitoring $true" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_NjRat_PGNR_2147974890_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/NjRat.PGNR!MTB"
        threat_id = "2147974890"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "NjRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8b 45 77 8b 7d bb 41 0f b6 c8 0f b6 d0 48 8b 45 c7 0f af d1 41 8b c8 41 ff c0 40 02 fa 40 30 3c 01 44 3b 45 b7 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_NjRat_AR_2147981152_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/NjRat.AR!MTB"
        threat_id = "2147981152"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "NjRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 89 c2 83 e2 ?? 44 0f b6 84 14 ?? ?? ?? ?? 44 89 c2 45 69 c0 ?? ?? ?? ?? 41 32 14 06 41 01 c0 44 01 c1 30 ea 41 88 14 06 48 83 c0}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_NjRat_DV_2147983703_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/NjRat.DV!MTB"
        threat_id = "2147983703"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "NjRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8b c7 48 8d 94 24 ?? ?? 00 00 48 03 d0 40 0f be c7 6b c8 ?? 80 e9 ?? 30 0a ff c7 81 ff ?? ?? ?? ?? 72}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

