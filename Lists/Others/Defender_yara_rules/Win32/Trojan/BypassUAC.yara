rule Trojan_Win32_BypassUAC_BN_2147839340_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/BypassUAC.BN!MTB"
        threat_id = "2147839340"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "BypassUAC"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "C:\\ProgramData\\AxlnstSV\\WindowsInstallationAssistant.exe" ascii //weight: 4
        $x_4_2 = "C:/ProgramData/AxlnstSV/WindowsInstallationAssistant.exe" wide //weight: 4
        $x_2_3 = "enhanced-google.com/lod/xlsrd.cpl" ascii //weight: 2
        $x_2_4 = "C:\\ProgramData\\AxlnstSV\\xlsrd.cpl" ascii //weight: 2
        $x_2_5 = "Lastsst.exe" ascii //weight: 2
        $x_2_6 = "Bill\\Bill.lnk" wide //weight: 2
        $x_1_7 = "GJdGn.cpl" ascii //weight: 1
        $x_1_8 = "GetTempPathW" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((4 of ($x_2_*) and 2 of ($x_1_*))) or
            ((1 of ($x_4_*) and 2 of ($x_2_*) and 2 of ($x_1_*))) or
            ((1 of ($x_4_*) and 3 of ($x_2_*))) or
            ((2 of ($x_4_*) and 2 of ($x_1_*))) or
            ((2 of ($x_4_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_BypassUAC_A_2147939499_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/BypassUAC.A!MTB"
        threat_id = "2147939499"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "BypassUAC"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {49 81 d1 06 00 00 00 48 c7 44 24 00 09 f4 84 ca 48 ff 44 24 00 48 c1 74 24 00 9a 0f ad d6 68 ba 35 01 8f 41 89 31 e9}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_BypassUAC_A_2147939499_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/BypassUAC.A!MTB"
        threat_id = "2147939499"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "BypassUAC"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {8d 85 04 ff ff ff 0f 57 05 ?? ?? ?? ?? 0f 11 05 ?? ?? ?? ?? 68 ?? ?? ?? ?? 0f 10 05 ?? ?? ?? ?? 50 0f 57 05}  //weight: 15, accuracy: Low
        $x_10_2 = {8d 45 d8 68 ?? ?? ?? ?? 0f 47 45 d8 50 c7 45 cc 03 00 00 00 e8 ?? ?? ?? ?? c6 45 f3 01}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_BypassUAC_AB_2147945975_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/BypassUAC.AB!MTB"
        threat_id = "2147945975"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "BypassUAC"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4d f8 21 38 95 93 2a 20 31 18 d5 1f 1e 38 31 34 81}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_BypassUAC_MK_2147960852_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/BypassUAC.MK!MTB"
        threat_id = "2147960852"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "BypassUAC"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "45"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "MTU2LjIzNC41OC4xOTQ=" ascii //weight: 15
        $x_10_2 = "UVhaaGMzUlRkbU11WlhobA==" ascii //weight: 10
        $x_10_3 = "TXpZd2RISmhlUzVsZUdVPQ==" ascii //weight: 10
        $x_5_4 = "DeConhost.exe" ascii //weight: 5
        $x_3_5 = "startmonitornokill" ascii //weight: 3
        $x_2_6 = "Failed to write shellcode to file." ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_BypassUAC_SX_2147966679_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/BypassUAC.SX!MTB"
        threat_id = "2147966679"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "BypassUAC"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {6b db 21 69 ff 81 00 00 00 0f b7 14 48 69 45 ?? 01 08 00 00 8d 8a b9 79 37 9e 33 d9 8d 8a b7 c1 7c 51 33 f9 8d 8a 67 e6 09 6a 33 c8 81 c2 85 ae 67 bb 69 45 ?? 01 20 00 00 89 4d ?? 33 d0 8b 45}  //weight: 30, accuracy: Low
        $x_10_2 = {b8 85 ae 67 bb 53 56 8b f2 bb 67 e6 09 6a 57 8b f9 ba 3a f5 4f a5}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_BypassUAC_SXA_2147973767_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/BypassUAC.SXA!MTB"
        threat_id = "2147973767"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "BypassUAC"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "65"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "Global\\NtuserManPayload" ascii //weight: 30
        $x_20_2 = "[4]InjectW7DAT" ascii //weight: 20
        $x_10_3 = "%s\\ntuser_temp.dat" ascii //weight: 10
        $x_5_4 = "persistence86.dll" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_BypassUAC_KK_2147976398_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/BypassUAC.KK!MTB"
        threat_id = "2147976398"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "BypassUAC"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "salat-stealer" ascii //weight: 6
        $x_5_2 = "main.extractChromiumLoginsFull" ascii //weight: 5
        $x_4_3 = "main.decryptAppBoundKey" ascii //weight: 4
        $x_3_4 = "main.startKeylogger" ascii //weight: 3
        $x_2_5 = "main.stealWallets" ascii //weight: 2
        $x_1_6 = "main.elevateFodhelper" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_BypassUAC_AA_2147978719_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/BypassUAC.AA!MTB"
        threat_id = "2147978719"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "BypassUAC"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {0f b6 04 06 03 c8 0f b6 c1 8b 4d 08 8a 04 06 32 04 1f 88 04 0f 47 3b 7d 0c 72}  //weight: 15, accuracy: High
        $x_10_2 = {fe c0 0f b6 f0 88 87 ?? ?? ?? ?? 8a 04 37 02 87 ?? ?? ?? ?? 0f b6 c8 88 87 ?? ?? ?? ?? 8a 14 37 8a 04 0f 88 04 37 88 14 0f}  //weight: 10, accuracy: Low
        $x_5_3 = "TPLumina.dll" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_BypassUAC_2147984551_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/BypassUAC!atmn"
        threat_id = "2147984551"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "BypassUAC"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "schtasks /Create /TN SideLoadWatch /SC MINUTE /MO 5 /RU SYSTEM /RL HIGHEST" wide //weight: 3
        $x_3_2 = "defender exclusions set (registry)" ascii //weight: 3
        $x_1_3 = "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Processes" wide //weight: 1
        $x_1_4 = "/api/rig/enroll" wide //weight: 1
        $x_1_5 = "/api/rig/heartbeat" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

