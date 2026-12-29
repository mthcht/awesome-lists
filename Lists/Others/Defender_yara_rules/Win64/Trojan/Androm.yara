rule Trojan_Win64_Androm_GBS_2147834707_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Androm.GBS!MTB"
        threat_id = "2147834707"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Androm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {43 8d 0c 10 80 e1 07 c0 e1 03 49 8b d3 48 d3 ea 41 30 50 ff 41 0f b6 c8 41 2a c9 80 e1 07 c0 e1 03 49 8b d3 48 d3 ea 41 30 10 49 83 c0 02 4b 8d 04 02 48 3d 52 07}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Androm_RJ_2147837747_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Androm.RJ!MTB"
        threat_id = "2147837747"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Androm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 44 24 60 99 83 e2 03 03 c2 c1 f8 02 48 98 48 89 84 24 b0 00 00 00 8b 44 24 60 99 83 e2 03 03 c2 83 e0 03 2b c2 c1 e0 03 0f b6 c8 48 8b 84 24 b0 00 00 00 8b 44 84 20 d3 e8 25 ff 00 00 00 48 63 4c 24 60 48 8b 94 24 d0 00 00 00 88 04 0a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Androm_RG_2147895375_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Androm.RG!MTB"
        threat_id = "2147895375"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Androm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 44 24 38 48 8b 4c 24 20 0f be 09 33 c8 8b c1 48 8b 4c 24 20 88 01 48 8b 44 24 20 48 ff c0 48 89 44 24 20 eb c5}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Androm_CCHA_2147901149_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Androm.CCHA!MTB"
        threat_id = "2147901149"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Androm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8d 05 8a 6a 02 00 48 89 85 d0 00 00 00 48 8d 05 85 6a 02 00 48 89 85 d8 00 00 00 48 8d 05 7e 6a 02 00 48 89 85 e0 00 00 00 48 8d 05 84 6a 02 00 48 89 85 e8 00 00 00 48 8d 05 80 6a 02 00 48 89 85 f0 00 00 00 48 8d 05 81 6a 02 00 48 89 85}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Androm_AMX_2147925514_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Androm.AMX!MTB"
        threat_id = "2147925514"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Androm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "http://176.111.174.140/api/xloader.bin" ascii //weight: 10
        $x_4_2 = "C:\\Documents and Settings\\JohnDo" ascii //weight: 4
        $x_2_3 = "ProcessHacker" ascii //weight: 2
        $x_2_4 = "x64dbg" ascii //weight: 2
        $x_2_5 = "procmon.exe" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Androm_SX_2147956758_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Androm.SX!MTB"
        threat_id = "2147956758"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Androm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {0f b7 04 41 89 44 24 ?? 8b 04 24 99 b9 6d 00 00 00 f7 f9 8b c2 05 ?? ?? ?? ?? 8b 4c 24 ?? 33 c8 8b c1 48 63 0c 24}  //weight: 6, accuracy: Low
        $x_4_2 = {8b 44 24 34 ff c0 89 44 24 34 83 7c 24 34 ?? 7d 23 8b 44 24 24 c1 e0 ?? 8b 4c 24 24 c1 e9 ?? 0b c1 89 44 24 24 8b 44 24 24 35 ?? ?? ?? ?? 89 44 24 24 eb cc}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Androm_SX_2147956758_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Androm.SX!MTB"
        threat_id = "2147956758"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Androm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {f3 43 0f 6f 04 28 48 63 c1 83 c2 ?? 83 c1 ?? 48 8d 7f ?? 66 0f ef c6 f3 43 0f 7f 04 28 f3 42 0f 6f 04 28 4c 63 c2 66 0f ef c6 f3 42 0f 7f 04 28}  //weight: 10, accuracy: Low
        $x_5_2 = {45 33 c0 33 c9 49 f7 e4 48 d1 ea 48 8d 04 52 41 8d 51 ?? 4c 2b e0 48 8d 44 24 ?? 41 8b fc 48 89 44 24 ?? 48 c1 e7 ?? 48 03 fb}  //weight: 5, accuracy: Low
        $x_1_3 = "\\WerFault.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Androm_PGAN_2147960708_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Androm.PGAN!MTB"
        threat_id = "2147960708"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Androm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {99 41 f7 f8 48 8b 04 24 83 c2 1d 81 c2 78 03 00 00 31 d1 88 ca 48 63 4c 24 0c 88 14 08 8b 44 24 0c 83 c0 01 89 44 24 0c eb b7}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Androm_ABN_2147961271_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Androm.ABN!MTB"
        threat_id = "2147961271"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Androm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2f 00 2f 00 32 00 30 00 36 00 2e 00 31 00 31 00 39 00 2e 00 31 00 39 00 31 00 2e 00 31 00 30 00 36 00 2f 00 [0-15] 2e 00 62 00 69 00 6e 00}  //weight: 5, accuracy: Low
        $x_5_2 = {2f 00 2f 00 79 00 7a 00 67 00 79 00 32 00 2e 00 63 00 63 00 2f 00 [0-15] 2e 00 62 00 69 00 6e 00}  //weight: 5, accuracy: Low
        $x_1_3 = "\\JH.exe /create /sc onlogon" ascii //weight: 1
        $x_1_4 = "\\Us\\Win.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Androm_SNT_2147973584_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Androm.SNT!MTB"
        threat_id = "2147973584"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Androm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "svchost.exe" ascii //weight: 1
        $x_1_2 = "powershell" ascii //weight: 1
        $x_5_3 = "158.94.211.92" ascii //weight: 5
        $x_1_4 = "enterprise" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Androm_ABAN_2147974239_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Androm.ABAN!MTB"
        threat_id = "2147974239"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Androm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {44 0f b6 d0 42 0f b6 04 11 41 88 04 30 42 88 14 11 41 0f b6 0c 30 48 03 ca 0f b6 c1 0f b6 4c 04 ?? 41 30 49 ?? 49 83 eb}  //weight: 5, accuracy: Low
        $x_5_2 = {48 8b c1 83 e0 ?? 0f b6 84 10 ?? ?? ?? ?? 41 32 84 10 ?? ?? ?? ?? 49 ff c0 88 04 19 48 ff c1 49 81 f8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Androm_SNW_2147974564_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Androm.SNW!MTB"
        threat_id = "2147974564"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Androm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "svchost.exe" ascii //weight: 1
        $x_1_2 = "powershell" ascii //weight: 1
        $x_4_3 = "158.94.208.104" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Androm_ABZT_2147976225_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Androm.ABZT!MTB"
        threat_id = "2147976225"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Androm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {80 31 36 48 ff c1 ff ca 75}  //weight: 5, accuracy: High
        $x_1_2 = "eZSSF6e^SZZsNSUCBSw6sN_BfDYUSEE6" ascii //weight: 1
        $x_1_3 = "jfDYQDW[rWBWjL" ascii //weight: 1
        $x_1_4 = "XBSDXSByFSXcDZw6" ascii //weight: 1
        $x_1_5 = "XBSDXSBdSWRp_ZS6" ascii //weight: 1
        $x_1_6 = "XBSDXSBuZYES~WXRZS6uDSWBSp_ZSw6aD_BSp_ZS6uZYES~WXRZS6eZSSF6e^SZZsNSUCBSw6sN_BfDYUSEE6" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 3 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Androm_A_2147983356_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Androm.A!MTB"
        threat_id = "2147983356"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Androm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {33 c0 40 88 b5 20 09 00 00 48 8d 7d f0 b9 d0 04 00 00 f3 aa 48 8b 4c 24 58 48 8d 55 f0 48 8b 83 d0 00 00 00 c7 45 20 0b 00 10 00 ff d0}  //weight: 15, accuracy: High
        $x_10_2 = {33 f0 c1 ce 10 42 8d 0c 2e 8b d1 41 33 d3 c1 ca 14 44 8d 1c 02 45 8b eb 44 33 ee 41 c1 cd 18 42 8d 04 29 89 04 24 33 c2 c1 c8 19}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Androm_AB_2147984312_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Androm.AB!MTB"
        threat_id = "2147984312"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Androm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {4c 01 c1 48 89 ca 48 c1 ea 1e 48 31 ca 49 0f af d5 48 89 d1 48 c1 e9 1b 48 31 d1 49 0f af cf 48 89 ca 48 c1 ea 1f 48 31 ca 48 c1 e9 38 30 8c 05 3f 03 00 00 4c 01 c2 48 89 d1 48 c1 e9 1e 48 31 d1 49 0f af cd 48 89 ca 48 c1 ea 1b 48 31 ca 49 0f af d7 48 89 d1 48 c1 e9 1f 48 31 d1 48 c1 ea 38 30 94 05 40 03 00 00 48 83 c0 02 48 83 f8}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Androm_B_2147985058_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Androm.B!MTB"
        threat_id = "2147985058"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Androm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {34 5a ff c2 42 88 84 01 ?? ?? ?? ?? 48 8d 49 01 0f be c0 66 41 89 84 48 ?? ?? ?? ?? 42 0f b6 84 01 ?? ?? ?? ?? 84 c0}  //weight: 10, accuracy: Low
        $x_1_2 = "--payload" ascii //weight: 1
        $x_1_3 = "--watchdog" ascii //weight: 1
        $x_1_4 = "--shellcode" ascii //weight: 1
        $x_1_5 = "--guard" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Androm_MK_2147985488_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Androm.MK!MTB"
        threat_id = "2147985488"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Androm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "ETWDEEPPROVIDERSAMSIAMSI_LOADAMSI_HARDHOOKS" ascii //weight: 15
        $x_10_2 = "Remove-Item -LiteralPath $env:MSEDGE_RP -Force -ErrorAction SilentlyContinue" ascii //weight: 10
        $x_5_3 = "XANOX_H2_FRAMESPRI * HTTP/2.0" ascii //weight: 5
        $x_3_4 = "-DisableScriptScanning $true" ascii //weight: 3
        $x_2_5 = "-DisableRealtimeMonitoring $true" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

