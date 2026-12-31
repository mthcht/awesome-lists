rule Trojan_Win64_Vidar_SP_2147852464_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.SP!MTB"
        threat_id = "2147852464"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 8b d0 83 f2 ?? 42 88 54 04 ?? 41 ff c0 41 83 f8 10 7c}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_PC_2147887433_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PC!MTB"
        threat_id = "2147887433"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b f7 d3 ee 03 c7 89 45 e0 c7 05 84 39 92 01 ee 3d ea f4 03 75 d0 8b 45 e0 31 45 f8 33 75 f8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_UL_2147892926_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.UL!MTB"
        threat_id = "2147892926"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b d6 d3 ea 8d 04 37 89 45 e8 c7 05 a8 a6 61 00 ee 3d ea f4 03 55 dc 8b 45 e8 31 45 fc 33 55 fc 81 3d 10 b1 61 00 13 02 00 00 89 55 e8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AB_2147893043_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AB!MTB"
        threat_id = "2147893043"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b d0 8b c8 c1 ea 05 03 54 24 28 c1 e1 04 03 4c 24 2c 03 c7 33 d1 33 d0 2b f2}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AB_2147893043_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AB!MTB"
        threat_id = "2147893043"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {0f b6 14 01 30 14 06 48 83 c0 01 48 39 c3 77}  //weight: 5, accuracy: High
        $x_5_2 = {0f b6 14 01 83 f2 5a 41 88 14 04 48 83 c0 01 48 83 f8 0c 75}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AB_2147893043_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AB!MTB"
        threat_id = "2147893043"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b6 14 01 30 14 06 48 83 c0 01 48 39 c3 77}  //weight: 5, accuracy: High
        $x_5_2 = {0f b6 14 01 83 f2 [0-1] 88 54 05 ?? 48 83 c0 ?? 48 83 f8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_PSD_2147899275_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PSD!MTB"
        threat_id = "2147899275"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {4c 89 f0 48 89 81 b8 ?? ?? ?? 48 8b 44 24 30 48 89 81 a8 ?? ?? ?? 48 8d 44 24 38 48 89 81 b0 ?? ?? ?? b8 01 ?? ?? ?? eb 02 31 c0 48 89 4c 24 20 88 44 24 1f 48 8b 15 b8 ?? ?? ?? 48 89 14 24 48 8d 91 78 ?? ?? ?? 48 89 54 24 08 e8 83 e5 02 00 45 0f 57 ff}  //weight: 5, accuracy: Low
        $x_1_2 = "MapKeys" ascii //weight: 1
        $x_1_3 = "runtime.persistentalloc" ascii //weight: 1
        $x_1_4 = "CoreDump" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_CCFX_2147899887_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.CCFX!MTB"
        threat_id = "2147899887"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 8b 49 64 41 03 89 ?? ?? ?? ?? 41 8b 91 ?? ?? ?? ?? 81 f1 ?? ?? ?? ?? 0f af c1 81 c2 ?? ?? ?? ?? 41 89 41 0c 41 03 51 40 41 8b 81 ?? ?? ?? ?? 0f af c2 41 89 81 ?? ?? ?? ?? 49 81 fa}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AG_2147905336_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AG!MTB"
        threat_id = "2147905336"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b 4d f3 8b 45 db 81 c1 ?? ?? ?? ?? c1 e9 ?? 33 c8 89 4d db 8b 4d f3 8b 45 e7 81 e1 ?? ?? ?? ?? 2b c1 89 45 e7 8b 45 df 35 ?? ?? ?? ?? 89 45 df 8b 45 df 3d ?? ?? ?? ?? 75}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AG_2147905336_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AG!MTB"
        threat_id = "2147905336"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 33 c8 89 0d ?? ?? ?? ?? 41 8b c8 48 8b ?? ?? ?? ?? ?? ?? 83 c9 ?? 8b 84 ?? ?? ?? ?? ?? 41 8d 40 bf 83 f8 ?? 41 0f 43 c8 49 83 c2 ?? 88 0a 48 ff c2 66 41 83 3a 00 0f}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AG_2147905336_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AG!MTB"
        threat_id = "2147905336"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {48 8b 44 24 40 0f b7 00 85 c0 74 72 48 8b 44 24 40 0f b7 00 83 f8 2f 74 65 48 8b 44 24 40 0f b7 00 83 f8 3a 74 58 48 8d 84 24 ?? 0f 00 00 48 8b 8c 24 98 00 00 00 48 2b c8 48 8b c1 48 d1 f8 48 3d fa 00 00 00 7d 37 48 8b 84 24 98 00 00 00 48 8b 4c 24 40 0f b7 09 66 89 08 48 8b 84 24 98 00 00 00 48 83 c0 02 48 89 84 24 98 00 00 00 48 8b 44 24 40 48 83 c0 02 48 89 44 24 40 eb 82}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_NA_2147907875_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.NA!MTB"
        threat_id = "2147907875"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 89 84 24 98 00 00 00 48 8b 8c 24 e8 00 00 00 0f b6 0c 01 88 4c 24 2f 90 48 8b 84 24 b0 00 00 00}  //weight: 2, accuracy: High
        $x_2_2 = {48 8b 84 24 b0 00 00 00 48 8b 48 20 48 8b 49 18 48 8b 94 24 98 00 00 00 48 01 d1 0f b6 5c 24 2f 88 19 48 8d 4a 01 48 89 c8}  //weight: 2, accuracy: High
        $x_1_3 = "timeoutgocachehashgocachetesthttp2clienthttp2serverrandseednoparchive" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((2 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Vidar_NA_2147907875_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.NA!MTB"
        threat_id = "2147907875"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f b6 54 0c 2b 48 8b 9c 24 78 02 00 00 48 89 ce 48 83 e6 f8 48 89 cf 48 29 f7 48 c1 e7 03 48 89 ce 48 89 f9 48 d3 eb 31 da 88 94 34 ab 01 00 00 48 8d 4e 01}  //weight: 2, accuracy: High
        $x_2_2 = {48 89 cf 48 29 f7 48 c1 e7 03 48 89 ce 48 89 f9 48 d3 eb 31 da 88 94 34 ab 01 00 00 48 8d 4e 01}  //weight: 2, accuracy: High
        $x_2_3 = "secret plaintext data for encryption" ascii //weight: 2
        $x_2_4 = "pipelinecannot send after transport endpoint shutdown" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AVI_2147937730_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AVI!MTB"
        threat_id = "2147937730"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 ff c2 45 69 c0 ?? ?? ?? ?? 8b c8 c1 e9 18 33 c8 69 c9 ?? ?? ?? ?? 44 33 c1 48 3b d3}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AVI_2147937730_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AVI!MTB"
        threat_id = "2147937730"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8d 05 d5 b7 25 00 e8 ?? ?? ?? ?? 48 8b 8c 24 28 05 00 00 48 8b 15 b9 73 20 00 48 89 14 24 48 89 4c 24 08 e8 ?? ?? ?? ?? 45 0f 57 ff 4c 8b 35 78 b8 25 00 65 4d 8b 36 4d 8b 36 48 8b 4c 24 10 83 f9 ff 0f 84 14 02 00 00 48 8b 84 24 28 05 00 00 48 8b 0d ec 73 20 00 48 8b 94 24 40 05 00 00 48 89 0c 24 48 89 44 24 08 48 89 54 24 10}  //weight: 1, accuracy: Low
        $x_2_2 = {48 8b 84 24 28 05 00 00 48 8b 15 8c 72 20 00 48 89 14 24 48 89 44 24 08 48 89 4c 24 10 e8 ?? ?? ?? ?? 45 0f 57 ff 4c 8b 35 de b6 25 00 65 4d 8b 36 4d 8b 36 48 8b 84 24 48 05 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_SLAE_2147941890_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.SLAE!MTB"
        threat_id = "2147941890"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8b 05 ee 9b 03 00 8d 48 ff 0f af c8 f6 c1 01 b8 58 b2 7a ac 41 0f 44 c5 83 3d d9 9b 03 00 0a 41 0f 4c c5 3d 8d 96 34 06}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_BOZ_2147944027_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.BOZ!MTB"
        threat_id = "2147944027"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {01 c1 0f b6 c1 48 8b 4d b0 8a 04 01 48 63 4d ?? 48 8b 55 88 30 04 0a 44 8b 5d ?? 41 83 c3 01 b8 c1 04 f3 84 44 8b 4d a0 4c 8b 45 80 44 8b 75 ?? 44 8b 6d 94 8b 5d 98 3d 12 dd 65 dd 0f 8f}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ARA_2147952226_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ARA!MTB"
        threat_id = "2147952226"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f b6 34 03 31 ce 31 de 40 88 34 18 48 ff c3 48 39 da 7f ec}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ARA_2147952226_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ARA!MTB"
        threat_id = "2147952226"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {45 32 04 16 ?? 88 44 ?? ff 44 0f b6 04 ?? 48 89 ?? 48 09 ?? 48 c1 e8 20 75 a2}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ARA_2147952226_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ARA!MTB"
        threat_id = "2147952226"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {41 0f b6 08 ff c2 83 e1 0f 4a 0f be 84 11 e0 54 01 00 42 8a 8c 11 f0 54 01 00 4c 2b c0 41 8b 40 fc d3 e8 4c 89 47 08 89 47 18 41 0f b6 08 83 e1 0f}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ZPB_2147952660_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ZPB!MTB"
        threat_id = "2147952660"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "19"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = "https://t.me/l07tp" ascii //weight: 4
        $x_4_2 = "https://steamcommunity.com/profiles/76561199869630181" ascii //weight: 4
        $x_2_3 = {68 04 01 00 00 8d bd ?? ?? ?? ?? 57 6a 00 ff 15 ?? ?? ?? ?? 85 c0 74 07 57 ff 15 ?? ?? ?? ?? 83 bd ?? ?? ?? ?? 10 8d 85 ?? ?? ?? ?? 72 06 8b 85 ?? ?? ?? ?? 50 6a 00 68 03 00 1f 00 ff 15 ?? ?? ?? ?? 85 c0 74 08 50 ff d3 4e 75 b4}  //weight: 2, accuracy: Low
        $x_2_4 = "\\\\Monero\\\\wallet" ascii //weight: 2
        $x_2_5 = "\\\\Discord\\\\token" ascii //weight: 2
        $x_1_6 = "[Hardware]" ascii //weight: 1
        $x_1_7 = "Soft: FileZilla" ascii //weight: 1
        $x_1_8 = "Soft: WinSCP" ascii //weight: 1
        $x_1_9 = "Password:" ascii //weight: 1
        $x_1_10 = "MachineID:" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_LMO_2147953645_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.LMO!MTB"
        threat_id = "2147953645"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {5f a9 90 8c 99 9a 86 01 41 e9 f1 ab a3 5e}  //weight: 10, accuracy: High
        $x_5_2 = {0c 0f 57 c0 14 53 7e 08 37 89 0b}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AHB_2147954705_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AHB!MTB"
        threat_id = "2147954705"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 89 84 24 18 01 00 00 48 89 c6 48 83 e0 fc 48 89 f7 48 29 c6 48 83 fe ?? 7f}  //weight: 30, accuracy: Low
        $x_20_2 = {48 89 d6 48 f7 eb 48 8d 3c 13 48 c1 ff ?? 48 29 cf 48 8d 3c bf 48 29 fb 48 39 de 7c ab}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_YAF_2147954857_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.YAF!MTB"
        threat_id = "2147954857"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "222"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "https://telegram.me/" ascii //weight: 10
        $x_10_2 = "https://steamcommunity.com" ascii //weight: 10
        $x_10_3 = "*.address.txt" ascii //weight: 10
        $x_10_4 = "passwords.txt" ascii //weight: 10
        $x_10_5 = "Screenshot" ascii //weight: 10
        $x_10_6 = "*.keys" ascii //weight: 10
        $x_10_7 = "Wallets" ascii //weight: 10
        $x_10_8 = "chromium_plugins" ascii //weight: 10
        $x_10_9 = "key received successfully" ascii //weight: 10
        $x_10_10 = "Payload loaded" ascii //weight: 10
        $x_10_11 = "telegram_files" ascii //weight: 10
        $x_10_12 = "discord_files" ascii //weight: 10
        $x_10_13 = "\\Network\\Cookies" ascii //weight: 10
        $x_10_14 = "Crypto Reader" ascii //weight: 10
        $x_10_15 = "File Grabber" ascii //weight: 10
        $x_10_16 = "screenshot.jpg" ascii //weight: 10
        $x_10_17 = "formhistory.db" ascii //weight: 10
        $x_10_18 = "_cookies.db" ascii //weight: 10
        $x_10_19 = "passwords.db" ascii //weight: 10
        $x_10_20 = "webdata.db" ascii //weight: 10
        $x_10_21 = "Login Data" ascii //weight: 10
        $x_10_22 = "powershell -WindowStyle Hidden -Command" ascii //weight: 10
        $x_1_23 = {b8 26 2e de e4 ba 8f ea 3b be}  //weight: 1, accuracy: High
        $x_1_24 = {3d d2 34 20 5e 7f ?? 3d 27 db 49 39}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_KK_2147955082_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.KK!MTB"
        threat_id = "2147955082"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {54 21 06 00 eb 54 00 00 18 55 00 00 68 21 06 00}  //weight: 20, accuracy: High
        $x_10_2 = {21 57 00 00 90 21 06 00 21 57 00 00 33 57 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_KK_2147955082_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.KK!MTB"
        threat_id = "2147955082"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 8b 94 24 98 [0-12] b9 00 30 00 00 bf 40 00 00 00 31 f6 0f 57 c0 [0-10] e8 ?? ?? ?? 00 48 89 84 24}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_KK_2147955082_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.KK!MTB"
        threat_id = "2147955082"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b 84 24 90 00 00 00 48 83 c0 14 4c 8b 94 24 a8 00 00 00 44 8b 8c 24 8c 00 00 00 4c 89 c2 4d 89 d0 66 90}  //weight: 20, accuracy: High
        $x_10_2 = {48 8d 3c 03 4c 8d 04 33 45 0f b6 00 44 88 07 48 ff c3}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_KK_2147955082_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.KK!MTB"
        threat_id = "2147955082"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c7 45 e0 75 1d 4c a6 c7 45 e4 e3 54 bd c3 c7 45 e8 c6 f5 f2 72 c7 45 ec 73 99 e3 fb c7 45 f0 c1 ae 4c a6 c7 45 f4 db 9a b1 52 c7 45 f8 40 31 d3 9b}  //weight: 20, accuracy: High
        $x_10_2 = {8b 45 67 ff ca 35 66 03 4d b2 89 45 67 8b 45 67 69 c8 0b d7 8b 52 81 e9 95 be 76 3c 89 4d 67 85 d2 7f}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_KK_2147955082_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.KK!MTB"
        threat_id = "2147955082"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "45"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 8d 34 03 48 8b bc 24 98 00 00 00 48 01 df 0f b6 3f 40 88 3e 48 ff c3}  //weight: 20, accuracy: High
        $x_15_2 = {48 8b 54 24 ?? 44 0f b6 4c 24 47 49 89 d8 48 89 cb 48 89 c1 48 8b 84 24 90 00 00 00}  //weight: 15, accuracy: Low
        $x_10_3 = {49 8d 40 01 48 8b b4 24 30 01 00 00 48 8b 8c 24 38 02 00 00 48 89 f2 48 8b bc 24 40 02 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_KK_2147955082_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.KK!MTB"
        threat_id = "2147955082"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 8d 1c 02 48 8b b4 24 ?? 00 00 00 48 01 d6 0f b6 36 40 88 33 48 ff c2}  //weight: 20, accuracy: Low
        $x_10_2 = {8b 71 04 48 8b 7c 24 ?? 48 8d 1c 37 48 8b 84 24 ?? 00 00 00 48 8b 8c 24 ?? 00 00 00 48 8b 54 24}  //weight: 10, accuracy: Low
        $x_5_3 = "main.GetInstallDetailsPayload" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_KK_2147955082_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.KK!MTB"
        threat_id = "2147955082"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 f7 ea 48 d1 fa 48 89 de 48 c1 fb 3f 48 29 da 48 8d 3c 52 48 8d 14 7a 48 29 d6 48 8b 94 24 ?? ?? 00 00 48 89 d7 48 c1 ea 3f 48 01 fa 48 d1 fa 48 85 f6 bf 07 00 00 00 48 0f 44 f7 48 89 31 48 01 f2}  //weight: 20, accuracy: Low
        $x_10_2 = {48 17 83 e1 1f 48 83 f9 14 75 0a 48 8b 40 40 48 83 c4 08 5d c3 e8 16 ff ff ff 48 89 d8 48 83 c4 08 5d c3 48 89 44 24 08 e8 83 fc 05 00 48 8b 44}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_KK_2147955082_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.KK!MTB"
        threat_id = "2147955082"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {c7 44 24 30 da e1 cd 17 c7 44 24 34 65 c8 53 4b c7 44 24 38 33 8b 2a 63 c7 44 24 3c 2b 2b 83 06 c7 44 24 40 81 e0 a0 64 c7 44 24 44 cd 8b 1e 14 c7 44 24 48 48 45 64 4d c7 44 24 4c a3 30 83 0e c7 44 24 50 bd 01 e2 3c}  //weight: 20, accuracy: High
        $x_10_2 = {41 8d 4a 02 41 8b c5 f7 e9 8b c2 c1 e8 1f 03 d0 8d 04 52 2b c8 48 63 c1 44 8b 04 83 43 8b 04 93 69 c8 ?? ?? ?? ?? 44 33 c1 47 89 04 93 41 ff c2 41 83 fa 03}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_KK_2147955082_8
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.KK!MTB"
        threat_id = "2147955082"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {42 0f b6 4c 3c 50 89 ca c1 ea 04 0f b6 14 02 42 88 14 7e 83 e1 0f 0f b6 0c 01 42 88 4c 7e 01 42 0f b6 4c 3c 51 89 ca c1 ea 04 0f b6 14 02 42 88 54 7e 02 83 e1 0f 0f b6 0c 01 42 88 4c 7e 03 49 83 c7 02 4c 39 ff 75 b8}  //weight: 20, accuracy: High
        $x_5_2 = "a3b64f7ca1ef6588607eac4add97fd5dfbb9639175d4012038fc50984c035bcd" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_KK_2147955082_9
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.KK!MTB"
        threat_id = "2147955082"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 c7 84 24 88 0b 00 00 35 00 00 00 48 c7 84 24 90 0b 00 00 1d 00 00 00 48 c7 84 24 98 0b 00 00 29 00 00 00 48 c7 84 24 a0 0b 00 00 11 00 00 00 48 c7 84 24 a8 0b 00 00 17 00 00 00 48 c7 84 24 b0 0b 00 00 25 00 00 00 48 c7 84 24 b8 0b 00 00 2f 00 00 00 48 c7 84 24 c0 0b 00 00 0b 00 00 00 48 c7 84 24 c8 0b 00 00 0d 00 00 00 48 c7 84 24 d0 0b 00 00 13 00 00 00 48 c7 84 24 d8 0b 00 00 1f 00 00 00 48 c7 84 24 e0 0b 00 00 2b 00 00 00 48 c7 84 24 e8 0b 00 00 3b 00 00 00 48 c7 84 24 f0 0b 00 00 3d 00 00 00 48 c7 84 24 f8 0b 00 00 43 00 00 00}  //weight: 20, accuracy: High
        $x_10_2 = {49 89 f0 48 c1 ee 3f 4c 01 c6 48 d1 fe 49 89 f1 48 d1 e6 49 29 f0 4c 8d 57 01 49 83 f8 01 49 0f 44 fa 4c 89 ce}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_KK_2147955082_10
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.KK!MTB"
        threat_id = "2147955082"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {45 0f b6 44 30 02 41 83 c0 d0 45 0f b6 c0 4d 01 c8 44 0f b6 0c 18 45 31 c8 44 88 04 02 48 ff c0}  //weight: 20, accuracy: High
        $x_10_2 = {48 c7 84 24 80 ?? 00 00 8c 05 00 00 48 c7 84 24 88 ?? 00 00 34 08 00 00 48 c7 84 24 90 ?? 00 00 d6 06 00 00 48 c7 84 24 98 ?? 00 00 bc 07 00 00 48 c7 84 24 a0 ?? 00 00 06 09 00 00 48 c7 84 24 a8 ?? 00 00 88 04 00 00 48 c7 84 24 b0 ?? 00 00 50 0a 00 00 48 c7 84 24 b8 ?? 00 00 fa 05 00 00 48 c7 84 24 c0 ?? 00 00 4e 07 00 00 48 c7 84 24 c8 ?? 00 00 2a 08 00 00 48 c7 84 24 d0 ?? 00 00 d8 04 00 00 48 c7 84 24 d8 ?? 00 00 dc 0a 00 00 48 c7 84 24 e0 ?? 00 00 fc 03 00 00 48 c7 84 24 e8 ?? 00 00 92 09 00 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MK_2147955286_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MK!MTB"
        threat_id = "2147955286"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c7 45 fb 64 92 5e f9 c7 45 ff b6 b3 80 d2 c7 45 03 93 a2 75 83 c7 45 07 6f 1a 08 0b}  //weight: 20, accuracy: High
        $x_15_2 = {8b 45 6f 41 b8 08 00 00 00 33 45 03 33 45 e7 89 45 6f}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MK_2147955286_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MK!MTB"
        threat_id = "2147955286"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {35 d2 a7 4c 5c 8b c8 c1 e9 0b 81 e9 7f af d1 38 33 c8 8b c1 c1 e8 0e 2b c8}  //weight: 20, accuracy: High
        $x_15_2 = {48 c1 e2 20 41 bc 02 00 00 00 48 0b c2 ba 7e 8c a5 f6 33 c8 81 f1 a6 ff c1 13}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MK_2147955286_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MK!MTB"
        threat_id = "2147955286"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b 45 bb 41 8b c8 83 e1 07 41 ff c0 d3 e8 0f b6 c0 33 c2 69 d0 47 a0 8a be 41 83 f8 05}  //weight: 20, accuracy: High
        $x_15_2 = {c7 45 fb a0 57 8f 3f c7 45 ff d0 cd 45 5b c7 45 03 3d cd e7 30 c7 45 07 e8 99 3b 6f c7 45 0b 88 50 5a c0}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MK_2147955286_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MK!MTB"
        threat_id = "2147955286"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 74 74 70 41 64 64 52 65 71 75 65 73 74 48 65 61 64 65 72 73 41 00 14 10 06}  //weight: 20, accuracy: High
        $x_15_2 = {6e 90 00 00 78 a8 05 00 6e 90 00 00 1e 92 00 00 90 a8 05 00 1e 92 00 00 d8 95}  //weight: 15, accuracy: High
        $x_3_3 = {2b 99 00 00 11 9e 00 00 a8 a8 05 00 14 9e 00 00 3d a6}  //weight: 3, accuracy: High
        $x_2_4 = {92 b4 00 00 f6 b4 00 00 44 a9 05 00 f8 b4 00 00 e3 b5 00 00 50 a9 05 00}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MKA_2147955468_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MKA!MTB"
        threat_id = "2147955468"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b 45 7f 41 8b c9 83 e1 07 48 d3 e8 0f b6 c0 03 d0 81 fa 20 25 30 5b}  //weight: 20, accuracy: High
        $x_15_2 = {8b 45 b7 ff c0 d1 ea 89 45 b7 8b ca 48 8b 45 c7 22 c8 f6 c1 0f}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MKA_2147955468_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MKA!MTB"
        threat_id = "2147955468"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {d2 dc d0 cf a0 ca d1 d6 19 cb c6 91 15 bf 4f 01 e3 7c 81 e3 ff c4 fb b1 71 a4 47 8b a9 02}  //weight: 15, accuracy: High
        $x_10_2 = {2e 69 64 61 74 61 20 20 00 10 00 00 00 90 0d}  //weight: 10, accuracy: High
        $x_5_3 = {40 00 00 e0 2e 72 73 72 63 00 00 00 a8 03}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MKB_2147955469_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MKB!MTB"
        threat_id = "2147955469"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b 45 67 2b cb 0d b9 e9 00 00 89 45 67 8b 45 67 35 c2 cd 69 8a 2d 58 41 1b 12 89 45 67}  //weight: 20, accuracy: High
        $x_15_2 = {c7 45 f3 a8 0a 9c ce c7 45 f7 dc a8 7e df c7 45 fb 53 df 24 f7 c7 45 ff ca 0f c6 8d}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MKB_2147955469_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MKB!MTB"
        threat_id = "2147955469"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {66 0f 6e c8 f3 0f e6 c9 f3 0f e6 c0 f2 0f 58 c0 f2 0f 5c c8 f2 0f 59 ca f2 0f 11 4c 24 40 0f be 05 67 c4 02}  //weight: 15, accuracy: High
        $x_10_2 = {44 0f be f8 03 ce 41 8b ff 0f af fb 44 8d 04 bf 42 8d 04 41 41 f7 f1 41 3b c2}  //weight: 10, accuracy: High
        $x_5_3 = "Searching for encrypted_key" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_BM_2147955890_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.BM!MTB"
        threat_id = "2147955890"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 89 08 48 c7 40 10 10 00 00 00 48 8d 0d 83 d2 03 00 48 89 48 08 48 89 c3 b9 01 00 00 00 48 8d 05 1a 11 02 00 e8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_BM_2147955890_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.BM!MTB"
        threat_id = "2147955890"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {44 8b 4c 24 ?? 40 88 74 1c ?? 0f b6 44 3c ?? 8b 7c 24 ?? 01 f0 8b 74 24 ?? 0f b6 c0 0f b6 44 04 ?? 48 63 4c 24 ?? 48 8b 54 24 ?? 30 04 0a 8b 4c 24 ?? 83 c1 ?? b8 ?? ?? ?? ?? 3d}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ARR_2147956043_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ARR!MTB"
        threat_id = "2147956043"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {46 8a 1c 12 45 30 c3 46 88 1c 11 41 bb}  //weight: 15, accuracy: High
        $x_5_2 = {41 0f be 55 00 49 ff c5 85 d2 41 b8 ?? ?? ?? ?? 44 0f 44 c3 eb ?? 41 89 c8 41 c1 e0 ?? 01 d1 44 01 c1 41 b8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ARR_2147956043_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ARR!MTB"
        threat_id = "2147956043"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f be d0 8b ce 0f af cd 8d 04 49 03 d0}  //weight: 10, accuracy: High
        $x_7_2 = {8d 04 5a 41 03 c0 33 d2 f7 f1 44 8b c0 0f be 05}  //weight: 7, accuracy: High
        $x_3_3 = {0f 57 c0 6b c3 ?? 03 c6 41 03 c0 f7 f1 44 8b c0 0f be 05}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ARR_2147956043_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ARR!MTB"
        threat_id = "2147956043"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {0f b6 45 64 48 8d 52 ?? 40 0f b6 cf ff c7 0f af c8 02 4d 65 30 4a ff 3b fe 72}  //weight: 15, accuracy: Low
        $x_5_2 = "cmd.exe /c ping 127.0.0.1 -n 5 >nul & del /f /q \"" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ARR_2147956043_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ARR!MTB"
        threat_id = "2147956043"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_9_1 = {f2 0f 59 ca f2 0f 58 c8 f2 0f 10 05 ?? ?? ?? ?? f2 0f 59 c8 f2 0f 5e e9}  //weight: 9, accuracy: Low
        $x_11_2 = {44 0f 10 c3 f2 0f 5c dd f2 44 0f 58 c5 f2 41 0f 5e d8 44 0f 10 c3 f2 0f 59 db f2 41 0f 59 d8 44 0f 10 cb f2 41 0f 59 d8 f2 41 0f 59 d8 44 0f 10 d3 f2 41 0f 59 d8 f2 41 0f 59 d8 44 0f 10 db f2 41 0f 59 d8 f2 41 0f 59 d8}  //weight: 11, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ARR_2147956043_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ARR!MTB"
        threat_id = "2147956043"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f 57 c9 f2 48 0f 2a c9 f2 0f 59 c8 f2 0f 10 15 ?? ?? ?? ?? f2 0f 59 ca f2 0f 11 8c c4}  //weight: 5, accuracy: Low
        $x_10_2 = {48 8d 0c 89 0f 57 d2 f2 48 0f 2a d1 f2 0f 58 c2 48 ff c0 48 83 f8}  //weight: 10, accuracy: High
        $x_3_3 = "main.main.func4.main.func4.14.23.10" ascii //weight: 3
        $x_2_4 = "main.main.func1.main.func1.14.23.12" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AR_2147956123_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AR!MTB"
        threat_id = "2147956123"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {0b 02 0e 2c 00 40 09 00 00 1a}  //weight: 3, accuracy: High
        $x_2_2 = {50 0d 00 00 10 00 00 00 e0 04 00}  //weight: 2, accuracy: High
        $x_1_3 = {60 0d 00 00 04 00 00 00 f0 04 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AR_2147956123_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AR!MTB"
        threat_id = "2147956123"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {70 76 73 5a 4b 53 70 4d 67 41 30 00 6d 61 69 6e 2e 73 76 63 65 37 70 5a 38 00 6d 61 69 6e 2e 7a 39 61 76 49 74 6f 37 37 55 73}  //weight: 5, accuracy: High
        $x_5_2 = {4e 65 77 52 65 61 64 65 72 00 6d 61 69 6e 2e 6d 4d 79 56 37 51 64 6a 76 4e 72 6c 41 00 6d 61 69 6e 2e 69 32 49 66 73 48 42 57 00 6d 61 69 6e 2e 6b 44 6a 45 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ATR_2147956470_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ATR!MTB"
        threat_id = "2147956470"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8a 1c 32 44 30 c3 88 1c 31 8b 3d ?? ?? ?? ?? 8d 6f ?? 0f af ef}  //weight: 5, accuracy: Low
        $x_3_2 = {44 0f af f8 41 f6 c7 ?? b8 ?? ?? ?? ?? 41 0f 44 c6}  //weight: 3, accuracy: Low
        $x_2_3 = {48 8b 45 e8 48 8b 45 f0 8b 05 ?? ?? ?? ?? 8d 50 ?? 0f af d0 f6 c2}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_YNE_2147956500_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.YNE!MTB"
        threat_id = "2147956500"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {b9 46 46 77 ff b8 77 ef 45 56 81 f9 46 46 77 ff 74 12 81 f9 77 ef 45 56}  //weight: 10, accuracy: High
        $x_1_2 = {81 fa 9e 74 [0-4] 60 7f 14 81 fa f4 09 48 e3 74 [0-4] 81 fa bf e5 5b 2b 75}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_YNF_2147956530_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.YNF!MTB"
        threat_id = "2147956530"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_11_1 = {42 8a 04 38 4c 8b 7d d0 41 32 07 4c 8b 7d e0}  //weight: 11, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GMT_2147956637_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GMT!MTB"
        threat_id = "2147956637"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {66 0f 38 1d f0 66 0f 6d fb 41 88 0c 08 48 ff c1 66 0f 38 1d f0 66 0f 6d fb 48 83 f9 72 ?? ?? 48 31 c9 ?? 48 ff c2 66 0f 38 1d f0 66 0f 6d fb 48 81 fa}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GRX_2147956980_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GRX!MTB"
        threat_id = "2147956980"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {81 c3 25 3a d5 74 41 ff cb 41 81 eb 35 3e 63 67 45 29 de 41 81 eb a7 f8 f2 77 41 01 d3 41 81 c3 a7 f8 f2 77 41 56 81 34 24 13 d3 7d 47 58 35 13}  //weight: 5, accuracy: High
        $x_4_2 = {60 81 f9 0b 41 29 de 41 81 c6 60 81 f9 0b 41 b8 30 d8 de 3f 41 81 e8 2a 54 df e3 45 89 c5 41 c1 e5 05 41 c1 ed 08 41 f7 dd 41 81 ed 93 45 20 f0}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_SUPC_2147956994_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.SUPC!MTB"
        threat_id = "2147956994"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {20 20 20 00 20 20 20 20 00 70 0d 00 00 10 00 00 00 e4 04 00 00 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 e0 2e 72 73 72 63 00 00 00 a8 03 00 00 00 80 0d 00 00 04 00 00 00 f4 04 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 c0 2e 69 64 61 74 61 20 20}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_SPPX_2147957721_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.SPPX!MTB"
        threat_id = "2147957721"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {20 20 20 20 20 20 20 20 10 00 00 00 00 b0 01 00 00 02 00 00 00 da 00 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 c0 20 20 20 20 20 20 20 20 20 2c 00 00 00 c0 01 00 00 18 00 00 00 dc 00 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40 2e 62 73 73 00 00 00 00 e0 a3 00 00 00 f0 01}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_LPQ_2147957868_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.LPQ!MTB"
        threat_id = "2147957868"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {44 0f b6 c8 48 8d 52 01 43 0f b6 0c 11 41 8d 04 0b 44 0f b6 d8 43 0f b6 04 13 43 88 04 11 43 88 0c 13 43 0f b6 04 11 48 03 c8 0f b6 c1 42 0f b6 0c 10 30 4a ff 49 83 e8 01 75}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AMTB_2147958431_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar!AMTB"
        threat_id = "2147958431"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_3_1 = ".dKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKK" ascii //weight: 3
        $x_3_2 = ":+yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy:98" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AMTB_2147958431_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar!AMTB"
        threat_id = "2147958431"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "High"
    strings:
        $x_7_1 = "ttps://steamcommunity.com/profiles/765611986" ascii //weight: 7
        $x_7_2 = "ttps://t.me/gk6p2s" ascii //weight: 7
        $x_2_3 = "4f8a2b1c9d3e7f6a0b5c1d8e2f9a4b7c6d3e0f1a2b5c8d9e0f1a2b3c4d5e6f7a" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AMTB_2147958431_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar!AMTB"
        threat_id = "2147958431"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "41"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "ttps://steamcommunity.com/profiles/765611986" ascii //weight: 10
        $x_10_2 = "To remove the window, you must CRYPT FILE!" ascii //weight: 10
        $x_10_3 = "This is a VIRUS!!!! Do you want to run the file?" ascii //weight: 10
        $x_10_4 = "4f8a2b1c9d3e7f6a0b5c1d8e2f9a4b7c6d3e0f1a2b5c8d9e0f1a2b3c4d5e6f7a" ascii //weight: 10
        $x_1_5 = "ttps://telegram.me/" ascii //weight: 1
        $x_1_6 = "ttps://t.me/" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((4 of ($x_10_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Vidar_AMTB_2147958431_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar!AMTB"
        threat_id = "2147958431"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "41"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "ttps://steamcommunity.com/profiles/765611986" ascii //weight: 10
        $x_10_2 = "To remove the window, you must CRYPT FILE!" ascii //weight: 10
        $x_10_3 = "This is a VIRUS!!!! Do you want to run the file?" ascii //weight: 10
        $x_10_4 = "4f8a2b1c9d3e7f6a0b5c1d8e2f9a4b7c6d3e0f1a2b5c8d9e0f1a2b3c4d5e6f7a" ascii //weight: 10
        $x_1_5 = "ttps://116.202.186.230" ascii //weight: 1
        $x_1_6 = "ttps://45.91.168.240" ascii //weight: 1
        $x_1_7 = "ttps://89.167.18.40" ascii //weight: 1
        $x_1_8 = "ttps://65.109.30.141" ascii //weight: 1
        $x_1_9 = "ttps://pas.bikhoki.cc" ascii //weight: 1
        $x_1_10 = "ttps://65.109.35.163" ascii //weight: 1
        $x_1_11 = "ttps://172.236.206.42" ascii //weight: 1
        $x_1_12 = "ttps://217.60.98.234" ascii //weight: 1
        $x_1_13 = "ttps://172.237.117.11" ascii //weight: 1
        $x_1_14 = "ttps://188.245.231.9" ascii //weight: 1
        $x_1_15 = "ttp://45.140.13.203" ascii //weight: 1
        $x_1_16 = "ttps://89.167.23.148" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_10_*) and 11 of ($x_1_*))) or
            ((4 of ($x_10_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Vidar_AHC_2147958441_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AHC!MTB"
        threat_id = "2147958441"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {f2 0f 59 c1 f2 0f 10 94 c4 ?? ?? 00 00 f2 0f 10 ?? ?? ?? ?? ?? f2 0f 59 d3 f2 0f 58 d0 f2 0f 11 94 c4 ?? ?? 00 00 48 ff c0}  //weight: 30, accuracy: Low
        $x_20_2 = {f2 0f 10 84 c4 ?? ?? 00 00 48 89 c1 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 48 f7 e9 48 01 ca 48 d1 fa 48 8d 14 52 48 89 c8 48 29 d0}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GTD_2147958451_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GTD!MTB"
        threat_id = "2147958451"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "File Grabber Rules" ascii //weight: 1
        $x_1_2 = "Wallet Rules" ascii //weight: 1
        $x_1_3 = "Chromium Plugins" ascii //weight: 1
        $x_1_4 = "Loader Tasks" ascii //weight: 1
        $x_1_5 = "CreateRemoteThread" ascii //weight: 1
        $x_2_6 = {43 3a 5c 50 72 6f 67 72 61 6d 44 61 74 61 5c 00 a0 82 97 84 81 81 8c c2 d8 c3 dd}  //weight: 2, accuracy: High
        $x_2_7 = {44 48 46 4a 48 48 50 4b 4c 51 5c 0b 46 4a 48 25}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_XTP_2147958535_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.XTP!MTB"
        threat_id = "2147958535"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b6 f8 48 8d 52 01 0f b6 4c 3c 50 41 8d 04 08 44 0f b6 c0 42 0f b6 44 04 50 88 44 3c 50 42 88 4c 04 50 0f b6 44 3c ?? 03 c1 0f b6 c0 0f b6 4c 04 50 30 4a ff 49 83 e9 01 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_PA_2147958703_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PA!MTB"
        threat_id = "2147958703"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4d 2b d3 4a 8d 04 ?? 49 8b d1 48 2b d1 66 90 40 0f b6 cf 42 32 0c ?? 88 08 48 8d 40 ?? 48 83 ea ?? 75}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AHD_2147958814_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AHD!MTB"
        threat_id = "2147958814"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 89 c1 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 48 f7 e9 48 01 ca 48 d1 fa 48 8d 14 52 48 89 cb 48 29 d1 48 85 c9 75}  //weight: 30, accuracy: Low
        $x_20_2 = {48 be b8 1e 85 eb 51 b8 9e 3f 48 89 b4 24 ?? ?? ?? ?? 48 be 7b 14 ae 47 e1 7a 84 bf 48 89 b4 24 ?? ?? ?? ?? 48 be 7b 14 ae 47 e1 7a a4 3f}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ASVD_2147958995_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ASVD!MTB"
        threat_id = "2147958995"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {44 0f b7 40 24 48 8b 85 10 07 00 00 48 8b 50 18 48 8b 0d 48 a1 12 00 48 83 ec 40 45 31 ff 4c 89 7c 24 38 4c 89 7c 24 20 c7 44 24 30 00 00 00 00 c7 44 24 28 03 00 00 00 45 31 c9}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AVA_2147959014_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AVA!MTB"
        threat_id = "2147959014"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "bky7-KdahWdaal" ascii //weight: 5
        $x_4_2 = "WEmbTRDCXEH" ascii //weight: 4
        $x_3_3 = "6276!SSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSS" ascii //weight: 3
        $x_2_4 = "WgggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggTdubbitohs" ascii //weight: 2
        $x_1_5 = "QRccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccWallet Rules" ascii //weight: 1
        $x_6_6 = "bONE_B_RxNY]BHN" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AHE_2147959354_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AHE!MTB"
        threat_id = "2147959354"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 89 cb 48 c1 f9 ?? 48 c1 e1 ?? 48 89 de 48 29 cb 66 0f 1f 44 00 00 48 83 fb ?? 72}  //weight: 20, accuracy: Low
        $x_30_2 = {48 c7 84 24 30 01 00 00 91 00 00 00 48 c7 84 24 38 01 00 00 16 01 00 00 48 c7 84 24 40 01 00 00 88 01 00 00 48 c7 84 24 48 01 00 00 c3 01 00 00}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ABV_2147959494_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ABV!MTB"
        threat_id = "2147959494"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8d 47 01 0f b6 f8 48 8d 52 01 0f b6 4c 3c 50 42 8d 04 01 44 0f b6 c0 42 0f b6 44 04 50 88 44 3c 50 42 88 4c 04 50 0f b6 44 3c 50 03 c1 0f b6 c0 0f b6 4c 04 50 30 4a ff 49 83 e9}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ABV_2147959494_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ABV!MTB"
        threat_id = "2147959494"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {ff ca 0b d5 ff c2 48 63 ca 8a 44 0c ?? 88 44 1c ?? 44 88 54 0c ?? 0f b6 44 1c ?? 41 03 c2 0f b6 c0 8a 4c 04 ?? 41 30 08 49 ff c0 49 83 eb}  //weight: 5, accuracy: Low
        $x_4_2 = {44 30 ac 05 ?? ?? ?? ?? 49 03 c4 48 83 f8}  //weight: 4, accuracy: Low
        $x_1_3 = "pAJCGwV@GA\\JxVJ" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_B_2147959616_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.B!AMTB"
        threat_id = "2147959616"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "File Grabber Rules" ascii //weight: 1
        $x_1_2 = "Password" ascii //weight: 1
        $x_1_3 = "CheckRemoteDebuggerPresent" ascii //weight: 1
        $x_1_4 = "Browser List" ascii //weight: 1
        $x_1_5 = "Wallet Rules" ascii //weight: 1
        $x_1_6 = "DEADBEEF" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (5 of ($x*))
}

rule Trojan_Win64_Vidar_C_2147959618_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.C!AMTB"
        threat_id = "2147959618"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "screenshot.jpg" ascii //weight: 1
        $x_1_2 = "UseMasterPassword" ascii //weight: 1
        $x_1_3 = "files\\information.txt" ascii //weight: 1
        $x_1_4 = "passwords.txt" ascii //weight: 1
        $x_1_5 = "Downloads\\%s_%s.txt" ascii //weight: 1
        $x_1_6 = "Wallets" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (5 of ($x*))
}

rule Trojan_Win64_Vidar_RR_2147959846_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.RR!MTB"
        threat_id = "2147959846"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {31 c9 4d 89 f8 44 89 e8 c1 e8 08 44 31 e8 42 88 04 06 42 0f b6 04 06 44 31 e8 44 69 c8 93 01 00 01 69 c0 00 60 32 00 41 c1 e9 13 41 09 c1 0f 31 44 0f b6 e8 45 31 cd 45 8d 78 01 41 81 e7 ff 0f 00 00 83 3d}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_RR_2147959846_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.RR!MTB"
        threat_id = "2147959846"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {49 69 04 24 41 42 0f 00 49 f7 e6 48 c1 ea 12 48 ff c2 49 89 14 24 0f 31 48 c1 e2 20 48 09 c2 49 31 55 00 49 8b 45 00 48 c1 e0 07 49 8b 55 00 48 c1 ea 0b 48 31 c2 49 89 55 00 49 8b 04 24 49 01 45 00 49 8b 04 24 e9}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_B_2147960156_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.B!MTB"
        threat_id = "2147960156"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "RunPE: payload has no relocations and cannot load at 0x%llx" ascii //weight: 40
        $x_30_2 = "RunPE allocated %s payload at 0x%llx (preferred 0x%llx)" ascii //weight: 30
        $x_20_3 = "PNG payload converted to exe: %s" ascii //weight: 20
        $x_10_4 = "dDownloading payload %Iu/%Iu: %s" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MMV_2147960262_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MMV!MTB"
        threat_id = "2147960262"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {f7 e9 c1 fa 04 8b c2 c1 e8 1f 03 d0 0f be c2 6b d0 31 0f b6 c1 ff c1 2a c2 04 35 41 30 40 ff 83 f9 21 7c d3}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_NV_2147960324_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.NV!MTB"
        threat_id = "2147960324"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {45 0f 57 ff 4c 8b 35 8a c3 18 00 65 4d 8b 36 4d 8b 36 0f b6 44 24 1f 84 c0 74 12 48 8b 4c 24 20}  //weight: 2, accuracy: High
        $x_1_2 = {48 8b 0d a6 32 15 00 65 48 8b 09 48 8b 7c 24 08 48 8b 77 08 48 2b 34 24 48 89 39 48 89 f4 89 44 24 20 5d}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_NV_2147960324_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.NV!MTB"
        threat_id = "2147960324"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f b6 5c 04 40 0f b6 74 04 48 31 de 40 88 74 04 20 48 ff c0}  //weight: 2, accuracy: High
        $x_2_2 = {0f b6 54 04 38 0f b6 74 34 11 31 d6 40 88 74 04 18 48 89 d8}  //weight: 2, accuracy: High
        $x_1_3 = "listensocketuint16uint32uint64stringstructsysmontimersefenceselect" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_NV_2147960324_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.NV!MTB"
        threat_id = "2147960324"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f b6 14 08 48 8d 34 49 48 8d 34 71 31 f2 88 14 0c 48 ff c1 0f 1f 40 00 48 39 cb 7e 06 48 83 f9 20 7c dd}  //weight: 2, accuracy: High
        $x_2_2 = {0f b7 54 24 42 66 c1 c2 08 66 89 50 0b 48 8b 9c 24 d0 00 00 00 48 8d 53 0d 4c 8b 84 24 c8 00 00 00 48 39 d1 73 2f 4c 89 84 24 a0 00 00 00 48 89 5c 24 50 48 89 df}  //weight: 2, accuracy: High
        $x_1_3 = "persistentalloc" ascii //weight: 1
        $x_1_4 = "targetpc" ascii //weight: 1
        $x_1_5 = "payload" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 3 of ($x_1_*))) or
            ((2 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Vidar_NV_2147960324_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.NV!MTB"
        threat_id = "2147960324"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {31 c0 31 c9 31 db 48 8d b4 24 f8 55 00 00 bf 14 00 00 00 45 31 c0 0f 57 c9 45 31 c9 0f 57 d2 45 31 d2 45 31 db 41 bc 23 00 00 00 4c 8d ac 24 b8 17 00 00 45 31 ff}  //weight: 2, accuracy: High
        $x_1_2 = "Active resources Last bee reading permission denied" ascii //weight: 1
        $x_1_3 = "Amber Hive Observatory" ascii //weight: 1
        $x_1_4 = "CedarRiverStone" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MCP_2147960534_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MCP!MTB"
        threat_id = "2147960534"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "2r82oY1tiJF3jUXDyxjr/bk3OxgWGdcm" ascii //weight: 1
        $x_1_2 = "CaLbw_YHHoGzj-0N4yqp/-_nxTl8m5jH" ascii //weight: 1
        $x_1_3 = "PU2wxe2UsHy_ox8LUFsX/2NGqlOSK-Nk" ascii //weight: 1
        $x_1_4 = "CT-jrTLExirHaLvN5N3n/HRFFF80f3os" ascii //weight: 1
        $x_1_5 = "OGkV3l1fPP6pLeNK31G8/ohFi0RcSmpD" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Vidar_PS_2147960586_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PS!MTB"
        threat_id = "2147960586"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 04 24 48 89 44 24 08 33 d2 8b 04 24 f7 74 24 38 8b c2 8b c0 48 8b 4c 24 30 0f b6 04 01 48 8b 4c 24 20 48 8b 54 24 08 0f b6 0c 11 33 c8 8b c1 8b 0c 24 48 8b 54 24 20 88 04 0a eb b2}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_PS_2147960586_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PS!MTB"
        threat_id = "2147960586"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 8b 44 24 50 0f b6 0a 48 c1 e1 05 48 33 c8 8a 02 88 84 1d 00 08 00 00 49 03 dd 49 03 d5 48 89 4c 24 50 44 38 22 75}  //weight: 5, accuracy: High
        $x_3_2 = {48 8d 0d 48 35 20 00 48 8b 04 01 48 35 54 90 e0 33 48 89 84 24 08 01 00 00 48 8b 84 24 08 01 00 00 48 35 54 90 e0 33 48 89 84 24 10 01 00 00 48 8b 84 24 10 01 00 00 48 8b 94 24 c0 00 00 00 48 8b 8c 24 40 02 00 00 ff d0}  //weight: 3, accuracy: High
        $x_3_3 = {45 8d 74 24 0f 44 89 6c 24 28 48 8b d7 4c 89 6c 24 20 44 89 65 a4 c7 45 b0 0c 00 00 00 44 89 75 d0 ff 15 15 d9 0f 00}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_PL_2147960692_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PL!MTB"
        threat_id = "2147960692"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4c 8d 05 b5 f6 0b 00 ba 01 00 00 00 57 56 53 48 83 ec 68 ff 15 e3 37 0c 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_D_2147960758_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.D!AMTB"
        threat_id = "2147960758"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "DEADBEEF" ascii //weight: 2
        $x_1_2 = "Firefox Plugins" ascii //weight: 1
        $x_1_3 = "File Grabber Rules" ascii //weight: 1
        $x_1_4 = "Loader Tasks" ascii //weight: 1
        $x_1_5 = "\\Network\\Cookies" ascii //weight: 1
        $x_1_6 = "Browser List" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((5 of ($x_1_*))) or
            ((1 of ($x_2_*) and 3 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Vidar_GVC_2147961347_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GVC!MTB"
        threat_id = "2147961347"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8d 34 03 48 8b 7c 24 78 48 01 df 0f b6 3f 40 88 3e 48 ff c3 8b 71 54 48 39 f3 72 e3 48 89 44 24 50 48 8d 5c 24 78 48 89 c1 48 8b 44 24 70 e8 22 fb ff ff 48 8b 54 24 50 48 8b 74 24 48 48 39 f2 74 16}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ABVD_2147961736_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ABVD!MTB"
        threat_id = "2147961736"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {08 da 30 ca f6 d0 08 d0}  //weight: 2, accuracy: High
        $x_3_2 = {89 da 80 e2 ?? ?? ?? 08 d0 08 cb f6 d1 34 ?? 08 c8 89 c1}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GVE_2147961944_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GVE!MTB"
        threat_id = "2147961944"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f b6 44 3c 38 30 44 33 10 48 ff c3 48 81 fb 00 fc 06 00 72 a1}  //weight: 2, accuracy: High
        $x_1_2 = {48 8b fb 83 e7 0f 75 42}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GVF_2147961945_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GVF!MTB"
        threat_id = "2147961945"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 ff c2 49 63 ca 0f b6 44 0c 60 88 44 1c 60}  //weight: 1, accuracy: High
        $x_2_2 = {43 32 1c 2b 43 88 1c 23 49 ff c3 4d 3b df 0f 82 90 fc ff ff}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ABVZ_2147962013_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ABVZ!MTB"
        threat_id = "2147962013"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 33 c0 48 8b 4c 24 38 01 19 48 8b 4c 24 58 48 8b 54 24 40 48 8d 0c 0a 48 8d 0c 19 48 8d 04 01 48 8b 4c 24 38 31 01 48 83 c3 04 48 8b 44 24 38 48 83 c0 04 48 89 44 24 38 48 8b 44 24 50 48 3b d8}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MCQ_2147962557_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MCQ!MTB"
        threat_id = "2147962557"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "CMzVtYjM-ZcOq2j0_RHo/bDIeO-EmcAD2PZpOJI3T/Zst" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_CL_2147962602_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.CL!MTB"
        threat_id = "2147962602"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {44 8d 57 01 44 0f af d7 41 83 e2 01 83 fe ?? 7c}  //weight: 5, accuracy: Low
        $x_2_2 = "Loader Tasks" ascii //weight: 2
        $x_2_3 = "Grabber Rules" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AVD_2147962727_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AVD!MTB"
        threat_id = "2147962727"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 44 24 20 04 6a 88 44 24 3f 41 0f b6 c1 32 04 19 42 88 04 19 ff c1 0f b6 44 24 20 fe c0 88 44 24 20 41 3b ca}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AVD_2147962727_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AVD!MTB"
        threat_id = "2147962727"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {42 8a 04 0a 44 30 c0 42 88 04 09 42 8a 04 0a 44 30 c0 42 88 04 09 83 3d 7e da 0b 00 0a 7c b5}  //weight: 3, accuracy: High
        $x_2_2 = {41 8a 04 24 34 cb 88 05 bc 1b 08 00 41 8a 44 24 01 34 cb 88 05 b0 1b 08 00 c6 05 aa 1b 08 00 00 48 83 ec 20 ba 80}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GHM_2147962940_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GHM!MTB"
        threat_id = "2147962940"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {68 7a 69 61 14 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25 4e 5c 4f 47 31 03 03 03}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_PGAD_2147963088_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PGAD!MTB"
        threat_id = "2147963088"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "C:\\ProgramData\\" ascii //weight: 1
        $x_1_2 = "xN__BELX+++++++++++++++++++++++++++++++++++++++++x_UTITUus" ascii //weight: 1
        $x_1_3 = "wmprvjr@osjxvql" ascii //weight: 1
        $x_1_4 = "yrLKAJRVyV\\VQ@H" ascii //weight: 1
        $x_1_5 = "LjH_B]N{YDHNXX++++++++++++++++++++++++++++++++++++++++++++++uTSDVpREXGTaC" ascii //weight: 1
        $x_1_6 = "fzsabtgpix\\VGZFZSAib\\[QZBFiv@GGP[AcPGF\\Z[i" ascii //weight: 1
        $x_1_7 = "%DOWNLOADS%" ascii //weight: 1
        $x_1_8 = "%TEMP%" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_A_2147963092_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.A!MTB"
        threat_id = "2147963092"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {43 0f b7 04 42 69 c0 ?? ?? ?? ?? 48 03 c2 48 ?? ?? ?? ?? 00 00 00 43 8a 04 42 43 88 04 18 49 ff c0 48 ?? ?? ?? ?? 00 00 00 66 43 39 1c 42 75}  //weight: 30, accuracy: Low
        $x_20_2 = {33 c8 42 89 ?? 8d d0 42 8b ?? 8d d4 42 8b ?? 8d d4 c1 e0 ?? c1 e9 ?? 0b c8 42 89 ?? 8d d4 49 ff c1 49 83 f9 05 75}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MCR_2147963168_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MCR!MTB"
        threat_id = "2147963168"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {28 f0 53 00 2c f0 53 00 30 f0 53 00 20 e1 53 00 3c f0 53 00 00 00 61 2e 6f 75 74 2e 65 78 65 00 5f 63 67 6f 5f 64 75 6d 6d 79 5f 65 78 70 6f 72 74}  //weight: 1, accuracy: High
        $x_1_2 = {47 6f 20 62 75 69 6c 64 69 6e 66 3a 08 02 [0-21] 06 67 6f 31 2e 32 30 d6 01 30 77 af 0c 92 74 08 02 41 e1 c1 07 e6 d6 18 e6 70 61 74 68 09 63 6f 6d 6d 61 6e 64 2d 6c 69}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ABVW_2147963331_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ABVW!MTB"
        threat_id = "2147963331"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {44 33 e1 41 c1 cc ?? 41 03 c4 03 d8 44 33 d3 89 5c 24 ?? 41 c1 ca ?? 48 83 6d}  //weight: 5, accuracy: Low
        $x_5_2 = {41 0f b6 0c 01 30 08 48 8d 40 01 48 83 ea 01 75 ef}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_IMS_2147963510_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.IMS!MTB"
        threat_id = "2147963510"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {33 d2 48 8b c1 49 f7 f2 42 0f b6 04 1a 41 30 04 09 48 ff c1 49 3b c8 72 e7}  //weight: 5, accuracy: High
        $x_5_2 = {33 d2 48 8b c7 49 f7 f1 42 0f b6 04 12 30 04 0f 48 ff c7 49 3b f8 72 e8}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Vidar_PAHO_2147963517_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PAHO!MTB"
        threat_id = "2147963517"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8b 4d 70 ff ca 8b 44 24 30 81 c1 59 25 3f 7d c1 e9 06 33 c8 89 4c 24 30 8b 44 24 30 35 cd 4a 2c fc 89 44 24 30 85 d2}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_PAHO_2147963517_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PAHO!MTB"
        threat_id = "2147963517"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 8b 44 24 18 48 8b 8c 24 e8 00 00 00 48 6b d1 1d 48 89 c3 48 b8 51 39 bb 85 5f 8d 89 f4 48 89 d6 48 f7 ea 48 8d 04 16 48 c1 f8 06 48 89 f2 48 c1 fe 3f 48 29 f0 48 6b c0 43 48 29 c2 48 89 13 48 8d 41 01}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_BAA_2147963520_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.BAA!MTB"
        threat_id = "2147963520"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {4c 8b 95 58 02 00 00 47 8a 14 02 41 80 f2 ab 47 88 14 08 84 d2 0f 84 fc 00 00 00}  //weight: 2, accuracy: High
        $x_1_2 = "\\Network\\Cookies" ascii //weight: 1
        $x_1_3 = "_key.txtH" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GHF_2147963584_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GHF!MTB"
        threat_id = "2147963584"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {32 32 4d 69 4a ?? 51 67 71 6b 32 32 4d 69 4a ?? 51 67 71 6b 32 32 4d 69 4a ?? 51 67 71 6b 32 32 4d 69 4a ?? 51 67 71 6b 32 32 4d 69 4a ?? 51 67 71 6b 32 32 4d 69 4a ?? 51 67 71 6b}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ET_2147963954_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ET!MTB"
        threat_id = "2147963954"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 8b d6 45 8d 86 6a 03 00 00 c1 ea 03 48 8b cb 85 d2 74 1f 0f 1f 80 00 00 00 00 49 8b c0 48 33 01 48 8d 49 08 48 c1 c8 05 48 89 41 f8 48 83 ea 01 75 e8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_NK_2147964343_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.NK!MTB"
        threat_id = "2147964343"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8d 0c 40 48 c1 e1 04 48 8b 8c 0c 90 01 00 00 48 85 c9 74 e2 31 c9 e9 0e 02 00 00}  //weight: 2, accuracy: High
        $x_1_2 = {48 8d 0c 40 48 c1 e1 04 48 8b 94 0c 00 01 00 00 48 8b 8c 0c f8 00 00 00 66 90 48 83 fa 09 75 17}  //weight: 1, accuracy: High
        $x_1_3 = "ImpersonateSelf" ascii //weight: 1
        $x_1_4 = "remoteremote" ascii //weight: 1
        $x_1_5 = "Go build" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_SJ_2147964361_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.SJ!MTB"
        threat_id = "2147964361"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "main.Term" ascii //weight: 1
        $x_1_2 = "main.NodeID" ascii //weight: 1
        $x_1_3 = "main.LogEntry" ascii //weight: 1
        $x_1_4 = "main.LogIndex" ascii //weight: 1
        $x_1_5 = "main.Bitstream" ascii //weight: 1
        $x_1_6 = "main.Immediate" ascii //weight: 1
        $x_1_7 = "main.MotionVector" ascii //weight: 1
        $x_1_8 = "main.VoteRequest" ascii //weight: 1
        $x_1_9 = "main.VoteResponse" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_BAB_2147964419_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.BAB!MTB"
        threat_id = "2147964419"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "main._ctl_parser" ascii //weight: 1
        $x_1_2 = "main._nl_expand_alias" ascii //weight: 1
        $x_1_3 = "main._nl_msg_cat_cntr" ascii //weight: 1
        $x_1_4 = "main.libintl_set_relocation_prefix" ascii //weight: 1
        $x_1_5 = "main.bind_textdomain_codeset" ascii //weight: 1
        $x_1_6 = "main.libintl_bind_textdomain_codeset" ascii //weight: 1
        $x_1_7 = "main.ngettext" ascii //weight: 1
        $x_1_8 = "main.textdomain" ascii //weight: 1
        $x_1_9 = "main.bindtextdomain" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_YBE_2147964531_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.YBE!MTB"
        threat_id = "2147964531"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "WalletID" ascii //weight: 1
        $x_2_2 = {48 8b 94 24 60 03 00 00 48 01 c2 48 81 f2 aa 00 00 00 88 54 04 47 48 ff c0 48 83 f8 10}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_YBE_2147964531_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.YBE!MTB"
        threat_id = "2147964531"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {d0 45 0f b6 ?? 4d 01 ?? 46 0f b6 ?? ?? 45 31 ?? 44 88 ?? 02 48 ff c0 48 3d 00 6c 15 00 7d}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GZ_2147964665_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GZ!MTB"
        threat_id = "2147964665"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 8b c0 83 e0 1f 32 4c 04 20 48 8b 84 24 ?? ?? ?? ?? 41 32 c9 42 30 0c 07 46 0f b6 0c 07 41 ff c0 41 8b c9 48 33 c8 b8 26 d4 98 ea 48 33 c8 48 89 8c 24 ?? ?? ?? ?? 44 3b c6 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GZ_2147964665_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GZ!MTB"
        threat_id = "2147964665"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {ff c1 0f b6 c9 0f b6 ac 0c e0 01 00 00 40 00 ea 0f b6 f2 44 0f b6 b4 34 e0 01 00 00 44 88 b4 0c e0 01 00 00 40 88 ac 34 e0 01 00 00 40 02 ac 0c e0 01 00 00 44 0f b6 f5 42 0f b6 ac 34 e0 01 00 00 43 30 2c 1a 49 ff c3 49 83 fb 40 75 b2}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GX_2147964666_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GX!MTB"
        threat_id = "2147964666"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {45 00 e5 41 0f b6 c5 0f b6 44 05 d0 30 04 1e 48 ff c3}  //weight: 2, accuracy: High
        $x_1_2 = {48 8b 8d b8 21 00 00 48 ff c1 48 8b 85 88 21 00 00 48 39 c1 4c 8b ad c0 21 00 00 0f 84 71 01 00 00 48 89 ce 48 c1 e6 06 48 39 c1 0f 84 d2 03 00 00 48 89 8d b8 21 00 00 4c 01 ee 31 db eb 26}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GY_2147964667_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GY!MTB"
        threat_id = "2147964667"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {45 00 fc 41 0f b6 c4 0f b6 84 04 d0 01 00 00 43 30 44 35 00 49 ff c6 49 83 fe 40 0f 84 af fe ff ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GY_2147964667_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GY!MTB"
        threat_id = "2147964667"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b6 c8 69 d1 ?? 00 00 00 8b c8 83 e1 1f 32 54 0c 68 41 32 d1 30 14 07 44 0f b6 0c 07 ff c0 8b 54 24 38 41 03 d1 89 54 24 38 3b c6 7c}  //weight: 5, accuracy: Low
        $x_5_2 = {8b 51 14 48 8b 41 08 44 8a 04 02 8d 42 01 44 32 01 8b 51 24 89 41 14 48 8b 41 ?? 44 88 04 02 8a 41 01 ff 41 24 44 30 01 c0 c8 04 41 32 c0 88 41 01}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Vidar_NR_2147964861_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.NR!MTB"
        threat_id = "2147964861"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {49 f7 e8 48 8d 14 7a 48 c1 fa 06 4c 89 c7 49 c1 f8 3f 4c 29 c2 48 6b d2 64 48 29 d7 48 89 3c cb eb b2}  //weight: 2, accuracy: High
        $x_1_2 = {48 83 f9 08 7d ef 0f b6 3c 0e 4c 8d 41 01 44 31 c7 40 88 3c 08 eb de}  //weight: 1, accuracy: High
        $x_1_3 = "Go build" ascii //weight: 1
        $x_1_4 = "remoteremote" ascii //weight: 1
        $x_1_5 = "clearAllpSnapshot" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MKE_2147965027_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MKE!MTB"
        threat_id = "2147965027"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b c2 40 22 c7 f6 d8 1b c9 d1 ea ?? ?? ?? ?? ?? ?? 33 d1 44 2b cf}  //weight: 20, accuracy: Low
        $x_15_2 = {c7 45 b7 36 0f 92 62 c7 45 bb e8 a9 8e 42 c7 45 bf 6c a2 98 05 c7 45 c3 a2 d9 a2 b0}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MKE_2147965027_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MKE!MTB"
        threat_id = "2147965027"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8a 0c 03 80 ?? ?? 42 88 0c 30 48 ff c0 48 83 f8 0c}  //weight: 20, accuracy: Low
        $x_10_2 = {8a 4c 04 30 80 ?? ?? 88 0c 18 48 ff c0 48 83 f8 12}  //weight: 10, accuracy: Low
        $x_3_3 = "\\Network\\Cookies" ascii //weight: 3
        $x_2_4 = "%DRIVE_REMOVABLE%" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ABVM_2147965071_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ABVM!MTB"
        threat_id = "2147965071"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f af c6 83 e0 ?? ?? ?? 42 8a 04 0a 44 30 c0 42 88 04 09 8b 35 9c 26 0a 00 8b 05 9a 26 0a 00 83 f8 ?? ?? ?? 44 8d 5e 01 44 0f af de 41 83 e3 ?? ?? ?? 42 8a 04 0a 44 30 c0 42 88 04 09 ?? ?? 49 ff c1 4d 39 d1}  //weight: 5, accuracy: Low
        $x_5_2 = {8a 14 02 80 f2 ?? 88 14 08 48 ff c0 48 83 f8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ZZ_2147965143_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ZZ"
        threat_id = "2147965143"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "41"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {f1 d5 00 fa 4c 62 cc f4 0f 0b}  //weight: 1, accuracy: High
        $x_10_2 = {10 04 00 00 e9 0c 00 31 c0 41 80 [0-2] 31 0f 94 c0 89}  //weight: 10, accuracy: Low
        $x_10_3 = {14 04 00 00 e9 0c 00 31 c0 41 80 [0-2] 31 0f 94 c0 89}  //weight: 10, accuracy: Low
        $x_10_4 = {18 04 00 00 e9 0c 00 31 c0 41 80 [0-2] 31 0f 94 c0 89}  //weight: 10, accuracy: Low
        $x_10_5 = {20 04 00 00 e9 0c 00 31 c0 41 80 [0-2] 31 0f 94 c0 89}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AH_2147965153_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AH!MTB"
        threat_id = "2147965153"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {0f b6 34 03 29 ce f7 d6 40 88 34 18 48 ff c3 48 39 da 7f}  //weight: 30, accuracy: High
        $x_20_2 = {0f b6 5c 11 ff 0f b6 74 11 fe 01 f3 01 cb 88 1c 0a 48 ff c1 48 39 c8 7f}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AH_2147965153_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AH!MTB"
        threat_id = "2147965153"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {49 63 c0 48 69 c8 ?? ?? ?? ?? 41 8d 46 ?? 42 83 bc 11 ?? ?? ?? ?? ?? 44 0f 45 f0 41 8d 45 ?? 41 0f 45 c5 41 ff c0 44 8b e8 45 3b c1 7c}  //weight: 30, accuracy: Low
        $x_20_2 = {66 0f 62 d8 66 41 0f 6f c0 66 0f 62 d1 66 0f fe c6 66 0f 6c da 66 42 0f}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AH_2147965153_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AH!MTB"
        threat_id = "2147965153"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {48 8b 44 24 40 0f b7 00 85 c0 74 72 48 8b 44 24 40 0f b7 00 83 f8 2f 74 65 48 8b 44 24 40 0f b7 00 83 f8 3a 74 58 48 8d 84 24 ?? ?? 00 00 48 8b 8c 24 98 00 00 00 48 2b c8 48 8b c1 48 d1 f8 48 3d fa 00 00 00 7d 37 48 8b 84 24 98 00 00 00 48 8b 4c 24 40 0f b7 09 66 89 08 48 8b 84 24 98 00 00 00 48 83 c0 02 48 89 84 24 98 00 00 00 48 8b 44 24 40 48 83 c0 02 48 89 44 24 40 eb 82}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_LR_2147965173_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.LR!MTB"
        threat_id = "2147965173"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8a 0c 03 80 f1 e1 42 88 0c 30 48 ff c0 48 83 f8 0c}  //weight: 10, accuracy: High
        $x_20_2 = {41 8a 0c 07 80 f1 d5 48 8d ?? ?? ?? ?? ?? 88 0c 10 48 ff c0 48 83 f8 03}  //weight: 20, accuracy: Low
        $x_5_3 = "%s\\%s:send" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_LR_2147965173_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.LR!MTB"
        threat_id = "2147965173"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {41 8b d0 81 f2 c2 00 00 00 42 88 54 04 20 41 ff c0 41 83 f8 0f 7c ?? b8 ba 95 51 f7 ba 04 00 00 00 48 89 84 24 98 00 00 00 48 c7 84 24 d0 00 00 00 5b 71 dd 02}  //weight: 20, accuracy: Low
        $x_10_2 = {48 8b 84 24 d0 00 00 00 48 ff ca 48 8b ca 48 81 f1 b3 3b 3c 7a 48 2b c1 48 89 84 24 d0 00 00 00 48 8d 8a ba 45 21 3d 48 8b 84 24 d0 00 00 00 48 33 c8 48 89 8c 24 d0 00 00 00 48 85 d2}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_LR_2147965173_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.LR!MTB"
        threat_id = "2147965173"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "78"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Passwords/Chrome_Default.txt" ascii //weight: 1
        $x_2_2 = "Cookies/Chrome_Default.txt" ascii //weight: 2
        $x_3_3 = "_Default/Cookies-wal" ascii //weight: 3
        $x_4_4 = "\"app_bound_encrypted_key\":\"" ascii //weight: 4
        $x_5_5 = "[*] Shellcode candidates:" ascii //weight: 5
        $x_6_6 = "[4] Shellcode inject v20 key..." ascii //weight: 6
        $x_7_7 = "[4] Shellcode fallback..." ascii //weight: 7
        $x_8_8 = "INJECT" ascii //weight: 8
        $x_9_9 = "fingerprint.json" ascii //weight: 9
        $x_10_10 = "Screenshot/screenshot.bmp" ascii //weight: 10
        $x_11_11 = "diag_v20_flag.txt" ascii //weight: 11
        $x_12_12 = "\\go-steal-v2\\collect_diag.txt" ascii //weight: 12
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_SG_2147965387_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.SG!MTB"
        threat_id = "2147965387"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0f b6 bc 34 30 03 00 00 44 0f b6 84 34 70 01 00 00 41 31 f8 44 88 84 34 30 03 00 00 48 ff c6 48 83 fe 10 7c ?? e9 ?? ?? ?? ?? 44 0f b6 94 3c 10 02 00 00 48 c1 e2 04 4e 8d 1c 02 46 0f b6 1c 1f 45 31 d3 44 88 9c 3c 98 01 00 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_LRA_2147965468_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.LRA!MTB"
        threat_id = "2147965468"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 8a 0c 04 80 f1 db 88 0c 18 48 ff c0 48 83 f8 15}  //weight: 20, accuracy: High
        $x_10_2 = {8d 48 01 0f af c8 83 e1 01 83 fa 0a}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_KG_2147965702_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.KG!MTB"
        threat_id = "2147965702"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {49 8b 14 24 48 c1 ea ?? 48 31 c2 49 89 14 24 49 8b 07 49 01 04 24 49 8b 07 83 3d}  //weight: 1, accuracy: Low
        $x_1_2 = {44 0f af c2 41 83 e0 ?? 74 ?? 49 69 07 ?? ?? ?? ?? 49 f7 e6 48 c1 ea ?? 48 ff c2 49 89 17}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_SAH_2147965808_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.SAH!MTB"
        threat_id = "2147965808"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {49 89 d0 48 f7 ea 4c 01 c2 48 c1 fa 06 4d 89 c1 49 c1 f8 3f 4c 29 c2 48 6b d2 61 4d 89 c8 49 29 d1 41 31 f1 48 89 da 48 c1 e3 05 48 29 d3 44 31 cb 88 1c 11 48 89 d3 e9 59 ff ff ff}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GXH_2147966186_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GXH!MTB"
        threat_id = "2147966186"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {31 72 0f b6 44 24 20 48 83 c4 48 c3}  //weight: 5, accuracy: High
        $x_5_2 = {32 00 00 00 f2 d1 eb 01 b2 ?? ?? ?? ?? ea cd 74 03 ba ?? ?? ?? ?? 44 24 00 09 eb 01 9a ?? ?? ?? ?? fc}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_LRB_2147966548_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.LRB!MTB"
        threat_id = "2147966548"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {89 44 24 20 6b 44 24 20 07 89 44 24 24 8b 44 24 20 83 c0 2a 89 44 24 28 8b 44 24 24 8b 4c 24 28 33 c1 89 44 24 2c 8b 44 24 2c 89 44 24 30 48 83 c4 48}  //weight: 20, accuracy: High
        $x_10_2 = {48 63 44 24 04 48 8b 4c 24 10 0f be 04 01 85 c0 74 19 6b 04 24 1f 48 63 4c 24 04 48 8b 54 24 10 0f b6 0c 0a 03 c1 89 04 24}  //weight: 10, accuracy: High
        $x_5_3 = "C:\\tgbotsideloading\\sideload\\x64\\Ad" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_JTR_2147966635_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.JTR!MTB"
        threat_id = "2147966635"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {89 c3 83 e3 ?? 41 8a 1c 18 30 1c 01 bb ?? ?? ?? ?? eb ?? 81 fb ?? ?? ?? ?? 0f 84 ?? ?? ?? ?? 81 fb ?? ?? ?? ?? 75 ?? 8b 1d ?? ?? ?? ?? 8d 6b ?? 0f af eb 40 f6 c5 ?? bb}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_IOY_2147966637_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.IOY!MTB"
        threat_id = "2147966637"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {42 88 2c 30 49 ff c6 4c 89 74 24 ?? 4c 39 f6 74 ?? 4c 89 e9 49 8d 55 ?? 45 31 ed 48 83 fa ?? 41 0f 94 c5 48 83 f9 ?? 4c 0f 42 ea 42 0f b6 2c 33 42 32 2c 21 4c 3b 74 24 ?? 75 ?? 41 b8 ?? ?? ?? ?? 4c 89 f9 4c 89 f2 e8 ?? ?? ?? ?? 48 8b 44 24 ?? eb}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_VGY_2147966706_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.VGY!MTB"
        threat_id = "2147966706"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {ff c0 0f b6 d0 48 89 95 a0 06 00 00 02 8c 15 a0 05 00 00 44 0f b6 c1 4c 89 85 a8 06 00 00 4c 89 f9 4d 89 f1}  //weight: 2, accuracy: High
        $x_1_2 = {8a 94 0d a0 05 00 00 02 94 05 a0 05 00 00 0f b6 d2 8a 94 15 a0 05 00 00 30 14 3e 48 ff c7 eb 8b}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MCT_2147966861_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MCT!MTB"
        threat_id = "2147966861"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {43 3a 5c 50 72 6f 67 72 61 6d 44 61 74 61 5c 00 96 b4 a1 b2 b7 b7 ba f4 ee f5 eb db db db db db db db db db db db db}  //weight: 1, accuracy: High
        $x_1_2 = {d2 de d0 dc de de c6 dd da c7 ca 9d d0 dc de b3}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ZY_2147967012_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ZY"
        threat_id = "2147967012"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {f1 d5 00 fa 4c 62 cc f4 0f 0b}  //weight: 1, accuracy: High
        $x_10_2 = {4c 05 00 00 4c 8d ?? ac 05 00 00 ba 40 00 00 00 4c 89 ?? (49|4d) 89 ?? e8 ?? ?? ?? ?? 48 89 ?? e8 ?? ?? ?? ?? 4c 89 ?? e8 16 00 4c 8d}  //weight: 10, accuracy: Low
        $x_10_3 = {4c 05 00 00 ba 40 00 00 00 4d 89 ?? e8 ?? ?? ?? ?? 48 89 ?? e8 ?? ?? ?? ?? 48 8d ?? ac 05 00 00 e8 03 00 48 8d}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 1 of ($x_1_*))) or
            ((2 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Vidar_VGA_2147967213_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.VGA!MTB"
        threat_id = "2147967213"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "rRefgisrehdfgddfffffdhgjg211" ascii //weight: 1
        $x_1_2 = "LCase(\"WhfdPfeR\")" ascii //weight: 1
        $x_1_3 = "Len(\"phdffom\")" ascii //weight: 1
        $x_1_4 = "Len(\"pdfddddhfom\")" ascii //weight: 1
        $x_1_5 = "StrReverse(\"ecafho\")" ascii //weight: 1
        $x_1_6 = "invfisible" ascii //weight: 1
        $x_1_7 = "Trim(\"Fdffgond\")" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AAA_2147968026_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AAA!AMTB"
        threat_id = "2147968026"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {8b 44 24 04 ff c0 89 44 24 04 8b 44 24 28 39 44 24 04 73 23 8b 44 24 04 48 8b 4c 24 20 0f b6 04 01 8b 0c 24 33 c8 8b c1 89 04 24 69 04 24 93 01 00 01}  //weight: 4, accuracy: High
        $x_2_2 = "UPX2" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GN_2147968059_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GN!MTB"
        threat_id = "2147968059"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 bb 4b b0 38 9c f9 d5 1c 3f 48 89 9c 24 ?? ?? ?? ?? 48 bb 0a d7 a3 70 3d 0a b7 3f}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AIV_2147968154_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AIV!MTB"
        threat_id = "2147968154"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 8a 4c 05 00 80 f1 df 88 0c 38 48 ff c0 48 83 f8 0c 75 ec c6 05 97 3a 06 00 00 48 8d 15 84 3a 06 00 48 8b 0d 0d 2c 06 00 48 83 ec 20}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AIV_2147968154_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AIV!MTB"
        threat_id = "2147968154"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 89 c8 48 89 d1 31 ff e8 ?? ?? ?? ?? 84 c0 74 65 48 8d 05 a5 c6 03 00 48 8b 8c 24 40 05 00 00 48 8b 91 98 00 00 00 48 83 c2 f8 48 89 d6 ?? 48 89 1a ?? 48 89 b1 98 00 00 00 ?? 48 89 81 f8 00 00 00 48 8b 84 24 28 05 00 00 48 8b 15 4c 19 15 00 48 89 14 24 48 89 44 24 08}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AVDR_2147968509_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AVDR!MTB"
        threat_id = "2147968509"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8d 15 b9 df fe ff 41 b8 00 01 00 00 48 89 f1 e8 ?? ?? ?? ?? 48 8d 0d 84 40 09 00 48 8d 15 9d e0 fe ff 41 b8 00 01 00 00 e8 ?? ?? ?? ?? 48 8d 0d 6b 41 09 00 48 8d 15 84 e1 fe ff 41 b8 00 01 00 00 e8 ?? ?? ?? ?? 48 8d 0d 52 42 09 00 48 8d 15 6b e2 fe ff 41 b8 00 01 00 00 e8}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_DA_2147968538_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.DA!MTB"
        threat_id = "2147968538"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {45 8b 0c 24 41 c1 e1 10 44 8b 03 41 c1 e0 08 45 01 c1 45 09 d8 45 89 cf 41 c1 ef 12 41 83 e7 3f 45 8a 3c 07 46 88 3c 11 41 c1 e9 0c 41 83 e1 3f 45 8a 0c 01 46 88 4c 11 01 41 c1 e8 06 41 83 e0 3f 45 8a 04 00 46 88 44 11 02 46 88 6c 11 03 45 8b 3c 24 44 8b 03 49 83 c2 08}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_PAHY_2147968625_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PAHY!MTB"
        threat_id = "2147968625"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {33 c0 88 44 24 ?? 30 4c 04 ?? 48 03 c7 48 83 f8 ?? 73 ?? 8a 4c 24 ?? eb}  //weight: 3, accuracy: Low
        $x_2_2 = {33 c9 8a 44 24 ?? 30 44 0c ?? 48 03 cf 48 83 f9 ?? 72}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AHA_2147969073_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AHA!MTB"
        threat_id = "2147969073"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "65"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "main.MpClientUtilExportFunctions" ascii //weight: 30
        $x_20_2 = "main.MpConfigRegisterForNotifications" ascii //weight: 20
        $x_10_3 = "main.MpConfigUnregisterNotifications" ascii //weight: 10
        $x_5_4 = "C:\\Users\\Administrator\\Desktop\\FBox\\temp" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_SNG_2147969206_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.SNG!MTB"
        threat_id = "2147969206"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 89 94 24 88 17 01 00 48 c7 84 24 a8 17 01 00 43 00 00 00 48 c7 84 24 b0 17 01 00 43}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MKF_2147969273_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MKF!MTB"
        threat_id = "2147969273"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {c7 84 24 a0 01 00 00 4e e4 9d d1 8b 94 24 a0 01 00 00 8b 8c 24 a0 01 00 00 03 c9 c1 ea 1d 0b ca 89 8c 24 a0 01 00 00 8b 8c 24 a0 01 00 00 81 e9 38 11 63 2b 89 8c 24 a0 01}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MKF_2147969273_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MKF!MTB"
        threat_id = "2147969273"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b 55 d4 41 8b c8 83 e1 07 90 d3 ea 90 0f b6 ca 90 03 c1 90 3d 68 1b b9 e8}  //weight: 20, accuracy: High
        $x_15_2 = {8b 45 10 35 7c 43 ce 71 89 45 18 8b 4d 18 8b 45 10 33 c8 81 f1 7c 43 ce 71 89 4d 10}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ITZ_2147969924_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ITZ!MTB"
        threat_id = "2147969924"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 ff c3 32 04 0a 49 ff c0 88 02 48 ff c2 4c 3b c5 7c}  //weight: 5, accuracy: High
        $x_5_2 = {48 8b c1 83 e0 0f 42 8a 44 20 ?? 30 04 0f 48 ff c1 48 3b cb 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Vidar_NW_2147970854_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.NW!MTB"
        threat_id = "2147970854"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {c1 e9 08 81 f1 75 de 0e cd 03 c8}  //weight: 2, accuracy: High
        $x_1_2 = {35 60 36 c8 48 2d a2 7b 63 75}  //weight: 1, accuracy: High
        $x_1_3 = {41 0f b6 0a 48 c1 e1 04 48 33 c8 0f b6 02 48 89 8c 24 00 01 00 00 41 38 02 75 56 49 ff c2 48 ff c2 49 83 e8 01}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_NW_2147970854_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.NW!MTB"
        threat_id = "2147970854"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {48 8b 54 24 20 48 ff c2 48 89 10 48 8b 54 24 40 48 8b 5a 50 48 8d}  //weight: 3, accuracy: High
        $x_2_2 = {4c 8d 04 01 46 0f b6 0c 07 41 31 d9 45 88 0c 38 48 ff c7}  //weight: 2, accuracy: High
        $x_2_3 = {4c 8d 04 01 46 0f b6 0c 07 44 0f b6 ?? ?? ?? ?? 00 00 45 31 ca 45 88}  //weight: 2, accuracy: Low
        $x_1_4 = "writesecret_message" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_3_*) and 2 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Vidar_NB_2147970913_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.NB!MTB"
        threat_id = "2147970913"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8b b4 24 08 01 00 00 44 0f b6 84 1c b0 00 00 00 0f b6 34 1e 41 31 f0 44 88 44 1c 30}  //weight: 2, accuracy: High
        $x_2_2 = {0f b6 74 1c 30 01 f6 40 88 74 1c 30 48 ff c3}  //weight: 2, accuracy: High
        $x_1_3 = "listensocketuint16uint32uint64stringstructsysmontimersefenceselect" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_PGVI_2147971168_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PGVI!MTB"
        threat_id = "2147971168"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {46 8a 14 0a 45 30 c2 46 88 14 09 8b 35 fd 56 09 00 44 8b 1d f2 56 09 00 44 8d 56 01 44 0f af d6 41 83 e2 01 41 83 fb 0a 7c 12 45 85 d2 74 0d 46 8a 14 0a 45 30 c2 46 88 14 09 eb c4}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GKK_2147971178_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GKK!MTB"
        threat_id = "2147971178"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 8b c1 83 e0 0f 42 8a 44 38 10 30 04 0f 48 ff c1 48 3b cb 72}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_NC_2147971206_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.NC!MTB"
        threat_id = "2147971206"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f b6 14 08 48 8d 34 49 48 8d 34 71 31 f2 88 14 0c 48 ff c1}  //weight: 2, accuracy: High
        $x_2_2 = {0f b6 0c 04 01 c9 0f b6 54 04 01 c0 ea 07 09 d1 88 0c 04}  //weight: 2, accuracy: High
        $x_1_3 = "SUSPICIOUS_AMOUNTpermission" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_IXZ_2147971418_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.IXZ!MTB"
        threat_id = "2147971418"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {41 8b cb 49 8b c0 49 ff c0 83 e0 03 8a 84 05 00 01 00 00 41 30 01 49 ff c1 48 83 e9 01 75 e4}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GMS_2147971556_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GMS!MTB"
        threat_id = "2147971556"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {ff c0 89 44 24 ?? 8b 44 24 ?? 39 44 24 ?? ?? ?? 8b 44 24 ?? 8b 4c 24 ?? 03 c8 8b c1 8b c0 48 8b 8c 24 ?? ?? ?? ?? 0f b6 04 01 8b 4c 24 ?? 0f b6 4c 0c ?? 33 c1 8b 4c 24 ?? 8b 54 24 ?? 03 d1 8b ca 8b c9 48 8b 94 24 ?? ?? ?? ?? 88 04 0a}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MDD_2147971646_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MDD!MTB"
        threat_id = "2147971646"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Go build ID: \"QXkg-pedmt6vxNI0bxlT/" ascii //weight: 1
        $x_1_2 = "main.phrslwpfezapkcvootv" ascii //weight: 1
        $x_1_3 = "main.bszejitrunvwuvgfpq" ascii //weight: 1
        $x_1_4 = "K9xhcR1" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MDX_2147971647_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MDX!MTB"
        threat_id = "2147971647"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Go build ID: \"P0J_bAboMNv5tPWfvbE5/" ascii //weight: 1
        $x_1_2 = "main.ywspllh" ascii //weight: 1
        $x_1_3 = "Go buildinf:" ascii //weight: 1
        $x_1_4 = "main.xr9y3f1c" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_SPR_2147971709_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.SPR!MTB"
        threat_id = "2147971709"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {43 8b 0c 9c 4c 01 d1 e8 ?? ?? ?? ?? c7 44 24 2c ?? ?? ?? ?? 33 44 24 2c 41 39 c5}  //weight: 2, accuracy: Low
        $x_1_2 = {49 89 c2 41 89 c0 41 83 e2 0f 41 c1 e8 04 47 32 04 11 44 30 04 01 48 ff c0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_DGRS_2147971830_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.DGRS!MTB"
        threat_id = "2147971830"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 0f b6 0c 30 4d 89 c2 49 c1 fa 08 45 29 d1 44 88 0c 06 48 ff c0 48 39 c2 7f e5 31 c0 e9 2b 02 00 00}  //weight: 1, accuracy: High
        $x_1_2 = {44 0f b6 0c 30 45 31 c1 41 31 c1 44 88 0c 06 48 ff c0 66 0f 1f 44 00 00 48 39 c2 0f 8f cc fd ff ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_BIT_2147971898_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.BIT!MTB"
        threat_id = "2147971898"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {83 f6 3c 40 88 34 11 48 ff c2 48 39 d3 7e 0b 0f b6 34 10 77 eb}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_SA_2147971955_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.SA!MTB"
        threat_id = "2147971955"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 44 24 28 41 01 c5 45 69 ed 83 00 00 00 41 01 fd 45 69 ed 83 00 00 00 41 c1 ef 03 41 0f af c7 44 31 e0 44 31 d8 41 89 c3}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GMF_2147971992_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GMF!MTB"
        threat_id = "2147971992"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {f1 f8 ea f9 f1 84 b5 b5 b5 b5 b5 b5 b5 b5 b5}  //weight: 5, accuracy: High
        $x_5_2 = {33 dc d0 de d2 d0 d0 c8 d3 d4 c9}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AHF_2147972415_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AHF!MTB"
        threat_id = "2147972415"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8b 84 24 ?? ?? 00 00 48 8b 9c 24 ?? ?? 00 00 0f b6 34 03 48 8b 94 24 ?? ?? 00 00 31 d6 31 de 40 88 34 18 48 ff c3 48 8b 8c 24}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_NXD_2147972467_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.NXD!MTB"
        threat_id = "2147972467"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "f00ilzEXspc2F7KXzeiyl4oXspcyF7KX" ascii //weight: 2
        $x_2_2 = "kSfty3dljht1941vIcGr+dFheylzIX" ascii //weight: 2
        $x_2_3 = "LXHHHC41N13vIyFrKXMpeFljIVspcy" ascii //weight: 2
        $x_1_4 = "AppPolicyGetProcessTerminationMethod" ascii //weight: 1
        $x_1_5 = "SzToWzWithAlloc" ascii //weight: 1
        $x_1_6 = "WzToSzWithAlloc" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_NXF_2147972480_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.NXF!MTB"
        threat_id = "2147972480"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "f03KlzMXspc2F7KXMheylzIX" ascii //weight: 2
        $x_2_2 = "IXspcyF7KXSheylzwICJkyo7taE6" ascii //weight: 2
        $x_2_3 = "XMheylzIXspcyF7KXMheylzIXspcyF7KX" ascii //weight: 2
        $x_1_4 = "91k1PVvs7fm8ogoJO/vGE2QX7W8KouHQAORv" ascii //weight: 1
        $x_1_5 = "CmRealloc" ascii //weight: 1
        $x_1_6 = "IsDebuggerPresent" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_NXH_2147972574_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.NXH!MTB"
        threat_id = "2147972574"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "f00ilzEXspc2F7KXzeiyl4oXspcyF7KXcheylzIX" ascii //weight: 2
        $x_2_2 = "kSfty3dljht1941vIcGr+dFheylzIX" ascii //weight: 2
        $x_2_3 = "MpyxrjcoF4YyGD1xNxeyHDE" ascii //weight: 2
        $x_1_4 = "2mSk1blTeYcLU3mHRxzwHHbcvq523L7" ascii //weight: 1
        $x_1_5 = "AppPolicyGetProcessTerminationMethod" ascii //weight: 1
        $x_1_6 = "WzToSzWithAlloc" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GVVB_2147972635_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GVVB!MTB"
        threat_id = "2147972635"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {aa 0a 56 31 00 d8 ab 04 57 94 0f 02 c5 ac f9 80 e0 01 91 ad e9 c0 18 03 bb}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GVVC_2147972636_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GVVC!MTB"
        threat_id = "2147972636"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 55 fc 83 c2 04 89 55 fc 8b 45 fc 3b 45 0c 73 21 8b 4d 08 03 4d fc 89 4d f0 8b 55 f0 89 55 f8 8b 45 f8 8b 4d f4 8b 10 33 51 04 8b 45 f8 89 10 eb ce}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_NXL_2147972647_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.NXL!MTB"
        threat_id = "2147972647"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {41 0f ba f0 1f 44 33 c2 41 8b c8 80 e1 01 f6 d9 1b d2 41 d1 e8}  //weight: 2, accuracy: High
        $x_1_2 = "IsProcessorFeaturePresent" ascii //weight: 1
        $x_1_3 = "AppPolicyGetProcessTerminationMethod" ascii //weight: 1
        $x_2_4 = "heylzIXspcyF7KX" ascii //weight: 2
        $x_1_5 = "SzToWzWithAlloc" ascii //weight: 1
        $x_1_6 = "CmRealloc" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_PB_2147973498_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PB!MTB"
        threat_id = "2147973498"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 0f b6 0c 10 41 31 f1 4c 8d 14 80 45 31 ca 44 88 14 02 48 ff c0 49 39 c0 7f e5}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_PB_2147973498_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PB!MTB"
        threat_id = "2147973498"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0f b6 0c 24 48 8d 40 ?? 80 e9 ?? 88 8c 24 [0-4] 41 0f b6 c9 42 32 4c 18 ff 88 48 ff 0f b6 8c 24 [0-4] 80 f1 60 88 8c 24 [0-4] 48 83 ea ?? 75}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GLG_2147973610_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GLG!MTB"
        threat_id = "2147973610"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 b8 0b d7 a3 70 3d 0a d7 a3 ba e9 07 00 00 48 f7 ea 48 81 c2 e9 07 00 00 48 89 d3 48 c1 fa 06 48 6b f2 64}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_PGVH_2147973699_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PGVH!MTB"
        threat_id = "2147973699"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {0f b6 0b 48 c7 84 24 30 01 00 00 67 3d 98 36 48 8b 84 24 30 01 00 00 48 c1 e9 07 48 33 c1 48 89 84 24 30 01 00 00 48 8b 84 24 30 01 00 00 48 83 c3 01 75}  //weight: 5, accuracy: High
        $x_5_2 = {2e 72 64 61 74 61 00 00 34 63 00 00 00 e0 0f 00 00 64 00 00 00 ca 0f 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40 2e 64 61 74 61 00 00 00 b0 ba 11 00 00 50 10 00 00 12 00 00 00 2e 10 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 c0 2e 72 65 6c 6f 63}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AC_2147973708_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AC!MTB"
        threat_id = "2147973708"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {74 33 66 83 f9 3a 74 2d 4c 8d 8d ?? 03 00 00 49 8b c0 49 2b c1 48 83 e0 fe 48 3d f4 01 00 00 7d 14 48 83 c2 02 66 41 89 08 49 83 c0 02 0f b7 0a 66 85 c9 75 c7}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AD_2147973709_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AD!MTB"
        threat_id = "2147973709"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {66 83 fa 2f 74 34 66 83 fa 3a 74 2e 4c 8d 8d 50 03 00 00 49 8b c8 49 2b c9 48 83 e1 fe 48 81 f9 f4 01 00 00 7d 14 48 83 c0 02 66 41 89 10 49 83 c0 02 0f b7 10 66 85 d2 75 c6}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AD_2147973709_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AD!MTB"
        threat_id = "2147973709"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "gmp6IxWLQV4GmJD8nGANdw==" ascii //weight: 1
        $x_1_2 = "main.antiSandboxChecks" ascii //weight: 1
        $x_1_3 = "executeShellcode" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AE_2147973710_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AE!MTB"
        threat_id = "2147973710"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {66 3b ce 74 33 66 83 f9 3a 74 2d 4c 8d 8d ?? 03 00 00 49 8b c0 49 2b c1 48 83 e0 fe 48 3d f4 01 00 00 7d 14 66 41 89 08 49 83 c0 02 48 83 c2 02 0f b7 0a 66 85 c9 75 c8}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AE_2147973710_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AE!MTB"
        threat_id = "2147973710"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {33 c8 89 4c 24 3c 8b 4c 24 24 8b 44 24 34 c1 e9 ?? 33 c8 89 4c 24 34 8b 4c 24 34 8b 44 24 24 3b c8 76}  //weight: 30, accuracy: Low
        $x_20_2 = {8b 44 24 24 33 c8 89 4c 24 24 8b 44 24 30 c1 e8 ?? 69 c8 ?? ?? ?? ?? 8b 44 24 30 33 c8 89 4c 24 30 e9}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_LVD_2147973735_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.LVD!MTB"
        threat_id = "2147973735"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {32 d1 0f b7 cb 66 c1 e1 02 66 03 d9 88 55}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_LVD_2147973735_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.LVD!MTB"
        threat_id = "2147973735"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {32 d1 41 0f b6 c9 41 32 4c 03 ff 88 48 ff}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AAVD_2147973808_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AAVD!MTB"
        threat_id = "2147973808"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b6 ca ff c2 0f af c8 02 0d ?? ?? ?? ?? 30 4f ?? 3b d6 72}  //weight: 5, accuracy: Low
        $x_5_2 = {0f b6 0c 38 80 f1 ?? 0f b6 c9 66 89 8c 45 ?? ?? ?? ?? 48 ff c0 48 83 f8 0c 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AF_2147974109_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AF!MTB"
        threat_id = "2147974109"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {66 83 fa 2f 74 34 66 83 fa 3a 74 2e 4c 8d 8d ?? ?? 00 00 49 8b c8 49 2b c9 48 83 e1 fe 48 81 f9 f4 01 00 00 7d 14 48 83 c0 02 66 41 89 10 49 83 c0 02 0f b7 10 66 85 d2 75 c6}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AF_2147974109_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AF!MTB"
        threat_id = "2147974109"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 33 c8 48 ?? ?? ?? ?? 48 ?? ?? ?? ?? 48 ?? ?? ?? ?? 48 c1 e0 ?? 48 c1 e9 ?? 48 0b c8 48 ?? ?? ?? ?? 49 03 d5 48 83 fa ?? 75}  //weight: 30, accuracy: Low
        $x_20_2 = {8b 44 24 60 b9 ?? ?? ?? ?? 4a 8b 54 c5 c0 49 03 c8 48 33 c8 89 4c 24 60 c7 44 24 ?? ?? ?? ?? ?? eb}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GVVD_2147974128_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GVVD!MTB"
        threat_id = "2147974128"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 0f b6 08 45 8d 41 bf 41 80 f8 19 41 8d 49 20 0f b6 d1 45 8d 43 bf 8b 4d 67 41 0f 47 d1 44 0f b6 ca 41 8b d1 33 d1 41 8d 4b 20 89 55 67 41 80 f8 19 0f b6 d1 41 0f 47 d3 44 3a ca 75 34 48 ff c0 49 ff c2 38 18 75 af}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GVVE_2147974150_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GVVE!MTB"
        threat_id = "2147974150"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 83 fa 3f 73 29 48 8b 8d 50 02 00 00 42 0f b6 04 12 48 33 c8 42 0f b6 04 12 66 89 44 54 20 48 ff c2 48 89 8d 50 02 00 00 45 38 2c 12 75 d1}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GVVF_2147974172_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GVVF!MTB"
        threat_id = "2147974172"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "://mub.depansm188.top" ascii //weight: 1
        $x_1_2 = "\\AppData\\Local\\Temp" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GPKF_2147974205_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GPKF!MTB"
        threat_id = "2147974205"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {0f b6 c0 2b c8 41 8a 04 18 88 84 1d ?? ?? 00 00 49 03 dd 89 4c 24 ?? 41 8a 04 18 84 c0 75 d4}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AHG_2147974285_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AHG!MTB"
        threat_id = "2147974285"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "Decoded %d bytes (PE header: 0x%02x 0x%02x), launching..." ascii //weight: 30
        $x_20_2 = "Global\\LoaderInstance_" ascii //weight: 20
        $x_10_3 = "Starting loader update: %d b64 chars" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MX_2147974403_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MX!MTB"
        threat_id = "2147974403"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 c1 e0 02 48 01 d0 48 c1 e0 03 48 89 c2 48 8b 45 08 48 01 d0 8b 40 08 41 89 c2 0f b7 55 46 48 89 d0 48 c1 e0 02 48 01 d0 48 c1 e0 03 48 89 c2}  //weight: 1, accuracy: High
        $x_1_2 = {c7 45 c4 00 00 00 00 c7 85 68 1a 00 00 00 00 00 00 c7 85 64 1a 00 00 00 00 10 00 8b 85 64 1a 00 00 48 89 c1 e8 18 75 00 00 48 89 85 58 1a 00 00 48 83 bd 58 1a 00 00 00 75 43}  //weight: 1, accuracy: High
        $x_1_3 = "_Z10DownloadPEPKcPm" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GXT_2147974652_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GXT!MTB"
        threat_id = "2147974652"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Steel Hammer" ascii //weight: 3
        $x_3_2 = "Cotton Jacket" ascii //weight: 3
        $x_2_3 = "LRZNQOGG-1001" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Vidar_MMX_2147974663_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MMX!MTB"
        threat_id = "2147974663"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 89 c7 48 b8 39 52 34 c4 1f b7 2e ef 41 89 d0 48 f7 ef 48 01 fa 48 c1 fa 07 48 69 d2 89 00 00 00 49 89 f9 48 29 d7 48 8d 57 bc}  //weight: 1, accuracy: High
        $x_1_2 = {48 8d 44 24 38 31 db b9 18 00 00 00 bf 66 00 00 00 be 04 00 00 00 41 b8 40 00 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_PMX_2147974664_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PMX!MTB"
        threat_id = "2147974664"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 89 08 4d 8d 40 04 8b 0a 8b 02 48 8d 52 04 c1 e0 0e c1 e9 19 0b c1 41 89 00 49 83 e9 01}  //weight: 1, accuracy: High
        $x_1_2 = {48 89 85 48 0a 00 00 4c 8d 4b f0 48 8b 85 48 0a 00 00 48 33 c8 48 c7 44 24 28 00 00 00 00 48 89 8d 48 0a 00 00 4d 3b e8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AB_2147975120_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AB!AMTB"
        threat_id = "2147975120"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "rundll32.exe \"%s\",LaunchApplication" ascii //weight: 1
        $x_1_2 = "rundll32.exe \"%s\",InitializeService" ascii //weight: 1
        $x_1_3 = "rundll32.exe \"%s\",ServiceRoutine" ascii //weight: 1
        $x_1_4 = {47 00 6c 00 6f 00 62 00 61 00 6c 00 5c 00 [0-10] 5f 00 6d 00 74 00 78 00}  //weight: 1, accuracy: Low
        $x_1_5 = {47 6c 6f 62 61 6c 5c [0-10] 5f 6d 74 78}  //weight: 1, accuracy: Low
        $x_1_6 = "report_system_76.props" ascii //weight: 1
        $x_1_7 = "stream_996.config" ascii //weight: 1
        $x_1_8 = "directory_771.yaml.tmp" ascii //weight: 1
        $x_1_9 = "Reaper2Heartbeat" ascii //weight: 1
        $x_1_10 = "manifest_alt_77.ledger" ascii //weight: 1
        $x_1_11 = "CipherAllocator" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (4 of ($x*))
}

rule Trojan_Win64_Vidar_ABHS_2147975192_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ABHS!MTB"
        threat_id = "2147975192"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "C2 unavailable, attempt" ascii //weight: 2
        $x_2_2 = "Sandbox Check" ascii //weight: 2
        $x_5_3 = "https://t.me/x0xprs" ascii //weight: 5
        $x_2_4 = "AV: Kaspersky" ascii //weight: 2
        $x_2_5 = "Dead drop" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MKG_2147975269_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MKG!MTB"
        threat_id = "2147975269"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {c7 45 10 70 60 f0 c0 c7 45 c0 b1 61 3e 64 c7 45 20 0f 82 c9 6f c7 45 cc 9e 39 98 69}  //weight: 20, accuracy: High
        $x_15_2 = {8b 45 c8 d1 e8 69 c8 ?? ?? ?? ?? 8b 45 c4 33 c1 89 45 c4 8b 45 cc c1 e8 04 69 c8 ?? ?? ?? ?? 8b 45 cc 33 c1}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GPKC_2147975349_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GPKC!MTB"
        threat_id = "2147975349"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 f7 ea 48 01 fa 48 c1 fa ?? 49 89 f9 48 c1 ff ?? 48 29 fa 48 6b d2 ?? 4d 89 ca 49 29 d1 45 31 c1 48 89 da 48 c1 e3 ?? 48 29 d3 44 31 cb 88 1c 16 48 89 d3 0f 1f 00 e9 53}  //weight: 10, accuracy: Low
        $x_8_2 = "runtime.slicebytetostring" ascii //weight: 8
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GVX_2147975749_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GVX!MTB"
        threat_id = "2147975749"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {3b c7 73 19 44 8b c0 48 8b 16 41 8d 0c 01 ff c0 4d 8d 40 01 42 30 4c 02 ff 3b c7 72 ea}  //weight: 1, accuracy: High
        $x_1_2 = {0f b6 45 77 30 44 0d ef 48 ff c1 48 83 f9 20 7c ef}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AHH_2147975870_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AHH!MTB"
        threat_id = "2147975870"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {4d 63 c2 41 83 c2 ?? 43 0f b6 4c 03 ?? 43 0f b6 54 03 ?? c1 e2 ?? 0b d1 43 0f b6 4c 03 ?? c1 e2 ?? 0b d1 43 0f b6 0c 03 c1 e2 ?? 0b d1 69 ca}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AHH_2147975870_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AHH!MTB"
        threat_id = "2147975870"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 89 d3 48 f7 ea 48 01 da 48 c1 fa ?? 48 8d 14 92 48 89 d8 48 29 d3 88 19 48 ff c0}  //weight: 20, accuracy: Low
        $x_30_2 = {48 89 d3 48 f7 ea 48 01 da 48 d1 fa 48 8d 14 52 48 29 d3 48 8b 94 24 70 02 00 00 48 8d 14 13 48 8d 52}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AHI_2147975996_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AHI!MTB"
        threat_id = "2147975996"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8b 94 24 e0 03 00 00 48 89 d6 48 c1 fa ?? 48 c1 ea ?? 48 01 f2 48 c1 fa ?? 4c 8b 84 24 b0 03 00 00 4a 01 94 c4 68 0e 00 00 48 8d 14 76 4a 01 94 c4 a8 0e 00 00 48 8b 94 24 08 03 00 00 49 89 d1 48 c1 ea}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_DMX_2147976054_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.DMX!MTB"
        threat_id = "2147976054"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 0f b6 04 08 41 31 d0 4c 8d 0c 80 45 31 c1 44 88 0c 01 48 ff c0 48 39 c6 7f e5}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_DMX_2147976054_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.DMX!MTB"
        threat_id = "2147976054"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c6 44 24 46 01 66 c7 44 24 47 01 01 c7 44 24 4a 01 01 01 01 48 8d bc 24 88 1e 00 00 66 0f 1f 84 00 00 00 00 00 0f 1f 80 00 00 00 00 48 89 6c 24 f0 48 8d 6c 24 f0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GVBC_2147976218_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GVBC!MTB"
        threat_id = "2147976218"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "withdrawf" ascii //weight: 1
        $x_1_2 = "transferL" ascii //weight: 1
        $x_1_3 = ":depo" ascii //weight: 1
        $x_1_4 = "Encrypted Text:" ascii //weight: 1
        $x_1_5 = "Decrypted Text:" ascii //weight: 1
        $x_1_6 = "*** BANKING LEDGER SYSTEM v2.1 ***" ascii //weight: 1
        $x_1_7 = "Active Accounts:  earned" ascii //weight: 1
        $x_1_8 = "Processing Statistics:" ascii //weight: 1
        $x_1_9 = "main.hlte" ascii //weight: 1
        $x_1_10 = "main.dohfle" ascii //weight: 1
        $x_1_11 = "main.kxurfwizbfbdo" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_PLA_2147976330_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PLA!MTB"
        threat_id = "2147976330"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {49 89 d0 48 f7 ea 4c 01 c2 48 c1 fa 06 4d 89 c1 49 c1 f8 3f 4c 29 c2 48 6b d2 61 4d 89 c8 49 29 d1 41 31 f1 48 89 da 48 c1 e3 05 48 29 d3 44 31 cb 88 1c 11 e9 59 ff ff ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_PAA_2147976570_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PAA!MTB"
        threat_id = "2147976570"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "collectChromium: killing browser to unlock DBs" ascii //weight: 1
        $x_1_2 = "\\sessionstore-backups\\recovery.jsonlz4" ascii //weight: 1
        $x_1_3 = "\\Exodus\\exodus.wallet" ascii //weight: 1
        $x_1_4 = "System info: processes OK" ascii //weight: 1
        $x_1_5 = "stealToken: reverted" ascii //weight: 1
        $x_1_6 = "Crypto/SeedPhrases.txt" ascii //weight: 1
        $x_1_7 = "sbiedll.dll" ascii //weight: 1
        $x_1_8 = "api_log.dll" ascii //weight: 1
        $x_1_9 = "/sendMessage?chat_id=" ascii //weight: 1
        $x_1_10 = "Content-Type: application/octet-stream" ascii //weight: 1
        $x_1_11 = "EDR: CrowdStrike/SentinelOne detected " ascii //weight: 1
        $x_1_12 = "syncDataExport: starting Winsock..." ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (10 of ($x*))
}

rule Trojan_Win64_Vidar_CN_2147976905_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.CN!MTB"
        threat_id = "2147976905"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 34 03 31 ce 4c 8d 04 9b 44 31 c6 40 88 34 18 48 ff c3 48 39 da 7f e7}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_CN_2147976905_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.CN!MTB"
        threat_id = "2147976905"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0f b6 7c 1f 02 ?? ?? ?? 40 0f b6 ff 4c 01 c7 44 0f b6 04 0e 44 31 c7 40 88 3c 30 48 ff c6 48 81 fe ?? ?? ?? ?? 7d}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_KKB_2147976954_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.KKB!MTB"
        threat_id = "2147976954"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 c7 84 24 78 03 00 00 07 00 00 00 48 c7 84 24 80 03 00 00 04 00 00 00 48 c7 84 24 88 03 00 00 03 00 00 00 48 c7 84 24 90 03 00 00 02 00 00 00 48 c7 84 24 98 03 00 00 05 00 00 00 48 c7 84 24 a0 03 00 00 08 00 00 00 48 c7 84 24 a8 03 00 00 03 00 00 00 48 c7 84 24 40 03 00 00 05 00 00 00 48 c7 84 24 48 03 00 00 0a 00 00 00 48 c7 84 24 50 03 00 00 0f 00 00 00 48 c7 84 24 58 03 00 00 08 00 00 00 48 c7 84 24 60 03 00 00 04 00 00 00 48 c7 84 24 68 03 00 00 0c 00 00 00 48 c7 84 24 70 03 00 00 07 00 00 00 48 c7 84 24 08 03 00 00 16 00 00 00 48 c7 84 24 10 03 00 00 0f 00 00 00 48 c7 84 24 18 03 00 00 0d 00 00 00 48 c7 84 24 20 03 00 00 08 00 00 00 48 c7 84 24 28 03 00 00 11 00 00 00 48 c7 84 24 30 03 00 00 1c 00 00 00 48 c7 84 24 38 03 00 00 0c 00 00 00}  //weight: 20, accuracy: High
        $x_10_2 = {4c 8b 84 24 50 06 00 00 49 83 c0 10 4c 8b 8c 24 28 02 00 00 49 ff c1 89 de 48 89 c7 4c 89 c8 48 89 cb 48 89 d1 4c 89 c2}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GB_2147976955_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GB!MTB"
        threat_id = "2147976955"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f b6 0a 4c 89 44 24 ?? 48 8b 44 24 ?? 48 c1 e9 07 48 33 c8 0f b6 02 41 38 01 48 89 4c 24 ?? 48 8b 44 24 ?? ?? ?? 48 ff c2 49 ff c1 80 3a 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ES_2147976973_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ES!MTB"
        threat_id = "2147976973"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 0f b6 04 03 41 31 c8 4c 8d 0c 9b 45 31 c1 44 88 0c 18 48 ff c3 0f 1f 40 00 48 39 da 7f e1}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ES_2147976973_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ES!MTB"
        threat_id = "2147976973"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0f b6 34 03 48 89 c7 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 49 89 d0 48 f7 e9 48 01 ca 48 c1 fa ?? 49 89 c9 48 c1 f9 ?? 48 29 ca 48 6b d2 ?? 4d 89 ca 49 29 d1 41 31 f1 48 89 da 48 c1 e3 ?? 48 29 d3 44 31 cb 88 1c 17}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_NX_2147977046_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.NX!MTB"
        threat_id = "2147977046"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "https://dev.epicgames.com/community/api/user_profiles/profile.json?hash_id=roAjr" ascii //weight: 2
        $x_1_2 = "https://telegram.me/s11yme" ascii //weight: 1
        $x_1_3 = "C:\\Program Files\\Mozilla Firefox" ascii //weight: 1
        $x_1_4 = "Google\\Chrome\\User Data" ascii //weight: 1
        $x_1_5 = "Microsoft\\Edge\\User Data" ascii //weight: 1
        $x_1_6 = "[reg_vals] FAIL" ascii //weight: 1
        $x_1_7 = "SystemManufacturer = QEMU" ascii //weight: 1
        $x_1_8 = "[smbios] FAIL" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ND_2147977138_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ND!MTB"
        threat_id = "2147977138"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 f7 ef 48 01 fa 48 c1 fa 06 4c 29 ca 48 6b d2 61 49 89 f9 48 29 d7 31 f7 48 89 ca 48 c1 e1 05 48 29 d1 31 f9 41 88 0c 10 48 89 d1}  //weight: 2, accuracy: High
        $x_2_2 = {0f b6 34 01 31 d6 31 ce 40 88 34 08 48 ff c1}  //weight: 2, accuracy: High
        $x_1_3 = "VirtualAllocinvalid slothost is downill" ascii //weight: 1
        $x_1_4 = "TERMbindsync" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MV_2147977265_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MV!MTB"
        threat_id = "2147977265"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {0f b6 44 24 58 32 47 01 88 44 24 59 0f b6 4c 24 58 0f b6 44 24 59 80 f1 31 3a c1 74}  //weight: 5, accuracy: High
        $x_4_2 = {0f b7 84 24 38 01 00 00 66 42 33 04 5b 49 ff c3 66 89 84 24 38 01 00 00 66 42 83 3c 5b 00 75}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AA_2147977272_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AA!MTB"
        threat_id = "2147977272"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 8b 44 24 28 0f b6 0a 48 33 c8 48 89 4c 24 28 8a 0a 48 ff c2 43 88 0c 08 49 ff c0 80 3a}  //weight: 10, accuracy: High
        $x_6_2 = {8b 4d 38 ff ca 8b 45 30 81 e9 ?? ?? ?? ?? c1 e9 09 33 c8 89 4d 30 8b 4d e8 8b 45 20 81 f1}  //weight: 6, accuracy: Low
        $x_4_3 = {33 c8 89 4d 28 8b 4d e8 8b 45 38 81 f1 ?? ?? ?? ?? 03 c8 89 4d 38 8b 4d e0 8b 45 e0 c1 e9 1d c1 e0 ?? 0b c8 81 f1}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AI_2147977529_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AI!MTB"
        threat_id = "2147977529"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {33 c8 89 4d 67 8b 45 6f 69 c8 ?? ?? ?? ?? 8b 45 67 c1 e8 ?? 33 c8 89 4d 6f 8b 4d 6f 8b 45 67 33 c8 69 c1 ?? ?? ?? ?? 8b 4d 77 2b c8 89 4d 77 8b 4d 6f 8b 45 67 33 c8}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ERK_2147977926_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ERK!MTB"
        threat_id = "2147977926"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {46 0f b6 1c 07 45 31 cb 4c 8d 24 bf 45 31 e3 45 88 1c 38 48 ff c7 0f 1f 40 00 49 39 fa 7f e1}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_BA_2147977989_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.BA!MTB"
        threat_id = "2147977989"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {b9 01 00 00 00 48 6b c9 02 88 44 0c 24 8b 44 24 30 0f b6 c0 35 ca 00 00 00 8b 4c 24 20 c1 e9 18 0f b6 c9 33 c1 b9 01 00 00 00 48 6b c9 03 88 44 0c 24 8b 44 24 30 0f b6 c0 0f b6 4c 24 20 8d 44 08 52 b9 01 00 00 00 48 6b c9 04 88 44 0c 24 41 b8 05 00 00 00 48 8d 54 24 24 48 8b 4c 24 38}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_C_2147978168_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.C!MTB"
        threat_id = "2147978168"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b 44 24 30 35 ?? ?? ?? ?? 89 45 40 8b 4d 40 8b 45 40 c1 e9 ?? c1 e0 ?? 33 c8 8b 45 40 33 c8 81 f1 ?? ?? ?? ?? 89 4d 40 8b 45 40 69 c8 ?? ?? ?? ?? 89 4d 40 8b 4d 40 8b 45 40}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_C_2147978168_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.C!MTB"
        threat_id = "2147978168"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {31 48 c1 e2 ?? 48 0b c2 4c 8b c0 48 8b c7 49 f7 e0 49 8b c8 48 2b ca 48 d1 e9 48 03 ca 48 c1 e9 ?? 48 69 c9 ?? ?? 00 00 4c 2b c1}  //weight: 30, accuracy: Low
        $x_20_2 = {48 33 c8 48 ?? ?? ?? ?? 48 ?? ?? ?? ?? 48 ?? ?? ?? ?? 48 c1 e0 ?? 48 c1 e9 ?? 48 0b c8 48 ?? ?? ?? ?? 48 ff c2 48 83 fa ?? 75}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MG_2147978444_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MG!MTB"
        threat_id = "2147978444"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 0f b6 14 03 41 31 ca 4c 8d 1c 9b 45 31 d3 44 88 1c 18 48 ff c3 48 39 da 7f e5}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MG_2147978444_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MG!MTB"
        threat_id = "2147978444"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {65 48 8b 04 25 60 00 00 00 48 8b 40 18 48 8b 40 10 48 8b 00 48 8b 70 30 48 85 f6 0f 84 d6 00 00 00 66 81 3e 4d 5a 0f 85 cb 00 00 00 48 63 46 3c 44 8b 84 06 88 00 00 00 4d 85 c0 0f 84 b6 00 00 00 42 8b 4c 06 18 42 8b 44 06 1c 42 8b 54 06 20 46 8b 44 06 24 48 01 f2 49 01 f0 48 01 f0 45 31 db}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_WV_2147978625_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.WV!MTB"
        threat_id = "2147978625"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {41 8a 01 8a 4c 24 ?? 32 c8 41 88 11 80 f1 c9 49 ff c1 88 4c 24 ?? 49 83 e8 01 75}  //weight: 2, accuracy: Low
        $x_3_2 = {66 33 c8 66 89 4d 6f 0f b7 4d 7f 0f b7 04 24 66 3b c8 74 0a}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GO_2147978801_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GO!MTB"
        threat_id = "2147978801"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 34 08 31 d6 48 8d 3c 80 31 f7 40 88 3c 01 48 ff c0 48 39 c3 7f e8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ID_2147978802_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ID!MTB"
        threat_id = "2147978802"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 0f b6 04 10 41 31 f0 4c 8d 0c 80 45 31 c8 44 88 04 02 48 ff c0 48 39 c7 7f e5}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_SB_2147978937_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.SB"
        threat_id = "2147978937"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {44 89 4c 24 ?? 4c 89 44 24 ?? 89 54 24 ?? 48 89 4c 24 ?? 48 83 ec 18 c7 04 24 ?? ?? ?? ?? c7 44 24 ?? ?? ?? ?? ?? eb ?? 8b 44 24 ?? ff c0 89 44 24 ?? 8b 44 24 ?? 39 44 24 ?? 73 ?? 8b 44 24 ?? 48 8b 4c 24 ?? 0f b6 04 01 8b 0c 24 33 c8 8b c1 89 04 24 69 04 24 93 01 00 01}  //weight: 2, accuracy: Low
        $x_1_2 = {48 c7 04 c1 00 00 00 00 eb db b8 08 00 00 00 2c 00 00 74 05 e9 ?? 01 00 00 c7 04 ?? 00 00 00 00 eb 08 8b 04 ?? ff c0 89 04 ?? 81 3c ?? 00 01 00 00 73 14 8b 04 ?? 48 8d ?? ?? ?? ?? ?? 48 c7 04 c1 00 00 00 00 eb db b8 08 00 00 00}  //weight: 1, accuracy: Low
        $x_1_3 = {b8 08 00 00 00 48 ?? ?? ?? [0-3] 48 8d 0d ?? ?? ?? ?? 48 8d 15 ?? ?? ?? ?? 48 89 14 01 b8 08 00 00 00 48 ?? ?? ?? [0-3] 48 8d 0d ?? ?? ?? ?? 48 8d 15 ?? ?? ?? ?? 48 89 14 01 b8 08 00 00 00}  //weight: 1, accuracy: Low
        $x_2_4 = {43 02 00 00 03 00 48 69}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Vidar_ME_2147979581_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ME!MTB"
        threat_id = "2147979581"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8a 0b c6 44 24 59 76 c6 44 24 58 30 8a 44 24 59 3a c8 0f 85 ?? ?? ?? ?? 8a 4b 02 8a 44 24 58 3a c8 0f 85 ?? ?? ?? ?? 8a 44 24 58 32 43 01 88 44 24 59 8a 4c 24 58 8a 44 24 59 80 f1 31 3a c1 74 ?? 8a 4c 24 58 8a 44 24 59 80 f1 32 3a c1 0f 85}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MQ_2147979600_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MQ!MTB"
        threat_id = "2147979600"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 0f b6 04 10 41 31 f0 4c 8d 0c 80 45 31 c1 44 88 0c 02 48 ff c0 48 39 c7 7f e5}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MQ_2147979600_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MQ!MTB"
        threat_id = "2147979600"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b6 44 24 54 32 47 01 88 44 24 55 0f b6 4c 24 54 0f b6 44 24 55 80 f1 31 3a c1 74 ?? 0f b6 4c 24 54 0f b6 44 24 55 80 f1 32 3a c1 0f 85}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MAO_2147979601_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MAO!MTB"
        threat_id = "2147979601"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c7 45 9b 3b 74 87 73 c7 45 a3 51 a0 70 41 c7 45 9f a7 22 22 2b c7 45 87 22 f2 29 0a c7 45 93 65 07 5c cc c7 45 8b 08 97 2d 95 c7 45 8f 25 fe 8e a9 c7 45 97 22 ab 44 ba}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MO_2147979665_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MO!MTB"
        threat_id = "2147979665"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 3c 08 31 d7 4c 8d 04 80 44 31 c7 40 88 3c 01 48 ff c0 0f 1f 44 00 00 48 39 c6 7f e2}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_PG_2147979686_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PG!MTB"
        threat_id = "2147979686"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 0f b6 04 03 41 31 d0 4c 8d 0c 9b 45 31 c1 44 88 0c 18 48 ff c3 48 39 d9 7f e5}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_YQA_2147979848_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.YQA!MTB"
        threat_id = "2147979848"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "QuantumRidgeLabs/main.go" ascii //weight: 1
        $x_1_2 = "o85sSFN3VN4NoGlEvGfh/okAYH5ewM4xJSzEPAYVt/Y-jigD2zlWvgkacMrgbb/P35oGh530Xj5Q3U-BbO_" ascii //weight: 1
        $x_10_3 = {44 0f b6 04 0f 41 31 f0 44 88 04 08 48 ff c1 48 39 ca 7f ec 48 89 c3 48 89 d1 31 c0 e8 9a f8 bc ff 48 8b 6c 24 18 48 83 c4 20 c3}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_WS_2147980001_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.WS!MTB"
        threat_id = "2147980001"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 0f b6 04 03 41 31 c8 4c 8d 0c 9b 45 31 c1 44 88 0c 18 48 ff c3 48 39 da 7f e5}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_JS_2147980065_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.JS!MTB"
        threat_id = "2147980065"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 c7 45 ff 1b b4 77 4e 33 c0 c7 45 df ba 20 e7 3a c7 45 c7 cf db d4 26 c7 45 cf 9f 1f e6 a5 c7 45 db 06 84 2e 32 c7 45 cb f6 c4 84 9c c7 45 d3 88 6a f7 f1 c7 45 d7 fe 48 af 98 c7 45 67 3e 08 e9 16}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_YBS_2147980164_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.YBS!MTB"
        threat_id = "2147980164"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {35 ee b3 67 4b 8b 0d 7f fa 13 00 03 c8 8b c1 89 05 75 fa 13 00 8b 05 6f fa 13 00 25 db 4f d7 fb}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_YBS_2147980164_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.YBS!MTB"
        threat_id = "2147980164"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0f b6 14 01 c0 c2 ?? 88 14 08 48 ff c1 [0-2] 48 81 f9}  //weight: 1, accuracy: Low
        $x_10_2 = {0f b6 14 01 48 6b ?? 1d 8d 14 ?? 8d 52 ?? 88 14 08 48 ff c1}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_YBA_2147980202_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.YBA!MTB"
        threat_id = "2147980202"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {4d 01 c8 44 0f b6 0c 30 45 31 c8 44 88 04 02 48 ff c0 48 3d}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_PN_2147980204_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.PN!MTB"
        threat_id = "2147980204"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {b8 4a d6 63 b6 48 89 85 90 04 00 00 48 8b 8d 90 04 00 00 48 8b 85 90 04 00 00 48 c1 e9 07 48 03 c8 48 89 8d 90 04 00 00 b9 75 5a 05 e9 48 8b 85 90 04 00 00 48 c7 44 24 68 62 85 8a 40 e8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_SK_2147980220_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.SK!MTB"
        threat_id = "2147980220"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8b 55 d7 8b c8 83 e1 07 ff c0 48 d3 ea 0f b6 ca 41 33 c8 44 69 c1 bf 78 98 48 83 f8 02 7c e0}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_SK_2147980220_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.SK!MTB"
        threat_id = "2147980220"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {47 0f b6 54 0a 02 41 83 c2 d0 45 0f b6 d2 4d 01 da 46 0f b6 1c 00 45 31 da 44 88 14 02 48 ff c0 0f 1f 00 48 3d 00 6c 15 00 7d 5d}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AT_2147980277_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AT!MTB"
        threat_id = "2147980277"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 34 01 31 d6 31 ce 40 88 34 08 48 ff c1 48 39 cb 7f ec}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AL_2147980302_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AL!MTB"
        threat_id = "2147980302"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 02 4d 8d 40 04 8b 4a fc 48 8d 52 04 05 20 f7 39 d3 33 c8 41 89 48 fc 8b 4a fc 8b 42 fc c1 e0 04 c1 e9 1b 0b c1 41 89 00 49 83 e9 01 75 d1}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_BF_2147980465_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.BF!MTB"
        threat_id = "2147980465"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 7c 37 02 83 c7 d0 40 0f b6 ff 4c 01 c7 44 0f b6 04 18 44 31 c7 40 88 3c 02 48 ff c0 48 3d 00 6c 15 00 7d 5a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_YBC_2147980584_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.YBC!MTB"
        threat_id = "2147980584"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 03 c8 48 8b 44 d5 b7 48 33 c8 48 89 4c d5 b7 48 8b 4c d5 bf}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_YBC_2147980584_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.YBC!MTB"
        threat_id = "2147980584"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {44 0f b6 0c 02 44 88 0c 08 44 88 04 10 48 ff c1 48 ff ca 48 39 ca 7e}  //weight: 5, accuracy: High
        $x_5_2 = {0f b6 14 01 c0 c2 06 88 14 08 48 ff c1 48 81 f9 ?? ?? 0f 00 7c ea}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_YBF_2147980660_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.YBF!MTB"
        threat_id = "2147980660"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {83 c7 d0 40 0f b6 ff 4c 01 c7 44 0f b6 04 18 44 31 c7 40 88 3c 02 48 ff c0 48 3d 00 6c 15 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AX_2147980708_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AX!MTB"
        threat_id = "2147980708"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c7 44 24 54 fb 23 64 98 b8 14 4a 92 db 48 89 45 f8 c7 44 24 24 11 bc 89 c1 c7 44 24 38 f8 ce 52 13 c7 44 24 3c 05 42 4f 3b c7 44 24 20 79 eb 5c 04 c7 44 24 2c ff cc 2b ce c7 44 24 28 1a f4 8f 11 c7 44 24 34 36 88 eb bf c7 44 24 30 58 38 09 e5}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_KB_2147980773_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.KB!MTB"
        threat_id = "2147980773"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4c 8b e0 48 85 f6 0f 84 50 02 00 00 48 85 db 0f 84 47 02 00 00 4d 85 ff 0f 84 3e 02 00 00 48 85 ff 0f 84 35 02 00 00 48 85 c0 0f 84 2c 02 00 00 41 b8 04 01 00 00 ?? ?? ?? ?? ?? 2b c9 ff d6 85 c0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_YBD_2147980791_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.YBD!MTB"
        threat_id = "2147980791"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {45 0f b6 44 ?? 02 41 83 c0 d0 45 0f b6 c0 4d 01 c8 44 0f b6 0c ?? 45 31 c8 44 88 04}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_YBG_2147980793_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.YBG!MTB"
        threat_id = "2147980793"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {45 0f b6 44 30 02 41 83 c0 d0 45 0f b6 c0 4d 01 c8 44 0f b6 0c 18 45 31 c8}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_ULS_2147980979_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ULS!MTB"
        threat_id = "2147980979"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c7 45 e0 ae a3 7e 52 c7 44 24 2c 3a b0 97 02 c7 44 24 3c ce e0 43 de c7 44 24 44 79 d7 ad b7 c7 44 24 30 d8 14 bd 16 c7 44 24 28 7d f4 1d 9e c7 44 24 40 1f 72 5f 9c c7 44 24 38 32 cf 36 b6 c7 44 24 20 34 61 a6 1e c7 44 24 24 58 85 62 02 c7 44 24 34 c5 62 20 8b}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AMX_2147981141_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AMX!MTB"
        threat_id = "2147981141"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 34 08 31 d6 4c 8d 04 80 41 31 f0 44 88 04 01 48 ff c0 48 39 c3 7f e7}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_BMX_2147981142_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.BMX!MTB"
        threat_id = "2147981142"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 34 10 44 31 c6 48 8d 3c 80 31 f7 40 88 3c 02 48 ff c0 49 39 c1 7f e7}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_CMX_2147981143_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.CMX!MTB"
        threat_id = "2147981143"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 34 03 31 ce 4c 8d 04 9b 44 31 c6 40 88 34 18 48 ff c3 90 48 39 da 7f e6}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_YBI_2147981165_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.YBI!MTB"
        threat_id = "2147981165"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f b6 34 03 48 89 c7 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 49 89 d0 48 f7 ea 48 c1 fa 04 4d 89 c1 49 c1 f8 3f 4c 29 c2 48 6b d2 35 4d 89 c8 49 29 d1 44 29 ce 48 89 da 48 c1 e3 04 4c 8d 0c 1a 44 29 ce 40 88 34 17}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_BC_2147981204_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.BC!MTB"
        threat_id = "2147981204"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8b ec 48 83 ec 30 33 ff 4c 8b da 44 8b d7 48 8b d9 45 8b ca 41 8b c2 41 83 f1 2a 41 ff c2 44 88 4c 05 d0 41 83 fa 09}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_YBJ_2147981292_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.YBJ!MTB"
        threat_id = "2147981292"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f b6 14 01 48 89 ce 48 c1 e6 05 48 29 ce 29 f2 83 c2 ?? 88 14 08 48 ff c1 48 81 f9}  //weight: 10, accuracy: Low
        $x_10_2 = {0f b6 14 01 48 89 ce 48 c1 e6 05 48 29 ce 29 f2 83 c2 ?? 88 14 08 48 ff c1 66 90 48 81 f9}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Vidar_BZ_2147981383_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.BZ!MTB"
        threat_id = "2147981383"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 33 c8 48 89 4d 77 0f b7 4d 6f 48 8b 45 77 48 33 c8 48 89 4d 77 48 8b 45 77 0f 31 48 c1 e2 20 4c 8d 3d 4c a3 f9 ff 48 0b c2}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_FG_2147981523_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.FG!MTB"
        threat_id = "2147981523"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {89 c1 83 c0 01 83 e1 07 0f b6 4c 0c 28 41 8d 4c 08 a5 41 83 c0 1b 30 0a 48 83 c2 01 39 c3 75 e0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GV_2147981621_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GV!MTB"
        threat_id = "2147981621"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0f b6 14 01 49 89 c8 49 c1 e0 05 49 29 c8 44 29 c2 83 c2 f3 88 14 08 48 ff c1 0f 1f 40 00 48 81 f9 ?? ?? ?? ?? 7c d9}  //weight: 1, accuracy: Low
        $x_1_2 = {0f b6 14 01 4c 8d 04 49 4e 8d 04 41 44 29 c2 83 c2 41 88 14 08 48 ff c1 48 81 f9 ?? ?? ?? ?? 7c df}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Vidar_VG_2147981674_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.VG!MTB"
        threat_id = "2147981674"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {45 33 c0 41 8b c8 83 e1 1f 8a 8c 0e d0 75 0d 00 42 32 8c 06 28 a9 08 00 42 88 0c 07 41 ff c0 41 83 f8 0c 72 de}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GVVA_2147981770_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GVVA!MTB"
        threat_id = "2147981770"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8d 51 01 0f b6 d8 48 8b 74 24 30 48 ff ce 48 85 db 48 0f 45 ca 48 8b 54 24 28 48 8b 5c 24 38 48 0f 45 d3 48 8b 5c 24 40 48 8b 7c 24 48 48 0f 45 df 48 8b 44 24 60 48 89 df 48 89 f3 48 89 fe 48 85 db 7f 80}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_BMG_2147981854_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.BMG!MTB"
        threat_id = "2147981854"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c7 45 0f eb ed 9c 15 c7 45 13 c3 89 9d 94 c7 45 17 0e 1a a6 ea c7 45 1b 38 5a ed 61 c7 45 1f 9c fa e7 b1 c7 45 23 0d 0a fa b0 c7 45 27 cc 44 d3 11 c7 45 2b f0 e9 58 8c c7 45 2f 47 19 6f 64 c7 45 33 62 f4 9e 01 c7 45 37 2d 42 c7 d9 c7 45 3b 0f 6f 07 b1}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_GG_2147981915_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.GG!MTB"
        threat_id = "2147981915"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "main.kfpaOuQT1caXD7" ascii //weight: 1
        $x_1_2 = "main.msWmEqTnEkgc5" ascii //weight: 1
        $x_1_3 = "main.cf36qDZR7SztMe" ascii //weight: 1
        $x_1_4 = "main.nR7XJGGdAM" ascii //weight: 1
        $x_1_5 = "main.QuEjzfCbAvJnu" ascii //weight: 1
        $x_1_6 = "main.sKYcrKEmFvWIgI" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_FMX_2147981972_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.FMX!MTB"
        threat_id = "2147981972"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {49 ff c0 4c 89 84 24 58 01 00 00 44 0f b6 44 38 08 45 31 c8 44 88 04 3a 48 ff c7 48 39 cf 7d 61}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_D_2147982096_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.D!MTB"
        threat_id = "2147982096"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 23 c1 48 89 84 24 80 00 00 00 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 48 8b 8c 24 80 00 00 00 48 33 c8 48 8b 84 24 80 00 00 00 48 c1 e9 ?? 48 03 c8 48 89 8c 24 80 00 00 00 48 8b 84 24 80 00 00 00 48 85 ff 74}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_E_2147982097_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.E!MTB"
        threat_id = "2147982097"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8b 85 a8 05 00 00 b9 ?? ?? ?? ?? 48 05 ?? ?? ?? ?? ff ca 48 ?? ?? ?? ?? 00 00 48 ?? ?? ?? ?? 00 00 48 c1 e8 ?? 48 03 c8 48 ?? ?? ?? ?? 00 00 48 33 c8 48 ?? ?? ?? ?? 00 00 85 d2 7f}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_E_2147982097_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.E!MTB"
        threat_id = "2147982097"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {49 89 d3 48 f7 e9 48 01 ca 48 c1 fa ?? 48 8d 14 92 48 d1 e2 48 89 c8 48 29 d0 0f b6 14 0b}  //weight: 30, accuracy: Low
        $x_20_2 = {49 89 d4 48 f7 e9 48 01 ca 48 c1 fa ?? 48 8d 14 92 48 d1 e2 48 89 c8 48 29 d0 0f b6 14 0e}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_VT_2147982107_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.VT!MTB"
        threat_id = "2147982107"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8b ca 8b c2 81 f1 ?? ?? ?? ?? ff c2 88 4c 05 ?? 83 fa 14 7c}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_VC_2147982222_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.VC!MTB"
        threat_id = "2147982222"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {35 3e 4c 4b 47 4c 38 75 3f bf 01 0c 87 02 0b ba 04 52 b6 04 4d 3e 50 4b 4b 4c 3e 75 45 bf 01 0c 87 02 0b b8 04 4e 93 01 04 48 03 e0 01 13 46 14 f2 01 19 48 1a e0 01 1f 46 20 f2 01 25 48 26 e0 01 2b 46 2c 98 01 2d 9f 03 36 3e 02 4b 02 4c 02 75 0d bf 01 10 87 02 0f b3 05 2d 46 2e f2 01 33 48 34 e0 01 39}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_SL_2147982225_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.SL!MTB"
        threat_id = "2147982225"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {49 89 c0 48 c1 e0 05 4c 8d 8c 04 b0 13 00 00 49 89 f2 48 c1 e6 05 4c 8d 9c 34 b0 13 00 00 4f 8b 1c c3 4f 03 1c d1 4d 8d 4b 9c 4d 89 cc}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_SL_2147982225_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.SL!MTB"
        threat_id = "2147982225"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {40 53 48 81 ec 10 01 00 00 48 8b d9 4c 8d 5c 24 ?? 45 33 d2 41 8a c2 41 ff c2 34 3a 41 88 03 49 ff c3 41 83 fa 0d 7c}  //weight: 5, accuracy: Low
        $x_4_2 = {42 8a 44 15 ?? 49 ff c0 43 32 04 0b 49 ff c2 41 88 01 49 ff c1 4c 3b d3 7c e1}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_KVT_2147982289_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.KVT!MTB"
        threat_id = "2147982289"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4c 8b da 49 c1 e3 0d 49 31 d3 4d 89 d9 49 c1 e9 07 4d 33 cb 4c 89 ca 48 c1 e2 11 49 33 d1 49 89 d3 4c 0f af d8 4d 33 da c1 e1 03 80 f1 38 4d 89 d9 49 d3 e9 46 30 0c 06 49 ff c0 4d 39 f0 75 b7}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_2147982478_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MTW!MTB"
        threat_id = "2147982478"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTW: an internal category used to refer to some threats"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c7 45 bb 8a 11 5f 9c c7 45 bf fe 02 68 91 c7 45 c3 fe 32 34 02 c7 45 c7 0e c9 87 bb c7 45 cb e0 48 2b 4a c7 45 cf e3 ee b6 6c c7 45 d3 79 ad ef 74 c7 45 d7 e5 fe b3 5d c7 45 db b5 b2 1a 14}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_EMX_2147982538_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.EMX!MTB"
        threat_id = "2147982538"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 0f b6 14 03 41 31 d2 4c 8d 1c 9b 45 31 d3 44 88 1c 18 48 ff c3 90 48 39 d9 7f e4}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_EMX_2147982538_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.EMX!MTB"
        threat_id = "2147982538"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4d 39 ca 0f 8d d0 ?? ?? ?? 4f 8b 1c d0 4d 85 db 0f 8e be ?? ?? ?? 49 83 fb 10 7e}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_VB_2147982546_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.VB!MTB"
        threat_id = "2147982546"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {42 8d 0c c5 00 00 00 00 8b d0 d3 ea 44 8b cb 88 54 1d b0 41 ff c0 ff c3 41 83 f8 04 72 e2}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_JH_2147982713_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.JH!MTB"
        threat_id = "2147982713"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Go build ID: \"7JWJ6xmyj4AUDtecR2KQ/" ascii //weight: 1
        $x_1_2 = {42 2a 14 d2 ba a5 73 4b d2 66 30 08 93 5d 91 a3 03 2b a2 89 ae e2 f0 4b 78 9a da 62 2c 26 fc cb 53 e6 bb 88 10 fd 32 92 d8 a9 31 fe 37 85 2c c9 70 8a 5b e2 76 0c 2d 61 b1 19 d8 60 2a 5b 29 13 20 a8 97 7f b3 c2}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_LH_2147982895_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.LH!MTB"
        threat_id = "2147982895"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 b8 de 8b 17 e3 62 83 09 1a 48 89 84 24 a8 00 00 00 48 b8 d5 e7 b2 68 96 42 86 74 48 89 44 24 58 48 8b 84 24 a8 00 00 00 48 8b 4c 24 58 48 33 c1}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_BS_2147983078_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.BS!MTB"
        threat_id = "2147983078"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c7 45 c7 3e b0 99 a0 33 c0 c7 45 cb 76 f8 73 c3 c7 45 cf ac 60 e3 9e c7 45 d3 0c f5 56 c9 c7 45 d7 e3 07 8a 26 c7 45 db c5 15 88 e9 c7 45 df 29 60 7b 07 c7 45 e3 36 2f b5 0d}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AM_2147983394_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AM!MTB"
        threat_id = "2147983394"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {83 f8 05 77 7b 41 8b 8c 87 cc 0e 06 00 49 03 cf ff e1 8b 85 a0 00 00 00 35 4c ff ce f2 eb 6f 8b 85 a0 00 00 00 25 6f eb eb bf eb 62 8b 85 a0 00 00 00 c1 e0 06 2d 5c b8 04 49 eb 52}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_F_2147983562_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.F!MTB"
        threat_id = "2147983562"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {41 0f be 09 4d 8d 49 ?? 8b d1 80 e9 ?? 8b c2 83 c8 ?? 80 f9 ?? 0f 47 c2 48 98 4c 33 c0 4c 0f af c6 49 83 ea ?? 75}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_G_2147983563_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.G!MTB"
        threat_id = "2147983563"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {49 ff c2 b2 ?? d2 e2 4c 89 94 24 88 00 00 00 20 c2 41 8b c0 35 ?? ?? ?? ?? 38 c2}  //weight: 20, accuracy: Low
        $x_30_2 = {4c 8b 5c 24 48 44 89 d8 35 ?? ?? ?? ?? 8b 8c 24 cc 01 00 00 3b c8 ba ?? ?? 00 00 b8 ?? ?? 00 00 0f 44 d0}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_RD_2147983659_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.RD!MTB"
        threat_id = "2147983659"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {4d 31 da 4d 8b ca 49 c1 e9 07 4d 33 ca 4d 8b d9 49 c1 e3 11 4d 33 d9 4d 89 da 4c 0f af d0 4d 31 c2 c1 e1 03 80 f1 38 4d 89 d1 49 d3 e9 44 30 0c 16 48 ff c2 4c 3b fa 75}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_UQ_2147983660_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.UQ!MTB"
        threat_id = "2147983660"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {31 c0 8b d0 83 e2 07 8a 94 14 88 00 00 00 30 14 07 48 ff c0 49 3b c5 75 e9}  //weight: 5, accuracy: High
        $x_4_2 = {4d 33 d1 c1 e1 03 80 f1 38 4d 8b ca 49 d3 e9 46 30 0c 06 49 ff c0 4d 39 e0 75 c0}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_H_2147983790_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.H!MTB"
        threat_id = "2147983790"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {49 89 cc 48 c1 f9 ?? 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 49 f7 ec 48 d1 fa 48 29 ca 4c 8d 2c 52 4a 8d 14 6a 4d 89 e5 49 29 d4 49 83 fd ?? 0f 9d c2 44 0f b6 ea}  //weight: 30, accuracy: Low
        $x_20_2 = "JAaG2fbFvjHIuiVidjbk" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_AJ_2147983890_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.AJ!MTB"
        threat_id = "2147983890"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {48 8b 08 31 db 48 89 ce 31 ff eb ?? 4c 8b 04 d8 48 ff c3 4c 01 c7 4c 39 c1 49 0f 4f c8 4c 39 c6 49 0f 4c f0 48 39 d3}  //weight: 11, accuracy: Low
        $x_9_2 = {4c 89 84 24 ?? ?? ?? ?? 48 89 b4 24 ?? ?? ?? ?? 48 89 bc 24 ?? ?? ?? ?? 48 c1 e6 04 48 8b 14 06 48 89 94 24 ?? ?? ?? ?? 48 8b 5c 06 ?? 48 89 9c 24}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_YBT_2147984448_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.YBT!MTB"
        threat_id = "2147984448"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {46 88 1c 12 48 ff c0 48 3d ?? ?? ?? ?? 7d 1d 4d 8b 14 c1 46 0f b6 1c 00 66 0f 1f 44 00 00 49 81 fa}  //weight: 10, accuracy: Low
        $x_10_2 = {69 c9 6d 4e c6 41 81 c1 39 30 00 00 44 0f b6 84 04 ?? ?? ?? ?? 41 89 c9 41 c1 e9 ?? 45 29 c8 44 88 04 02 48 ff c0}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_SQ_2147984456_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.SQ!MTB"
        threat_id = "2147984456"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "main.runOnce" ascii //weight: 1
        $x_1_2 = "main.handleAttack" ascii //weight: 1
        $x_1_3 = "main.optInt" ascii //weight: 1
        $x_1_4 = "main.dispatch" ascii //weight: 1
        $x_1_5 = "main.startUDPFlood" ascii //weight: 1
        $x_1_6 = "main.startTCPFlood" ascii //weight: 1
        $x_1_7 = "main.startHTTPFlood" ascii //weight: 1
        $x_1_8 = "Go build ID: \"" ascii //weight: 1
        $x_1_9 = {48 8d 0d fa 00 00 00 48 89 08 48 8b 4c 24 20 48 89 48 08 48 8b 54 24 28 48 89 50 10}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_JZ_2147984611_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.JZ!MTB"
        threat_id = "2147984611"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {0f b6 c8 69 d1 9b 00 00 00 8b c8 83 e1 1f 32 54 0c 60 48 8b 4c 24 40 41 32 d1 30 14 07 44 0f b6 0c 07 ff c0 49 2b c9 48 89 4c 24 40 41 3b c6 7c}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_QA_2147984622_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.QA!MTB"
        threat_id = "2147984622"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 0f b6 04 03 41 31 c8 4c 8d 0c 9b 45 31 c1 44 88 0c 18 48 ff c3 48 39 da 7f e5}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_YBU_2147984718_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.YBU!MTB"
        threat_id = "2147984718"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {69 f1 0d 66 19 00 81 c6 5f f3 6e 3c 89 f7 c1 ee 10 4c 8d 40 01 48 89 c1 89 f0 48 89 d3}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_TMPS_2147984729_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.TMPS!MTB"
        threat_id = "2147984729"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b ca 81 f1 8a 00 00 00 88 4c 15 37 41 03 d2 83 fa 1a 7c}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_TSP_2147984730_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.TSP!MTB"
        threat_id = "2147984730"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 8b d0 83 f2 ?? 42 88 54 04 20 41 ff c0 41 83 f8 0d 7c}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_HZ_2147984875_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.HZ!MTB"
        threat_id = "2147984875"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 c1 e8 0f 48 8b 8c 24 c0 00 00 00 48 33 c8 48 8b c1 48 89 84 24 c0 00 00 00 48 8b 84 24 c0 00 00 00 48 89 84 24 d8 01 00 00 33 c0 e9}  //weight: 5, accuracy: High
        $x_5_2 = {33 c8 8b c1 89 44 24 70 8b 44 24 70 89 84 24 44 01 00 00 48 63 44 24 58 44 8b 84 84 e8 01 00 00 33 d2 b9 10 00 00 00 ff 94 24 30 01 00 00 48 89 84 24 a8 00 00 00 48 83 bc 24 a8 00 00 00 00 75}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MKC_2147984930_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MKC!MTB"
        threat_id = "2147984930"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b 44 24 24 8b ca 83 e1 07 ff c2 d3 e8 90 0f b6 c0 90 41 33 c0}  //weight: 20, accuracy: High
        $x_15_2 = {c7 44 24 3c 32 96 1b c7 c7 44 24 40 25 fd 3f 6f c7 44 24 44 7f 10 6e 38 c7 44 24 48 41 98 db 92 c7 44 24 4c d5 52 d5 31}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_MKD_2147984931_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.MKD!MTB"
        threat_id = "2147984931"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b 45 77 41 8b c8 83 e1 07 90 d3 e8 0f b6 c0 03 d0 81 fa 05 b1 3d}  //weight: 20, accuracy: High
        $x_15_2 = {c7 45 03 df 73 62 33 c7 45 07 ba c0 c6 27 c7 45 0b 49 43 61 75 c7 45 0f d7 ff b5 1f}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_2147985008_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar!atmn"
        threat_id = "2147985008"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "BISNLHTL~QMTFHOR" ascii //weight: 3
        $x_3_2 = "O@[LOFQvYE\\N@GZ" ascii //weight: 3
        $x_3_3 = "UEX@DREhQ^[RD" ascii //weight: 3
        $x_3_4 = "\\Network\\Cookies" ascii //weight: 3
        $x_1_5 = "WARNING: MALWARE!" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_EX_2147985152_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.EX!MTB"
        threat_id = "2147985152"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 8b c9 41 8b c1 83 e1 1f 83 e0 03 41 8a 94 0a ?? ?? ?? ?? 32 54 04 30 43 32 94 0a ?? ?? ?? ?? 42 88 14 0e 41 ff c1 41 83 f9 ?? 72}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_THD_2147985246_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.THD!MTB"
        threat_id = "2147985246"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {66 44 89 0c 42 48 ff c0 49 39 c0 7e ?? 84 02 44 0f b7 0c 46 0f 1f 40 00 48 3d 00 00 10 00 72}  //weight: 1, accuracy: Low
        $x_1_2 = {40 88 3c 30 48 ff c3 48 81 fb ?? ?? ?? ?? 7d ?? 48 8b 34 da 0f b6 3c 19 66 0f 1f 44 00 00 48 81 fe 00 72}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Vidar_ST_2147985365_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.ST!MTB"
        threat_id = "2147985365"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "GetActiveC2" ascii //weight: 1
        $x_1_2 = "GetProxyURL" ascii //weight: 1
        $x_1_3 = "GetHostname" ascii //weight: 1
        $x_1_4 = {6d 61 69 6e 2e 28 2a [0-15] 29 2e 52 65 70 6c 61 63 65}  //weight: 1, accuracy: Low
        $x_1_5 = "DecryptWithoutCheck" ascii //weight: 1
        $x_1_6 = "(*PrivateKey).Export" ascii //weight: 1
        $x_1_7 = "GetLogonType" ascii //weight: 1
        $x_1_8 = "GetAmsiBypass" ascii //weight: 1
        $x_1_9 = "GetEtwBypass" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_J_2147985385_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.J!MTB"
        threat_id = "2147985385"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 89 d6 49 f7 e8 4c 01 c2 48 c1 fa ?? 4d 89 c1 49 c1 f8 ?? 4c 29 c2 48 8d 14 92 48 d1 e2 4d 89 c8 49 29 d1 4c 39 cb 7c}  //weight: 30, accuracy: Low
        $x_20_2 = {49 89 d1 48 f7 eb 48 01 da 48 c1 fa ?? 4c 8d 14 92 49 d1 e2 4c 29 d3 48 83 fb ?? 0f}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Vidar_FN_2147985725_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Vidar.FN!MTB"
        threat_id = "2147985725"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Vidar"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {b7 b7 b7 b7 b7 b7 b7 b7 b7 b7 b7 b7 b7 b7 b7 b7 b7 66 7a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

