rule Trojan_Win64_Remus_C_2147967667_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.C!MTB"
        threat_id = "2147967667"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {87 ff 0e 00 0f 10 05 ?? ?? ?? ?? 0f 29 44 24 ?? 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 48 89 44 24 ?? c7 44 24 ?? 00 00 00 00 8b 44 24 ?? 83 f8 14 77}  //weight: 5, accuracy: Low
        $x_5_2 = {8b 4c d1 04 4c 89 6c 24 ?? 0f 11 74 24 ?? 48 c7 44 24 ?? 00 00 00 08 48 c7 44 24 ?? 02 00 00 00 41 b9 04 00 00 00 ba 07 00 00 00 4c 8d 44 24 ?? e8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_DA_2147972599_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.DA!MTB"
        threat_id = "2147972599"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {b6 42 11 88 41 21 0f b6 42 12 88 41 22 0f b6 42 13 88 41 23 0f b6 42 14 88 41 24 0f b6 42 15 88 41 25 0f b6 42 16 88 41 26 0f b6 42 17 88 41 27 0f b6 42 18 88 41 28 0f b6 42 19 88 41 29 0f b6 42 1a 88 41 2a 0f b6 42 1b 88 41 2b 0f b6 42 1c 88 41 2c 0f b6 42 1d 88 41 2d 0f b6 42 1e 88 41 2e 0f b6 42 1f 88 41 2f 44 89 49 30 49 c1 e9 20 44 89 49 34 41 8b 00 89}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_AX_2147972704_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.AX!MTB"
        threat_id = "2147972704"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {65 48 8b 04 25 60 00 00 00 48 85 c0 74 51 48 8b 48 18 48 85 c9 74 48 48 8b 51 20 48 83 c1 20 31 c0 48 39 ca 74 38}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_PL_2147973608_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.PL!MTB"
        threat_id = "2147973608"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 4c 24 2c 48 63 c9 ff 44 24 2c 8b 54 24 2c 69 d2 d2 40 00 00 66 33 54 4c 30 66 89 54 4c 30 8b 4c 24 2c 83 f9 0d 72 d8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_PL_2147973608_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.PL!MTB"
        threat_id = "2147973608"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_8_1 = {45 31 db 66 66 66 66 2e 0f 1f 84 00 00 00 00 00 f3 42 0f 7f 04 19 f3 42 0f 7f 44 19 10 49 83 c3 20 4d 39 da 75 ea 4d 39 c2 74 13 48 89 c1 66 90 48 8d 41 01 88 11 48 89 c1 49 ff c9 75 f2 c3}  //weight: 8, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_IDK_2147973615_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.IDK!MTB"
        threat_id = "2147973615"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {65 48 8b 04 25 60 00 00 00 48 85 c0 74 48 48 8b 48 18 48 85 c9 74 3f 4c 8d 51 20 45 33 c0 49 8b 0a 33 d2 49 3b ca 74 2e}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_NYB_2147973647_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.NYB!MTB"
        threat_id = "2147973647"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "GetClipboardData" ascii //weight: 1
        $x_1_2 = "OpenClipboard" ascii //weight: 1
        $x_1_3 = {b1 79 37 9e 41 0f af d1 41 81 f1 b1 79 37 1e}  //weight: 1, accuracy: High
        $x_2_4 = {d1 e8 41 83 e0 01 41 f7 d8 41 21 d0 41 31 c0 44 89 c0 d1 e8 41 83 e0 01 41 f7 d8}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_NYD_2147973656_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.NYD!MTB"
        threat_id = "2147973656"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "GetClipboardData" ascii //weight: 1
        $x_1_2 = "OpenClipboard" ascii //weight: 1
        $x_1_3 = {69 c9 b8 7d 6d 5c 41 31 c8 8b 4c 24 ?? 85 c9 74 e3}  //weight: 1, accuracy: Low
        $x_2_4 = {81 e1 54 8a fe 9f 41 89 c0 0d 54 8a fe 1f 0f af c1 81 f1 54 8a fe 9f 41 81 e0 ab 75 01 60}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_MK_2147973798_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.MK!MTB"
        threat_id = "2147973798"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {8b 44 24 30 ff 44 24 30 8b 44 24 30 69 c0 08 d6 64 35 31 c2 8b 44 24 30 85 c0}  //weight: 15, accuracy: High
        $x_5_2 = "GetComputerNameA" ascii //weight: 5
        $x_3_3 = "GetUserNameA" ascii //weight: 3
        $x_2_4 = "GetKeyboardLayoutNameA" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_MK_2147973798_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.MK!MTB"
        threat_id = "2147973798"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 83 ec 58 b9 99 68 51 89 e8 ?? ?? 02 00 48 89 05 ?? ?? 03 00 b9 17 a3 aa e6 e8 ?? ?? 02 00 48 89 05 ?? ?? 03 00 c7 44 24}  //weight: 20, accuracy: Low
        $x_15_2 = "GetUserNameA" ascii //weight: 15
        $x_10_3 = "GetComputerNameExA" ascii //weight: 10
        $x_3_4 = "OpenClipboard" ascii //weight: 3
        $x_2_5 = "GetClipboardData" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_MKA_2147974737_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.MKA!MTB"
        threat_id = "2147974737"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 83 ec 58 b9 51 80 41 a1 e8 ?? ?? 02 00 48 89 05 ?? ?? 03 00 b9 47 0d 06 f2 e8 ?? ?? 02 00 48 89 05 ?? ?? 03 00 48 89 c1}  //weight: 20, accuracy: Low
        $x_15_2 = "GetUserNameA" ascii //weight: 15
        $x_10_3 = "GetComputerNameExA" ascii //weight: 10
        $x_3_4 = "OpenClipboard" ascii //weight: 3
        $x_2_5 = "GetClipboardData" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_NZD_2147975281_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.NZD!MTB"
        threat_id = "2147975281"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "GetClipboardData" ascii //weight: 1
        $x_1_2 = "OpenClipboard" ascii //weight: 1
        $x_1_3 = {69 c9 67 f7 a4 7a 41 31 c8 8b 4c 24 30 85 c9}  //weight: 1, accuracy: High
        $x_2_4 = {41 81 e1 e4 bc f4 ef 41 89 c2 41 81 e2 1b 43 0b 10}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_DB_2147975369_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.DB!MTB"
        threat_id = "2147975369"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {2e f9 f0 5c 9b bf 43 23 62 86 30 e9 d9 4c 9b af bf 12 77 76 11 d9 e4 3c dd 9f 9d 02 4f 66 22 c9 ed 2c d5 8f 90 f2 49 56 11 b9 1e 1c c6 7f bd e2 65 46 4c a9 1f 0c c1 6f 8d d2 8a 35 42 99 13 fc f7 5f ad c2 80 25 73 89 33 ec f5 4f cb b2 80 15 75 79 25 dc 20 3f f8 a2 b0 05 66 69 2e cc 02 2f d6 92 b2 f5 68 59 59 bc 66 1f d0 85 41 0b cf 90 20 16 88 9b 19 21 75 a7 ee 2c 55 b2 a5 37 39 bd f0 42 0e d5 71}  //weight: 1, accuracy: High
        $x_1_2 = {c0 b6 e5 de 8c 57 81 a4 67 9f 01 93 65 2d a3 78 04 10 a2 c5 bf 99 df 1d 82 70 c6 c0 f3 00 d3 3a 53 32 71 92 02 33 80 55 9d 39 27 22 d1 f4 2a c2 c3 67 c3 09 12 d8 45 56 e2 e3 c9 07 8d f4 99 d5 8f 9e 05 5e be 13 58 fb a6 37 d3 c3 c5 5e 9b 74 d8 f8 3d f6 29 79 7c cc b0 52 80 da 16 be ba 2e 3c 8d}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Remus_ULS_2147976702_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.ULS!MTB"
        threat_id = "2147976702"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8b 0c 25 08 00 fe 7f 49 8b c2 48 f7 e1 48 c1 ea 0b 49 2b d0 48 81 fa e8 03 00 00 72 e2}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_NZ_2147976949_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.NZ!MTB"
        threat_id = "2147976949"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {66 33 54 4c 30 66 89 54 4c 30 8b 4c 24 2c 83 f9 0e}  //weight: 3, accuracy: High
        $x_1_2 = {8b 4c 24 30 ff 44 24 30 8b 4c 24 30 69 c9 ?? ?? ?? ?? 41 31 c8 8b 4c 24 30 85 c9 74 e3}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_A_2147976968_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.A!MTB"
        threat_id = "2147976968"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {4c 8b 04 fa 4d 89 c1 49 d1 f8 4d 31 c1 4c 89 0c fb 45 31 c0 66 90 e9}  //weight: 30, accuracy: High
        $x_20_2 = "03GE_7Y3KQuaNfXh-DM" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_NY_2147976974_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.NY!MTB"
        threat_id = "2147976974"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {ff 44 24 2c 8b 54 24 2c 69 d2 ?? ?? ?? ?? 66 33 54 4c 30 66 89 54 4c 30 8b 4c 24 2c 83 f9 0e}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_KK_2147977266_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.KK!MTB"
        threat_id = "2147977266"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {47 0f b6 5c 0b 02 41 83 c3 d0 45 0f b6 db 4d 01 e3 45 0f b6 24 3a 45 31 e3 46 88 1c 16 49 ff c2 90}  //weight: 20, accuracy: High
        $x_10_2 = {45 8d 65 d0 45 0f b6 e4 4d 6b e4 64 47 0f b6 6c 0b 01 41 83 c5 d0 45 0f b6 ed 4d 01 ed 4f 8d 6c ad 00 4f 8d 3c 52 4d 8d 7f 02 4d 01 ec 4d 39 f8}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_KK_2147977266_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.KK!MTB"
        threat_id = "2147977266"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 ba 23 23 2e 23 23 23 2e 23 48 89 94 24 ?? ?? 00 00 48 ba 23 2e 23 23 23 23 23 2e 48 89 94 24 ?? ?? 00 00 48 ba 2e 23 23 23 23 23 2e 23 48 89 94 24 ?? ?? 00 00 48 ba 23 2e 23 23 23 2e 23 23 48 89 94 24}  //weight: 20, accuracy: Low
        $x_10_2 = {48 8b 02 8b 5a 08 b9 00 30 00 00 bf 40 00 00 00 31 f6 45 31 c0 45 31 c9 49 89 f2}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_KK_2147977266_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.KK!MTB"
        threat_id = "2147977266"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 c7 00 ce 02 00 00 48 c7 40 08 df 02 00 00 48 c7 40 10 ed 02 00 00 48 c7 40 18 fb 02 00 00 48 c7 40 20 0a 03 00 00}  //weight: 20, accuracy: High
        $x_10_2 = {48 c7 00 24 03 00 00 48 c7 40 08 30 03 00 00 48 c7 40 10 3d 03 00 00 48 c7 40 18 49 03 00 00 48 c7 40 20 55 03 00 00}  //weight: 10, accuracy: High
        $x_5_3 = {48 c1 e0 04 48 89 bc 04 f0 0a 00 00 48 89 8c 04 e8 0a 00 00 49 8d 42 01}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_KK_2147977266_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.KK!MTB"
        threat_id = "2147977266"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b 34 ca 48 89 c3 48 b8 89 88 88 88 88 88 88 88 48 89 d7 48 f7 ee 4c 8d 04 32 49 c1 f8 03 48 c1 fe 3f 49 29 f0 4a 8d 34 01 4e 8d 04 01 4d 8d 40 01 48 b8 cd cc cc cc cc cc cc cc 49 f7 e8 4c 8d 0c 16 4d 8d 49 01 49 c1 f9 04 49 c1 f8 3f 4d 29 c1 4f 8d 04 89 49 c1 e0 02 4c 29 c6 48 ff c6 48 89 34 cb 48 ff c1 48 89 d8 48 89 fa}  //weight: 20, accuracy: High
        $x_10_2 = {49 8b 1c c8 49 89 c1 48 b8 0b d7 a3 70 3d 0a d7 a3 49 89 d2 48 f7 eb 48 01 da 48 c1 fa 05 49 89 db 48 c1 fb 3f 48 29 da 90 48 83 fa 05 7c}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_KK_2147977266_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.KK!MTB"
        threat_id = "2147977266"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {89 d0 41 0f af c3 83 e8 3d 41 32 44 10 ff 83 f0 5a 0f b6 c0 66 89 44 51 fe 49 39 d1}  //weight: 20, accuracy: High
        $x_10_2 = {66 c7 84 24 ?? 00 00 00 4c 00 66 c7 84 24 ?? 00 00 00 4f 00 66 c7 84 24 ?? 00 00 00 43 00 66 c7 84 24 ?? 00 00 00 41 00 66 c7 84 24 ?? 00 00 00 4c 00 66 c7 84 24 ?? 00 00 00 41 00 66 c7 84 24 ?? 00 00 00 50 00 66 c7 84 24 ?? 00 00 00 50 00 66 c7 84 24 ?? 00 00 00 44 00 66 c7 84 24 ?? 00 00 00 41 00 66 c7 84 24 ?? 00 00 00 54 00 66 c7 84 24 ?? 00 00 00 41 00}  //weight: 10, accuracy: Low
        $x_5_3 = "zXIpRYHQX{TQXs\\PXj" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_PR_2147977561_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.PR!MTB"
        threat_id = "2147977561"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {83 e3 3f 0f b6 c0 41 0f b6 4c 0d 00 44 30 d1 48 8d 15 ?? ?? ?? ?? 32 0c 13 32 0c 28 44 30 f1 0f b6 c1 0f b6 04 28 8d 48 01 d2 c0 88 07 49 83 c1 03 48 ff c7 41 80 c2}  //weight: 5, accuracy: Low
        $x_3_2 = {89 f2 44 31 ca 8d 14 52 83 c2 0b 83 e2 3f 42 02 04 3a 30 d8 d2 c0 41 88 04 36 48 ff c6 45 01 d0}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_AA_2147977890_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.AA!MTB"
        threat_id = "2147977890"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {44 8a 0c 11 41 30 c1 45 0f b6 c9 c1 e8 08 43 33 04 88 48 ff c2 48 81 fa}  //weight: 11, accuracy: High
        $x_9_2 = {45 89 ca 45 89 cb 41 d1 eb 45 89 d9 41 81 f1 ?? ?? ?? ?? 41 f6 c2 01 45 0f 44 cb 41 ff c8}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_MY_2147978577_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.MY!MTB"
        threat_id = "2147978577"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "GtcU9bCd0ZwL-Ktpgvp/d5k_xr" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_ZZ_2147978600_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.ZZ"
        threat_id = "2147978600"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 83 ec 28 48 8d 0d ?? ?? ?? ?? 48 8d 15 ?? ?? ?? ?? 4c 8d 05 ?? ?? ?? ?? 45 31 c9 e8 ?? ?? ?? ?? b0 01 48 83 c4 28 c3}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_ZY_2147978602_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.ZY"
        threat_id = "2147978602"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 8d 4c 24 30 31 d2 ff d0 48 89 05 ?? ?? ?? ?? 48 85 c0 74 3d 48 83 3d ?? ?? ?? ?? 00 74 33 48 83 3d ?? ?? ?? ?? 00 74 29 e8 ?? ?? ?? ?? 84 c0 74 20 e8 ?? ?? ?? ?? 84 c0 75 17 e8 ?? ?? ?? ?? 84 c0 74 0e e8 ?? ?? ?? ?? 84 c0 74 05 e8}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_AS_2147979430_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.AS!MTB"
        threat_id = "2147979430"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_8_1 = "h6efb1e0ab361cda1dd534e37e543789c" ascii //weight: 8
        $x_1_2 = "GetComputerNameExA" ascii //weight: 1
        $x_1_3 = "GetForegroundWindow" ascii //weight: 1
        $x_1_4 = "GetKeyboardLayoutNameW" ascii //weight: 1
        $x_1_5 = "OpenDesktopW" ascii //weight: 1
        $x_1_6 = "CreateDesktopW" ascii //weight: 1
        $x_1_7 = "BitBlt" ascii //weight: 1
        $x_1_8 = "GetUserNameA" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_AF_2147980334_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.AF!MTB"
        threat_id = "2147980334"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {44 89 d0 99 41 f7 f9 41 0f b6 04 10 40 00 f8 0f b6 c0 44 32 3c 28 44 89 d0 44 30 d8 40 88 7c 24 ?? 40 30 f8 30 c8 44 30 f8 0f b6 c0 0f b6 04 28 42 88 84 14}  //weight: 5, accuracy: Low
        $x_5_2 = {89 e8 99 41 f7 f9 89 f0 44 31 f8 42 0f b6 3c 2f 44 00 df 43 02 3c 2e 8d 04 40 83 c0 ?? 41 02 3c 10 83 e0 ?? 42 02 3c 20 40 30 df 40 d2 c7 40 88 bc 34 ?? ?? ?? ?? 48 ff c6 44 01 d5 48 81 fe}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_AR_2147980367_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.AR!MTB"
        threat_id = "2147980367"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b 44 24 44 48 98 ff 44 24 44 8b 4c 24 44 69 c9 ?? ?? ?? ?? 66 31 8c 44 ?? ?? ?? ?? 8b 44 24 44 83 f8}  //weight: 5, accuracy: Low
        $x_5_2 = {48 98 8b 4c 24 44 69 c9 ?? ?? ?? ?? c1 e9 18 30 4c 04 ?? 8b 44 24 44 83 f8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_AK_2147980402_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.AK!MTB"
        threat_id = "2147980402"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 44 24 30 ff 44 24 30 8b 44 24 30 89 c1 81 e1 95 36 2c 8e 41 89 c0 41 81 e0 6a c9 d3 71 0d 6a c9 d3 71 41 0f af c0 41 81 f0 6a c9 d3 71 44 0f af c1 44 01 c0 31 c2 8b 44 24 30 85 c0 74 c1}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_RF_2147980412_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.RF!MTB"
        threat_id = "2147980412"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {45 0f b6 44 30 02 41 83 c0 d0 45 0f b6 c0 4d 01 c8 44 0f b6 0c 18 45 31 c8 44 88 04 02 48 ff c0 48 3d 00 c4 03 00 7d 59}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_MX_2147980431_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.MX!MTB"
        threat_id = "2147980431"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 34 08 31 d6 4c 8d 04 80 44 31 c6 40 88 34 01 48 ff c0 48 39 c3 7f e7}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_DC_2147980459_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.DC!MTB"
        threat_id = "2147980459"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {75 7b 48 83 fa 04 72 75 45 0f b7 50 02 49 83 c0 04 c1 e6 0a 46 8d 1c 16 41 81 c3 00 24 a0 fc 44 89 de c1 ee 12 40 80 ce f0 40 88 30 44 89 de c1 ee 0c 40 80 e6 3f 40 80 ce 80 40 88 70 01 41 c1 eb 06 41 80 e3 3f 41 80 cb 80 44 88 58 02 41 80 e2 3f 41 80 ca 80 48 8d 70 04 44 88 50 03 4d 89 c3 48 01 c2 48 29 f2 48 89 f0 45 0f b7 13 4d 89 d8 66 45 85 d2 0f 85 06 ff ff ff eb 47 44 0f b7 c7 41 81 f8 00 dc 00 00 74 e0 48 83 fa 03 72 2f 41 89 f0 41 c1 e8 0c 41 80 c8 e0 44 88 00 c1 ee 06 40 80 e6 3f 40 80 ce 80 40 88 70 01 41 80 e2 3f 41 80 ca}  //weight: 10, accuracy: High
        $x_10_2 = {23 49 83 fc 02 72 1d 44 89 ea c1 ea 06 80 ca c0 88 10 41 80 e5 3f 41 80 cd 80 4c 8d 40 02 44 88 68 01 eb 70 45 89 e9 41 81 e1 00 fc 00 00 41 81 f9 00 d8 00 00 75 79 49 83 fc 04 72 73 0f b7 4a 02 48 83 c2 04 41 c1 e0 0a 41 01 c8 41 81 c0 00 24 a0 fc 45 89 c1 41 c1 e9 12 41 80 c9 f0 44 88 08 45 89 c1 41 c1 e9 0c 41 80 e1 3f 41 80 c9 80 44 88 48 01 41 c1 e8 06 41 80 e0 3f 41 80 c8 80 44 88 40 02 80 e1 3f 80 c9 80 4c 8d 40 04 88 48 03 48 89 d1 49 01 c4 4d 29 c4 4c 89 c0 44 0f b7 29 48 89 ca 66 45}  //weight: 10, accuracy: High
        $x_10_3 = "pOctNovDecUTCEET+00+01CATWATEATGMTHSTHDT-03-04-05ESTCSTCDTMSTMDT-02EDTASTADTPSTPDTNSTNDT+06+03+04+07IST+09+08IDT+12PKT+11KST+05JST+10-01-11-12-08-09+13CETBSTMSK-06+14StdDltnettrueeEp" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Remus_AT_2147980853_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.AT!MTB"
        threat_id = "2147980853"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {44 0f b6 04 10 41 c0 c0 ?? 44 88 04 02 48 ff c0 48}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_RMX_2147981145_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.RMX!MTB"
        threat_id = "2147981145"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {42 0f b6 04 02 31 d8 49 89 d1 48 c1 e2 05 4c 29 ca 31 c2 43 88 14 08 4c 89 ca eb be}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_YBA_2147981291_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.YBA!MTB"
        threat_id = "2147981291"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {46 88 1c 12 48 ff c0 48 3d ?? ?? ?? ?? 7d 17 4d 8b 14 c1 45 0f b6 1c 00 49 81 fa}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_YBA_2147981291_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.YBA!MTB"
        threat_id = "2147981291"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f b6 34 10 48 89 c7 48 c1 e7 05 48 29 c7 29 fe 83 c6 ?? 40 88 34 02 48 ff c0 48 3d}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_GL_2147981990_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.GL!MTB"
        threat_id = "2147981990"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f 95 c6 4f 8d 04 70 66 89 1f 48 83 c7 02 49 ff c3 4d 39 da 75 df 4c 29 d9 49 89 fa 41 83 f9 04 72 77 0f 1f 00 45 0f b7 08 45 31 d2 66 45 85 c9 41 0f 95 c2 4f 8d 1c 50 66 44 89 0f 47 0f b7 04 50 45 31 c9 66 45 85 c0 41 0f 95 c1 4f 8d 14 4b 66 44 89 47 02 47 0f b7 04 4b 45 31 c9 66 45 85 c0 41 0f 95 c1 4f 8d 1c 4a 66 44 89 47 04 47 0f b7 0c 4a 45 31 c0 66 45 85 c9 41 0f 95 c0 4c 8d 57 08 4f 8d 04 43 66 44 89 4f 06 4c 89 d7 48 83 c1 fc 75 91 eb 03 49}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_LA_2147982547_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.LA!MTB"
        threat_id = "2147982547"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4c 89 36 41 0f b6 0e b8 07 00 00 00 48 83 f9 7d 0f 87 59 09 00 00 49 8d 56 01 4d 63 44 8d 00 4d 01 e8 41 ff e0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_JS_2147982558_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.JS!MTB"
        threat_id = "2147982558"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {b9 19 75 da 42 e8 ?? ?? ?? ?? 48 89 05 ?? ?? ?? ?? b9 e8 8e 99 82 e8}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_AP_2147982839_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.AP!MTB"
        threat_id = "2147982839"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {4d 85 c0 74 ?? 48 8d 58 01 45 0f b6 00 48 39 da 73 ?? 44 88 84 24 ?? ?? ?? ?? 48 89 c8 48 89 d1 bf}  //weight: 11, accuracy: Low
        $x_9_2 = {0f b6 3c 08 40 88 3c 11 40 88 34 01 48 ff c2 48 ff c8 48 39 d0 7e ?? 48 39 da 0f 83 ?? ?? ?? ?? 0f b6 34 0a}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_PAHY_2147982932_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.PAHY!MTB"
        threat_id = "2147982932"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {01 c8 05 c0 00 00 00 b9 ea 0a 00 00 33 0d ?? ?? ?? ?? 66 89 05}  //weight: 2, accuracy: Low
        $x_2_2 = {35 28 cc 00 00 b9 99 d8 00 00 33 0d ?? ?? ?? ?? 66 89 05}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_NG_2147983158_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.NG!MTB"
        threat_id = "2147983158"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 44 24 30 ff 44 24 30 8b 44 24 30 69 c0 1b 43 0b 10 31 c2 8b 44 24 30 85 c0 74 e4}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_YBC_2147983171_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.YBC!MTB"
        threat_id = "2147983171"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {44 0f b6 04 10 49 89 c1 49 c1 e1 05 49 29 c1 45 29 c8 41 83 c0 ?? 44 88 04 02 48 ff c0 0f 1f 80 00 00 00 00 48 3d}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_YBE_2147983172_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.YBE!MTB"
        threat_id = "2147983172"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {0f b6 14 01 c0 c2 06 88 14 08 48 ff c1 48 81 f9}  //weight: 10, accuracy: High
        $x_1_2 = {0f b6 14 01 48 6b d9 1d 8d 14 1a 8d 52 06 88 14 08 48 ff c1}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_YBS_2147983173_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.YBS!MTB"
        threat_id = "2147983173"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {8b 44 24 2c 48 98 ff 44 24 2c 8b 4c 24 2c 69 c9 71 80 ff ff 66 31 4c 44 30 8b 44 24 2c}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_ZX_2147983226_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.ZX"
        threat_id = "2147983226"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {84 1b 10 48 d3 fa f7 e2 c3 c8 3d a2 25 d6 13 74 d6 23 e3 19 69 0f 33 ea 7a 6b be 35 2b f2 ec f8 15 9d 47 3c 55 73 8e 22 e2 2f e7 77 36 75 77 4b 05 ca d6 43 c7 78 01 20 d4 e5 3a bf 16 f8 5d 8f 7f 87 ed 22 8e 3d 39 10}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_ZW_2147983227_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.ZW"
        threat_id = "2147983227"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 83 ec 10 4c 89 14 24 4c 89 5c 24 08 4d 31 db 4c 8d 54 24 18 49 29 c2 4d 0f 42 da 65 4c 8b 1c 25 10 00 00 00 4d 39 da 73 15 66 41 81 e2 00 f0 4d 8d 9b 00 f0 ff ff 45 84 1b 4d 39 da 72 f1 4c 8b 14 24 4c 8b 5c 24 08 48 83 c4 10 c3}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_RA_2147983292_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.RA!MTB"
        threat_id = "2147983292"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "gWHoYoSw8DQFMJTyawIB" ascii //weight: 1
        $x_1_2 = {9e db 27 b3 a0 bc c8 58 e4 0b 5b 80 e5 6d 8c f7 b5 bb c3 ff 5b 5f d9 df e7 a3 7f 01 3f 03 89 8f 97 d3 2f 33 46 fb}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_BN_2147983436_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.BN!MTB"
        threat_id = "2147983436"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "rMy-4NIBWyr-65YDO5pAIdduq9BSM0t9ZfX7Fvy309cXy05Jl" ascii //weight: 1
        $x_1_2 = "PTr-dhSHLrX0XWSnrmf31s_19CbibI24WEhS5np8yKkFdxeJvphaVJQjnX" ascii //weight: 1
        $x_1_3 = "generate code uses this module been deprecated while" ascii //weight: 1
        $x_2_4 = "internal 2-pass ratecontrol second pass three-pass encoding" ascii //weight: 2
        $x_1_5 = "UvJ0312eXy-C_ahfdZ1mp_Y_7Hf4BUc-gbg-RMqCTZ_C_x8l4W3vE92nnt6gSp_U" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_B_2147983437_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.B!MTB"
        threat_id = "2147983437"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {4c 8b 04 fa 4d 89 c1 49 d1 f8 4d 31 c1 4c 89 0c fb 45 31 c0 66 90 e9 ?? ?? ?? ?? 4c 8b ?? ?? ?? ?? 00 00 4d 89 04 f9}  //weight: 30, accuracy: Low
        $x_20_2 = "Q-A6FTFdIDoJ0b8nbOmx" ascii //weight: 20
        $x_20_3 = "WxNcR1CuSDBgcr0xYK2I" ascii //weight: 20
        $x_20_4 = "G6PriO2leh6TxN1uQQeP" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_20_*))) or
            ((1 of ($x_30_*) and 1 of ($x_20_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Remus_DN_2147983667_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.DN!MTB"
        threat_id = "2147983667"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_2 = "IsProcessorFeaturePresent" ascii //weight: 1
        $x_1_3 = {41 f6 d1 44 32 0a 41 f6 d1}  //weight: 1, accuracy: High
        $x_2_4 = {83 e2 07 8a 94 14 ?? ?? ?? ?? 30 11 48 ff c1 31 d2 48 3b c8 0f}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_YBQ_2147983871_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.YBQ!MTB"
        threat_id = "2147983871"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {8b 44 24 2c 48 98 ff 44 24 2c 8b 4c 24 2c 69 c9 ?? ?? ?? ?? 66 31 4c 44 30 8b 44 24 2c 83 f8 04 72 de}  //weight: 11, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_AJ_2147983889_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.AJ!MTB"
        threat_id = "2147983889"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {48 f7 e9 48 01 ca 48 c1 fa ?? 4c 8d 3c 92 49 d1 e7 4c 29 f9 48 83 f9}  //weight: 11, accuracy: Low
        $x_9_2 = {4e 8b 24 d2 4d 89 e5 49 f7 dc 49 ff c2 49 ff c1 4d 85 ed 4d 0f 4c ec 49 89 c4 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 49 89 d7 49 f7 ed 48 c1 fa 05 49 c1 fd ?? 4c 29 ea 48 01 d1 4c 89 e0 4c 89 fa}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_CX_2147983997_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.CX!MTB"
        threat_id = "2147983997"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 63 c9 8b 54 24 2c 41 89 d0 41 81 e0 31 14 00 00 41 89 d1 81 ca 31 14 00 00 41 0f af d0 41 81 f0 31 14 00 00 41 81 e1 ce eb 00 00 45 0f af c8 44 01 ca 66 31 54 4c 30 8b 4c 24 2c}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_AY_2147984035_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.AY!MTB"
        threat_id = "2147984035"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8a 14 08 80 f2 71 88 54 04 ?? 48 ff c0 48 83 f8}  //weight: 10, accuracy: Low
        $x_5_2 = {41 89 c0 41 83 e0 07 41 89 c1 41 c1 e9 03 4e 63 14 89 49 01 ca 4e 63 0c 8a 49 01 d1 47 8a 0c 08 47 32 0c 10 44 88 4c 04 ?? 48 ff c0 48 83 f8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_PE_2147985053_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.PE!MTB"
        threat_id = "2147985053"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {44 31 df 41 32 3c 14 41 30 3a 41 81 c3 ?? ?? ?? ?? 83 c6 ?? 49 83 c0 ?? 49 ff c2 49 81 f8}  //weight: 2, accuracy: Low
        $x_3_2 = {0f b6 d2 44 0f b6 14 03 44 32 14 0b 44 32 14 13 89 c8 99 41 f7 ff 41 0f b6 04 14 44 00 c0 44 30 d0 88 04 0b 41 80 c0}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_YBB_2147985672_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.YBB!MTB"
        threat_id = "2147985672"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f b6 34 10 49 89 c0 49 c1 e0 05 49 29 c0 44 29 c6 83 c6 ?? 40 88 34 02 48 ff c0 48 3d}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_YBR_2147985673_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.YBR!MTB"
        threat_id = "2147985673"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {0f b6 14 01 c0 c2 07 88 14 08 48 ff c1 48 81 f9 87 b3 04 00 7c ea}  //weight: 10, accuracy: High
        $x_1_2 = {0f b6 14 01 d0 c2 88 14 08 48 ff c1 48}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Remus_DD_2147985705_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Remus.DD!MTB"
        threat_id = "2147985705"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {20 0a 07 00 2e 53 7c 21 3a 60 30 2b 29 4c 4d 5d 5b 3c 2f 3d 7b 7d 5f 25 78 25 64 69 29 2c 20 29 28 3a 20 4c 6c 4c 74 4c 75 4d 6e 22 0a 32 35 4d 20 20 5b 28 22 22 29 29 20 29 0a 20 40 73 20 2d}  //weight: 10, accuracy: High
        $x_10_2 = "ambda=%d (pos[%d]) density=%d (pos[%d]) bwt_runs=%d (pos[%d]) interval=[%d,%d] (pos[%d]) ov" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

