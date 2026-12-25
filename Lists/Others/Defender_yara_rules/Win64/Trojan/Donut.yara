rule Trojan_Win64_Donut_CIK_2147798636_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.CIK!MTB"
        threat_id = "2147798636"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 45 fc 89 c1 83 c0 01 89 45 fc 48 8b 45 10 48 01 c8 0f b7 08 66 89 4d f6 8b 45 f8 c1 e8 08 8b 4d f8 c1 e1 18 09 c8 0f b7 4d f6 01 c1 8b 45 f8 31 c8 89 45 f8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_API_2147798637_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.API!MTB"
        threat_id = "2147798637"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 45 e4 48 63 c0 48 8b 4d e8 48 01 c1 8b 45 e4 48 63 c0 48 8b 55 10 48 01 c2 8b 45 e4 48 89 4d d8 8b 4d f4 48 89 55 d0 99 f7 f9 48 63 d2 48 8b 45 f8 48 01 d0 48 8b 4d d0 0f be 09 0f be 10 31 d1 48 8b 45 d8 88 08}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_AB_2147812527_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.AB!MTB"
        threat_id = "2147812527"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 b8 04 00 00 00 41 8b 04 0b 31 01 48 8d 49 04 49 83 e8 01}  //weight: 1, accuracy: High
        $x_2_2 = {41 03 ca 41 03 c0 41 c1 c2 05 44 33 d1 41 c1 c0 08 44 33 c0 c1 c1 10 41 03 c2 41 03 c8 41 c1 c2 07 41 c1 c0 0d 44 33 d0 44 33 c1 c1 c0 10 48 83 ef 01}  //weight: 2, accuracy: High
        $x_1_3 = {cf ce 7f 31 3a ce 0c 73 7a 82 fc}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_1_*))) or
            ((1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Donut_NQ_2147823591_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.NQ!MTB"
        threat_id = "2147823591"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {99 f7 f9 48 63 d2 48 8d 05 ?? ?? ?? ?? 48 01 d0 48 8b 4d e0 0f be 09 0f be 10 31 d1 48 8b 45 e8 88 08}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_MA_2147849240_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.MA!MTB"
        threat_id = "2147849240"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 63 50 44 48 8b 48 60 46 8b 0c 11 49 83 c2 04 44 0f af 48 40 48 8b 48 68 45 8b c1 41 c1 e8 08 44 88 04 0a ff 40 44}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_C_2147906065_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.C!MTB"
        threat_id = "2147906065"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_7_1 = {48 83 ec 20 65 48 8b 04 25 30 00 00 00 49 8b f8 48 8b f2 48 8b e9 45 33 d2 4c 8b 48 60 49 8b 41}  //weight: 7, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_ND_2147933072_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.ND!MTB"
        threat_id = "2147933072"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {49 8b 06 48 85 c0 74 ?? 48 89 f9 ff d0 49 8b 56 08 48 85 d2 74 ?? 4d 8b 46 10 48 89 f9 e8 3b 0c 00 00 ba 18 00 00 00}  //weight: 3, accuracy: Low
        $x_1_2 = {e9 1f 0c 00 00 48 89 c3 49 8b 56 08 48 85 d2 74 ?? 4d 8b 46 10 48 89 f9 e8 07 0c 00 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_MKV_2147942982_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.MKV!MTB"
        threat_id = "2147942982"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 8b c3 83 e0 0f 0f b6 04 08 30 04 1f 48 ff c3 49 3b de 72 ?? 4c 8d 4c 24 48 41 b8 20 00 00 00 49 8b d6 48 8b cf ff 15}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_ZID_2147943831_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.ZID!MTB"
        threat_id = "2147943831"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {4c 2b c2 41 8b cf 41 2b c9 0f 1f 40 00 42 0f b6 04 02 30 02 48 8d 52 01 48 83 e9 01 75 ef 4d 63 c7 48 8b d7 48 8d 8c 24 ?? ?? ?? ?? e8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_SLAO_2147946331_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.SLAO!MTB"
        threat_id = "2147946331"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 83 4a f7 ff 66 c7 42 ff 00 0a 44 89 72 03 66 c7 42 2f 00 0a c6 42 31 0a 44 89 72 47 44 88 72 43 48 8b 05 21 c9 14 00 48 83 c2 58 48 8d 4a f7 48 05 00 0b 00 00}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_PGD_2147947317_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.PGD!MTB"
        threat_id = "2147947317"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b6 84 04 ?? ?? ?? ?? 32 04 16 31 cf c0 ?? ?? 83 c1 ?? 41 89 f8 44 31 c0 88 04 16 48 83 c2 01 48 81 fa ?? ?? ?? ?? 75}  //weight: 5, accuracy: Low
        $x_5_2 = {0f b6 84 04 ?? ?? ?? ?? 32 04 13 31 ce c0 ?? ?? 83 c1 ?? 41 89 f0 44 31 c0 88 04 13 48 83 c2 01 48 81 fa ?? ?? ?? ?? 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Donut_PDN_2147951283_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.PDN!MTB"
        threat_id = "2147951283"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 32 04 17 48 c1 e9 ?? d0 c8 41 89 ca 44 31 c0 41 83 c0 ?? 41 c1 e2 ?? 41 88 04 17 41 29 ca 89 d1 44 29 d1 48 63 c9 32 84 0c ?? ?? ?? ?? 41 88 04 17 48 83 c2 ?? 48 81 fa ?? ?? ?? ?? 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_PDO_2147951331_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.PDO!MTB"
        threat_id = "2147951331"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {99 41 f7 f9 41 31 f2 44 01 ee 46 88 14 1b 48 63 d2 45 32 14 10 46 88 14 1b 49 83 c3 01 49 39 fb 75}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_DRZ_2147952086_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.DRZ!MTB"
        threat_id = "2147952086"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {0f b6 0c 38 48 8d 40 01 80 f1 fb 88 48 ff 48 83 eb 01 75 ec}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_GDZ_2147959367_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.GDZ!MTB"
        threat_id = "2147959367"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {bb 03 00 00 00 48 8b 35 ?? ?? ?? ?? b9 00 00 00 00 ff d6 4d 89 e4 4d 89 ed 83 eb}  //weight: 5, accuracy: Low
        $x_5_2 = {41 b9 40 00 00 00 41 b8 00 30 00 00 ba 00 02 00 00 b9 00 00 00 00 ff 15 ?? ?? ?? ?? 48 89 c6}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_SX_2147961696_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.SX!MTB"
        threat_id = "2147961696"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 8d 54 24 78 48 83 7d 90 0f 48 0f 47 54 24 78 4c 89 6c 24 20 4c 8d 4c 24 34 44 8b 45 88 49 8b 4c 24 08 ff 15 ?? ?? ?? ?? 48 8b 55 90 48 83 fa 0f 76}  //weight: 20, accuracy: Low
        $x_5_2 = {4d 8b c6 4c 2b c7 49 ff c0 48 2b cf 49 3b c8 4c 0f 42 c1 48 8d 54 24 ?? 48 83 7c 24 ?? 0f 48 0f 47 54 24 ?? 48 03 d7 48 8d 4c 24}  //weight: 5, accuracy: Low
        $x_15_3 = "[YYSharp]" ascii //weight: 15
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_PAA_2147963172_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.PAA!MTB"
        threat_id = "2147963172"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 89 c1 81 e1 ff ff 0f 00 41 0f b6 0c 09 30 0c 02 48 83 c0 01 49 39 c0 75 e6}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_AHA_2147967541_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.AHA!MTB"
        threat_id = "2147967541"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 89 c2 83 e2 ?? 41 0f b6 14 11 41 32 14 00 88 14 07 48 83 c0 ?? 48 3d ?? ?? ?? ?? 75}  //weight: 30, accuracy: Low
        $x_20_2 = "xor_key" ascii //weight: 20
        $x_10_3 = "payload" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_SXA_2147967844_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.SXA!MTB"
        threat_id = "2147967844"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {49 8b c1 49 f7 e0 49 8b c0 48 2b c2 48 d1 e8 48 03 c2 48 c1 e8 06 48 6b c0 62 49 8b c8 48 2b c8 80 c1 3a 42 30 0c 07 49 ff c0 4c 3b c3 72 d1}  //weight: 30, accuracy: High
        $x_20_2 = {80 75 f1 36 80 75 f2 37 80 75 f3 38 80 75 f4 39 80 75 f5 3a 80 75 f6 3b 80 75 f7 3c}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_PAB_2147967984_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.PAB!MTB"
        threat_id = "2147967984"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8b 45 fc 48 8b 4d 10 48 01 c1 8b 45 fc 48 89 4d f0 8b 4d 28 31 d2 f7 f1 48 8b 45 20 48 01 d0 48 8b 4d f0 0f b6 09 0f b6 10 31 d1 48 8b 45 f0 88 08}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_DX_2147971763_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.DX!MTB"
        threat_id = "2147971763"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {8d 4e ff 83 e1 1e 0f b6 94 0d a0 50 05 00 89 f1 83 e1 1f 0f b6 8c 0d a0 50 05 00 32 54 35 cf 32 4c 35 d0 88 54 30 ff 88 0c 30 48 83 c6 02}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_KK_2147980151_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.KK!MTB"
        threat_id = "2147980151"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {40 0f be ed 45 89 fc 41 c1 e7 05 41 31 ec 41 01 ef 45 01 e7 41 0f b6 2e 49 ff c6 40 84 ed}  //weight: 20, accuracy: High
        $x_10_2 = {0f be db 89 fd c1 e7 05 31 dd 01 df 01 ef 0f b6 1e 48 ff c6 84 db}  //weight: 10, accuracy: High
        $x_5_3 = {40 0f be ed 44 89 eb 41 c1 e5 05 31 eb 41 01 ed 41 01 dd 41 0f b6 2c 24 49 ff c4 40 84 ed}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_AZ_2147983309_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.AZ!MTB"
        threat_id = "2147983309"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {48 8b 94 24 ?? ?? ?? ?? 48 31 c2 48 83 c0 ?? 48 89 94 24}  //weight: 11, accuracy: Low
        $x_9_2 = {48 31 d0 49 83 c2 ?? 48 0f af c1 48 89 c2 41 0f b6 02 84 c0 75}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Donut_DM_2147985262_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Donut.DM!MTB"
        threat_id = "2147985262"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 0f 44 d0 48 8d 0c d1 48 8b 04 08 48 b9 5d 44 e3 6d b7 a2 c0 bd 48 01 c8 ff e0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

