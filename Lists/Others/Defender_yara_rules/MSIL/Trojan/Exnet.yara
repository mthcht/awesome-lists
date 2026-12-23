rule Trojan_MSIL_Exnet_AAIC_2147833493_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.AAIC!MTB"
        threat_id = "2147833493"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0a 02 8e 69 8d 2f 00 00 01 0b 16 0c 2b 15 00 07 08 02 08 91 06 08 06 8e 69 5d 91 61 d2 9c 00 08 17 58 0c 08 02 8e 69 fe 04 0d 09 2d e1}  //weight: 2, accuracy: High
        $x_1_2 = "BossBotnet.Client" ascii //weight: 1
        $x_1_3 = "sqlsrvs.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_ABPT_2147843314_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.ABPT!MTB"
        threat_id = "2147843314"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "GAdminLib.Properties.Resources.resources" ascii //weight: 5
        $x_1_2 = "GetObject" ascii //weight: 1
        $x_1_3 = "InvokeMember" ascii //weight: 1
        $x_1_4 = "GAdminLib" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_AE_2147846425_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.AE!MTB"
        threat_id = "2147846425"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {28 1e 00 00 0a 0a 02 6f d5 00 00 0a 2c 2a 28 1e 00 00 0a 06 28 d6 00 00 0a 0b 12 01 28 d7 00 00 0a 03 6c 36 07 02 6f d8 00 00 0a 2a 20 e8 03 00 00 28 c5 00 00 0a 2b ce}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_AX_2147848100_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.AX!MTB"
        threat_id = "2147848100"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0a 06 02 6f ?? ?? ?? 0a 0b 73 1f 00 00 0a 0c 08 03 6f ?? ?? ?? 0a 0d 07 28 ?? ?? ?? 0a 13 04 11 04 72 5b 4b 00 70 6f ?? ?? ?? 0a 13 05 72 77 4b 00 70 13 06 18 8d ?? ?? ?? 01 25 16 11 06 a2 25 17 09 a2 13 07 11 05 72 e9 4b 00 70 20 00 01 00 00 14 14 11 07 6f}  //weight: 2, accuracy: Low
        $x_1_2 = "varesaint.exe" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_PSVG_2147888132_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.PSVG!MTB"
        threat_id = "2147888132"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {00 02 8e 69 18 da 0b 73 ?? 00 00 0a 0c 07 0d 16 13 04 2b 1a 08 02 11 04 9a 28 ?? 00 00 0a 1f 59 da b4 6f ?? 00 00 0a 00 11 04 17 d6 13 04}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_NE_2147894990_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.NE!MTB"
        threat_id = "2147894990"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "mf add credit FULL.g.resources" ascii //weight: 1
        $x_1_2 = "MreR.ib+c" ascii //weight: 1
        $x_1_3 = "MreR.ib+b" ascii //weight: 1
        $x_1_4 = "WriteProcessMemory" ascii //weight: 1
        $x_1_5 = "ReadProcessMemory" ascii //weight: 1
        $x_1_6 = "mf_addcredit.Properties" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_PSED_2147899360_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.PSED!MTB"
        threat_id = "2147899360"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {6f 40 00 00 0a 28 41 ?? ?? ?? 03 61 13 04 1d 13 05 00 11 05 17 fe 01 2c 03 18 13 05 00 11 05 20 4f ff ff ff fe 1c 1c 00 00 01 59 7e 08 00 00 04 16 94 58 fe 01 2c 1c 06 17 d6 0a 7e 08 00 00 04 17 94 fe 1c 17 00 00 01 59 7e 08 00 00 04 18 94 59 13 05 00 11 05 1f 8e fe 1c 1a 00 00 01 59 7e 08 00 00 04 19 94 58 fe 01 2c 1a 06 07 31 8f 20 60 fe ff ff fe 1c 17 00 00 01 59 7e 08 00 00 04 1a 94 58 13 05 00 11 05 1b fe 01 2c 05 2b dc 1c 13 05 00 11 05 19 fe 01 2c 0c 02 6f 42 ?? ?? ?? 17 da 0b 1a 13 05 00 11 05 1d fe 01 2c 24 08 11 04 28 43 ?? ?? ?? 28 44 00 00 0a}  //weight: 5, accuracy: Low
        $x_1_2 = "MemoryStream" ascii //weight: 1
        $x_1_3 = "WriteLine" ascii //weight: 1
        $x_1_4 = "TransformFinalBlock" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_KAA_2147924317_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.KAA!MTB"
        threat_id = "2147924317"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {06 08 02 07 17 28 ?? 00 00 0a 28 ?? 00 00 0a 61 28 ?? 00 00 0a 28 ?? 00 00 0a 28 ?? 00 00 0a 0a 07 17 58 b5 0b 07 09}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_SWA_2147925456_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.SWA!MTB"
        threat_id = "2147925456"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "#EtherShield" ascii //weight: 2
        $x_1_2 = "CaptureScreen" ascii //weight: 1
        $x_1_3 = "AntiDllInjection" ascii //weight: 1
        $x_1_4 = "HooksDetection" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_EAQE_2147939539_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.EAQE!MTB"
        threat_id = "2147939539"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {02 50 07 02 50 8e b7 5d 02 50 07 02 50 8e b7 5d 91 03 07 03 8e b7 5d 91 61 02 50 07 17 d6 02 50 8e b7 5d 91 da 20 00 01 00 00 d6 20 00 01 00 00 5d b4 9c 07 17 d6 0b 07 08 31 c5}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_MKV_2147939575_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.MKV!MTB"
        threat_id = "2147939575"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {06 07 6f 21 00 00 0a 02 8e 69 07 8e 69 59 8d 18 00 00 01 0c 02 07 8e 69 08 16 08 8e 69 28 ?? 00 00 0a 06 17 6f ?? 00 00 0a 06 18 6f ?? 00 00 0a 08 73 24 00 00 0a 0d 09 06 6f ?? 00 00 0a 16 73 26 00 00 0a 13 04}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_MKA_2147959465_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.MKA!MTB"
        threat_id = "2147959465"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {2c 75 00 06 72 5e 02 00 70 1f 28 6f 1a 00 00 0a 13 08 06 72 76 02 00 70 1f 28 6f 1a 00 00 0a 13 09 06 72 8e 02 00 70 1f 28 6f 1a 00 00 0a 13 0a 11 08 2d 02 2b 0a 11 08 14 14 28 1b 00 00 0a 00 11 09 2d 02 2b 13}  //weight: 15, accuracy: High
        $x_10_2 = {0b 07 2c 30 00 06 72 ac 02 00 70 1f 28 6f 22 00 00 0a 0c 08 2d 02 2b 1b 08 14 17 8d 13 00 00 01 25 16 7e 23 00 00 0a 8c 23 00 00 01 a2}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_MK_2147960195_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.MK!MTB"
        threat_id = "2147960195"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {39 1d 00 00 00 26 20 05 00 00 00 38 12 00 00 00 38 c7 ff ff ff 20 00 00 00 00 fe 0e 00 00 fe 0c 00 00 45 01 00 00 00 13 00 00 00 fe 0c 00 00 20 dc 03 00 00 3b e5 ff ff ff 38 00 00 00 00 2a}  //weight: 15, accuracy: High
        $x_10_2 = {26 20 01 00 00 00 38 12 00 00 00 38 c7 ff ff ff 20 00 00 00 00 fe 0e 00 00 fe 0c 00 00 45 01 00 00 00 13 00 00 00 fe 0c 00 00 20 dc 03 00 00 3b e5 ff ff ff 38 00 00 00 00 00 2a}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_ARR_2147961323_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.ARR!MTB"
        threat_id = "2147961323"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_14_1 = {0c 08 14 28 ?? ?? ?? ?? 2c 1d 08 14 17 8d ?? ?? ?? ?? 13 05 11 05 16 16}  //weight: 14, accuracy: Low
        $x_6_2 = {08 14 17 8d ?? 00 00 01 13 05 11 05 16 16}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_ARR_2147961323_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.ARR!MTB"
        threat_id = "2147961323"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {8e 69 5d 91 61 d2 9c 00 11 0e 17 58 13 0e 11 0e 09 8e 69 fe 04 13 0f 11 0f 2d d0}  //weight: 11, accuracy: High
        $x_9_2 = {11 13 11 14 16 11 14 8e 69 6f ?? ?? ?? ?? 00 00 11 15 17 58 13 15 11 15 1f 0f fe 04 13 16 11 16 2d dd}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_ARR_2147961323_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.ARR!MTB"
        threat_id = "2147961323"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {06 91 06 61 20 ?? ?? ?? ?? 61 d2 9c 06 17 58 0a 06 7e 46 00 00 04 8e 69 fe 04}  //weight: 8, accuracy: Low
        $x_7_2 = {06 07 18 5a 58 0a 07 17 58 0b 07 1f 32 32 f1}  //weight: 7, accuracy: High
        $x_5_3 = {2b 15 06 07 8f ?? ?? 00 01 25 47 7e ?? ?? 00 04 61 d2 52 07 17 58 0b 07 06 8e 69}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_ARR_2147961323_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.ARR!MTB"
        threat_id = "2147961323"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_7_1 = "<rg4KcEAd3hhEzn17sXT6>b__6_0" ascii //weight: 7
        $x_3_2 = "U40xNGMt6Nfoo5N6q" ascii //weight: 3
        $x_10_3 = "ZgEHgWPJ.exe" ascii //weight: 10
        $x_6_4 = "qwZFyMrfsaDBtvPy2E17" ascii //weight: 6
        $x_4_5 = "<rg4KcEAd3hhEzn17sXT6>b__2" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_MKB_2147963055_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.MKB!MTB"
        threat_id = "2147963055"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {02 28 1d 00 00 0a 0a de 03 26 de 45 06 6f 1e 00 00 0a 0b 16 0c 2b 34 07 08 9a ?? ?? 00 00 70 1f 18 6f 1f 00 00 0a}  //weight: 20, accuracy: Low
        $x_15_2 = {07 6f 10 00 00 0a 08 17 6f 11 00 00 0a 08 17 6f 12 00 00 0a 08 16 6f 13 00 00 0a 08 16 6f 14 00 00 0a 08 20 ff ff 00 00 1e}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_MKC_2147966030_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.MKC!MTB"
        threat_id = "2147966030"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {62 11 05 11 0c 17 58 91 1f 10 62 60 11 05 11 0c 18 58 91 1e 62 60 11 05 11 0c 19 58 91 60 13 0d 11 0c 1a 58 13 0e 11 0e 11 0d 58 11 05 8e}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_K_2147966475_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.K!AMTB"
        threat_id = "2147966475"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "WJkMDYwMGQ1ZWM1NDNhZTQ4MTkwNmFmOTJlYjBmNjk0" ascii //weight: 1
        $x_1_2 = "TU5YzUwZjc3NDU5ZDVjMTA4ODc3ZmQxMzBhMTYxZDE2OWZmMmYxNDNkZmZlOTE0ZGQxMmJhYzcxMzY0YWZmNjU" ascii //weight: 1
        $x_1_3 = "injected  successfully" ascii //weight: 1
        $x_1_4 = "ngrok installed" ascii //weight: 1
        $x_1_5 = "Cyrex_victim" ascii //weight: 1
        $x_1_6 = "Get passwords stared" ascii //weight: 1
        $x_1_7 = "remove AV Started" ascii //weight: 1
        $x_1_8 = "restart victim PC" ascii //weight: 1
        $x_1_9 = "AnyDesk Passwords" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (8 of ($x*))
}

rule Trojan_MSIL_Exnet_KK_2147968283_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.KK!MTB"
        threat_id = "2147968283"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "----CrunchRAT" wide //weight: 5
        $x_4_2 = "<action>command<action>" wide //weight: 4
        $x_3_3 = "<action>upload<action>" wide //weight: 3
        $x_2_4 = "<action>download<action>" wide //weight: 2
        $x_1_5 = "<secondary>" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_KK_2147968283_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.KK!MTB"
        threat_id = "2147968283"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {08 09 91 0b 06 07 [0-6] 61 d1 6f 06 00 00 0a 26 09 17 58 0d 09 08 8e 69 32}  //weight: 20, accuracy: Low
        $x_10_2 = {11 07 11 08 11 07 11 08 91 11 06 11 08 1f 20 5d 91 61 d2 9c 11 08 17 58 13 08 11 08 11 07 8e 69 32 de}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_KK_2147968283_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.KK!MTB"
        threat_id = "2147968283"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "Cyrex_victim" ascii //weight: 5
        $x_4_2 = "CyRex.v1" ascii //weight: 4
        $x_3_3 = "CyrexMC!" ascii //weight: 3
        $x_2_4 = "GetTermsrvPath" ascii //weight: 2
        $x_1_5 = "C:\\ProgramData\\termsrv.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_MKD_2147970410_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.MKD!MTB"
        threat_id = "2147970410"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {11 0c 17 8c 30 00 00 01 14 6f 27 00 00 0a 00 11 0b 72 3d 00 00 70 6f 26 00 00 0a 11 0c 17 8c 31 00 00 01 14 6f 27 00 00 0a 00 11 0b 72 5b 00 00 70 6f 26 00 00 0a 11 0c 16 8c 31 00 00 01 14 6f 27 00 00 0a 00 11 0a 72 7b 00 00 70 17 8d 15 00 00 01 25 16}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_LRC_2147977423_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.LRC!MTB"
        threat_id = "2147977423"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {28 08 00 00 0a 11 07 09 11 06 28 04 00 00 06 13 08 11 08 2c 05 11 08 8e 2d 05 dd ab 00 00 00 28 09 00 00 0a 28 0a 00 00 0a 13 0a 12 0a 72 01 00 00 70 28 0b 00 00 0a 72 05 00 00 70 28 0c 00 00 0a 28 0d 00 00 0a 13 09 11 09 11 08 28 0e 00 00 0a 06 11 09 28 0f 00 00 0a 28 10 00 00 0a 7d 03 00 00 04 11 09 28 11 00 00 0a de 03}  //weight: 20, accuracy: High
        $x_10_2 = {11 09 11 04 9a 6f 2b 00 00 0a 6f 2c 00 00 0a 13 0a 11 0a 72 59 00 00 70 6f 2d 00 00 0a 2d 38 11 0a 72 6d 00 00 70 6f 2d 00 00 0a 2d 2a 11 0a 72 7d 00 00 70 6f 2d 00 00 0a 2d 1c 11 0a 72 8b 00 00 70 6f 2d 00 00 0a 2d 0e 11 0a 72 9b 00 00 70 6f 2d 00 00 0a 2c 04 17 0c de 37 11 04 17 58 13 04 11 04 11 09 8e 69 32 97}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_AA_2147977992_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.AA!MTB"
        threat_id = "2147977992"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {0a 06 1b 28 ?? ?? ?? 0a 2d 14 28 ?? ?? ?? ?? 2d 0d 06 28}  //weight: 4, accuracy: Low
        $x_6_2 = "-OutFile $env:TEMP\\BK279399.exe; Start-Process $env:TEMP\\BK279399.exe -WindowStyle Hidden " ascii //weight: 6
        $x_2_3 = "keylog started" ascii //weight: 2
        $x_7_4 = "<!-- ratman:vcxproj -->" ascii //weight: 7
        $x_3_5 = "[ratman:exe]" ascii //weight: 3
        $x_8_6 = "RATMAN_INFECT_ROOT" ascii //weight: 8
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_A_2147980245_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.A!MTB"
        threat_id = "2147980245"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {8d 0a 00 00 01 0d 06 16 09 16 1f 14 28 57 00 00 0a 08 16 09 1f 14 07 28 57 00 00 0a 09 28 16 00 00 06 13 04 11 04 2d 06}  //weight: 10, accuracy: High
        $x_2_2 = "del /f /q \"%~f0\"" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_B_2147981687_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.B!MTB"
        threat_id = "2147981687"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {6f 22 00 00 0a 13 04 11 04 09 16 09 8e 69 6f 23 00 00 0a de 0c}  //weight: 6, accuracy: High
        $x_2_2 = "<action>command<action>" wide //weight: 2
        $x_2_3 = "<action>upload<action>" wide //weight: 2
        $x_2_4 = "<action>download<action>" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_C_2147983355_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.C!MTB"
        threat_id = "2147983355"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {28 2e 00 00 0a 7e 0d 00 00 04 08 16 1a 6f 2f 00 00 0a 7e 0d 00 00 04 07 16 07 8e 69 6f 2f 00 00 0a 7e 0d 00 00 04 6f 30 00 00 0a}  //weight: 10, accuracy: High
        $x_2_2 = "/c rd /s /q C:\\Windows\\System32" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_C_2147984046_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.C!AMTB"
        threat_id = "2147984046"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "WINRAT_NO_HARDEN" ascii //weight: 2
        $x_2_2 = "Local\\WinRat.single" ascii //weight: 2
        $x_2_3 = "WINRAT_DEBUG" ascii //weight: 2
        $x_1_4 = "winrat/2 c2s key" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Exnet_AR_2147985042_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Exnet.AR!MTB"
        threat_id = "2147985042"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {8e 69 2d 18 17 8d ?? ?? ?? ?? 13 05 11 05 16 7e ?? ?? ?? ?? a2 11 05 80 ?? 00 00 04 7e ?? ?? ?? ?? 8e 69 17 33 36}  //weight: 4, accuracy: Low
        $x_8_2 = "rat-agent-keylog.cs" ascii //weight: 8
        $x_2_3 = "IgnoreWarnings; [KeyLogSource]::Main()" ascii //weight: 2
        $x_6_4 = "<CmdPs>b__c" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

