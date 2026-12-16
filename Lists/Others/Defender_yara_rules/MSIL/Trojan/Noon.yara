rule Trojan_MSIL_Noon_NBL_2147895313_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.NBL!MTB"
        threat_id = "2147895313"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {11 0e 11 16 8f 05 00 00 01 25 47 7e 03 00 00 04 19 11 16 5f 19 62 1f 1f 5f 63 d2 61 d2 52 17 11 16 58 13 16 11 16 11 0e 8e 69 33 d4}  //weight: 1, accuracy: High
        $x_1_2 = {11 34 11 0d 1d 5f 91 13 1f 11 1f 19 62 11 1f 1b 63 60 d2 13 1f 11 05 11 0d 11 05 11 0d 91 11 1f 61 d2 9c 11 0d 17 58 13 0d 11 0d 11 08 32 d1}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_NBL_2147895313_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.NBL!MTB"
        threat_id = "2147895313"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {1a 7e 27 00 00 04 60 80 27 00 00 04 38 80 00 00 00 11 07 2d 56 11 05 11 06 28 58 00 00 06 2c 28 06 20 02 7e c3 04 07 61 09 58 66 66 65 65 66 65 66 66 65 65 66 08 59 61 0a 1f 10 7e 27 00 00 04 60 80 27 00 00 04 2b 49}  //weight: 1, accuracy: High
        $x_1_2 = {17 11 0b 5f 2d 20 11 21 20 ff ed 49 bf 06 61 07 61 5a 20 c1 30 ed 66 06 59 07 58 58 13 21 11 21 1f 10 64 d1 13 1b 11 1b d2 13 2d 11 1b 1e 63 d1 13 1b 11 1a 11 0b 91 13 29 11 1a 11 0b 11 29 11 25 61 19 11 1f 58 61 11 2d 61 d2 9c 11 29 13 1f 17 11 0b 58 13 0b}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_KAC_2147896276_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.KAC!MTB"
        threat_id = "2147896276"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {00 11 15 09 5d 13 16 11 15 11 04 5d 13 17 07 11 16 91 13 18 08 11 17 6f ?? 00 00 0a 13 19 07 11 15 17 58 09 5d 91 13 1a 11 18 11 19 11 1a 28 ?? 00 00 06 13 1b 07 11 16 11 1b 20 ?? ?? 00 00 5d d2 9c 00 11 15 17 59 13 15 11 15 16 fe 04 16 fe 01 13 1c 11 1c 2d a9}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_KAD_2147896280_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.KAD!MTB"
        threat_id = "2147896280"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {11 09 09 5d 13 0a 11 09 11 04 5d 13 0b 07 11 0a 91 13 0c 08 11 0b 6f ?? 00 00 0a 13 0d 02 07 11 09 28 ?? 00 00 06 13 0e 02 11 0c 11 0d 11 0e 28 ?? 00 00 06 13 0f 07 11 0a 11 0f 20 ?? ?? 00 00 5d d2 9c 11 09 17 59 13 09 11 09 16 2f b2}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_MBYP_2147912642_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.MBYP!MTB"
        threat_id = "2147912642"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {91 11 12 61 13 13 11 04 17 58 11 05 8e 69 5d}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_PLIPH_2147932024_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.PLIPH!MTB"
        threat_id = "2147932024"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {01 25 16 02 1f 10 63 20 ?? 00 00 00 5f d2 9c 25 17 02 1e 63 20 ?? 00 00 00 5f d2 9c 25 18 02 20 ?? 00 00 00 5f d2 9c 2a}  //weight: 6, accuracy: Low
        $x_5_2 = {0f 00 18 1f 5f 28 ?? 00 00 06 1f 10 62 0f 00 20 9d 02 00 00 20 c3 02 00 00 28 ?? 00 00 06 1e 62 60 0f 00 28 ?? 00 00 0a 60 2a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_HHM_2147935596_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.HHM!MTB"
        threat_id = "2147935596"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {01 25 16 0f 00 28 ?? 00 00 0a 9c 25 17 0f 00 28 ?? 00 00 0a 9c 25 18 0f 00 28 ?? 00 00 0a 9c 6f ?? 00 00 0a 00 00}  //weight: 6, accuracy: Low
        $x_5_2 = {0a 61 d2 0d 1a 00 00 0f 00 28 ?? 00 00 0a 0f 00 28 ?? 00 00 0a 61 0f 00 28 ?? 00 00}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ZHH_2147936579_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ZHH!MTB"
        threat_id = "2147936579"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {01 25 16 0f 00 28 ?? 00 00 0a 9c 25 17 0f 00 28 ?? 00 00 0a 9c 25 18 0f 00 28 ?? 00 00 0a 9c 6f ?? 00 00 0a 11 0c}  //weight: 6, accuracy: Low
        $x_5_2 = {9c 25 17 0f 00 28 ?? 00 00 0a 9c 25 18 0f 00 28 ?? 00 00 0a 9c 13 08}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_EAAN_2147937524_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.EAAN!MTB"
        threat_id = "2147937524"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {00 06 11 07 11 07 19 5d 2c 09 11 07 1b 5d 16 fe 01 2b 01 17 9c 00 11 07 17 58 13 07 11 07 06 8e 69 fe 04 13 08 11 08 2d d7}  //weight: 5, accuracy: High
        $x_5_2 = {11 0d 11 0e 6f 1c 00 00 0a 13 0f 00 09 11 0f 1f 11 5a 58 0d 09 09 19 62 09 1b 63 60 61 0d 00 11 0e 17 58 13 0e 11 0e 11 0d 6f 1d 00 00 0a 32 d0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ZZE_2147937806_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ZZE!MTB"
        threat_id = "2147937806"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {03 09 11 05 6f ?? 00 00 0a 13 07 12 07 28 ?? 00 00 0a 20 ?? 00 00 00 fe 04 13 06 11 06 2c 04 07 17 d6 0b 11 05 17 d6 13 05 11 05 11 04 31 d1}  //weight: 6, accuracy: Low
        $x_5_2 = {b7 0f 01 28 ?? 00 00 0a 6c 23 bc 74 93 18 04 56 d6 3f 5a 0f 01 28 ?? 00 00 0a 6c 23 c1 ca a1 45 b6 f3 e5 3f 5a 58 0f 01 28 ?? 00 00 0a 6c 23 1b 2f dd 24 06 81 c5 3f 5a 58}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_EANJ_2147941296_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.EANJ!MTB"
        threat_id = "2147941296"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {17 13 0e 11 0d 6c 28 9c 00 00 0a 28 8d 00 00 0a b7 13 0f 18 13 10 2b 1a 11 0d 11 10 5d 16 fe 01 13 11 11 11 2c 05 16 13 0e 2b 0d 00 11 10 17 d6 13 10 11 10 11 0f 31 e0 11 0e 13 12 11 12 2c 07 11 06 17 d6 13 06 00 00 11 0d 17 d6 13 0d 11 0d 20 88 13 00 00 31 a9}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ZBU_2147941880_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ZBU!MTB"
        threat_id = "2147941880"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {02 12 01 28 ?? 00 00 0a 12 01 28 ?? 00 00 0a 6f ?? 00 00 0a 13 05 04 03 6f ?? 00 00 0a 59 13 06 11 06 19 32 29 03 12 05 28 ?? 00 00 0a 6f ?? 00 00 0a 03 12 05 28 ?? 00 00 0a 6f ?? 00 00 0a 03 12 05 28 ?? 00 00 0a 6f ?? 00 00 0a 2b 47 11 06 16 31 42 19 8d ?? 00 00 01 25 16 12 05}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ZDT_2147942935_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ZDT!MTB"
        threat_id = "2147942935"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {02 11 1e 11 1f 6f ?? 00 00 0a 13 22 12 22 28 ?? 00 00 0a 16 61 d2 13 23 12 22 28 ?? 00 00 0a 16 61 d2 13 24 12 22 28 ?? 00 00 0a 16 61 d2 13 25 19 8d ?? 00 00 01 13 26 11 26 16 11 23 6c 23 00 00 00 00 00 e0 6f 40 5b a1 11 26 17 11 24 6c}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ZIT_2147943239_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ZIT!MTB"
        threat_id = "2147943239"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {02 11 17 11 21 6f ?? 00 00 0a 13 23 73 50 00 00 0a 13 24 11 24 72 ?? ?? 00 70 11 17 11 21 73 5f 00 00 0a 6f ?? 00 00 0a 00 11 24 72 ?? ?? 00 70 28 ?? 00 00 0a 8c 2a 00 00 01 6f ?? 00 00 0a 00 11 24 72 ?? ?? 00 70 72 ?? ?? 00 70 11 0a 1e 5d 13 2d 12 2d 28 ?? 00 00 0a 28 ?? 00 00 0a 6f ?? 00 00 0a 00 11 24 72 ?? ?? 00 70 11 16 8c 51 00 00 01 6f ?? 00 00 0a 00 11 10 11 24 6f ?? 00 00 0a 00 12 23 28 ?? 00 00 0a 13 25 12 23 28 ?? 00 00 0a 13 26 12 23 28 ?? 00 00 0a 13 27 1b}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_EANW_2147946276_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.EANW!MTB"
        threat_id = "2147946276"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {11 09 11 39 16 9c 11 39 17 58 13 39 11 39 1f 0a 11 09 8e 69 ?? ?? ?? ?? ?? 32 e5}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ZTQ_2147948252_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ZTQ!MTB"
        threat_id = "2147948252"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {03 11 04 09 6f ?? 00 00 0a 13 09 12 09 28 ?? 00 00 0a 0a 12 09 28 ?? 00 00 0a 0b 12 09 28 ?? 00 00 0a 0c 06 13 06 07 13 06 08 13 06 11 06 11 06 11 06 28 ?? 00 00 0a 13 05 03 11 04 09 11 05}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ZQO_2147952159_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ZQO!MTB"
        threat_id = "2147952159"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {11 0b 17 58 1f 25 5a 11 ?? 17 58 1f 65 5a 61 07 61 13 ?? 11 ?? 11 ?? 23 00 00 00 00 00 40 8f 40 5a 69 61 13 ?? 02 11 ?? 11 ?? 6f ?? 00 00 0a 13 ?? 04 03 6f ?? 00 00 0a 59}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_AB_2147952706_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.AB!MTB"
        threat_id = "2147952706"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {11 41 11 42 6f ?? ?? 00 0a 13 1a 38 ?? 00 00 00 00 11 17 72 4d 02 00 70 6f ?? 00 00 0a 16 fe 01 13 4c 38 ?? ?? 00 00 11 00 7b ?? 00 00 04 17 8d ?? 00 00 01 25 16 11 00 7b ?? 00 00 04 6f ?? 00 00 0a 72 5b 02 00 70 6f ?? ?? 00 0a a2 6f ?? ?? 00 0a 38 ?? fb ff ff 38 ?? ff ff ff 38 ?? ff ff ff 11 41 13 1b}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ZRN_2147953147_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ZRN!MTB"
        threat_id = "2147953147"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {11 09 11 14 1f 3d 5a 61 13 15 02 11 13 11 14 6f ?? 00 00 0a 13 16 04 03 6f ?? 00 00 0a 59 13 17 11 17 13 18 11 18 19 31 03 19 13 18 11 18}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ZHL_2147956197_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ZHL!MTB"
        threat_id = "2147956197"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {02 11 0b 11 0c 6f ?? 00 00 0a 13 23 12 23 28 ?? 00 00 0a 13 1d 19 8d ?? 00 00 01 25 16 1f 10 9e 25 17 1e 9e 13 1e 03 07}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ZRK_2147957658_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ZRK!MTB"
        threat_id = "2147957658"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {1b 13 05 2b 8d 02 8c 0c 00 00 1b 03 04 6f ?? 00 00 0a 0b 1b 13 05 38 ?? ff ff ff 06 17 58 0a 05 25 5a 0d 05 09 58 0d 1e 13 05 38 ?? ff ff ff 09 18 5d 2d 0f 11 06 20 82 00 00 00 91}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ZFJ_2147958238_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ZFJ!MTB"
        threat_id = "2147958238"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {2a 20 00 01 00 00 8d ?? 00 00 01 0a 16 0b 2b 29 07 0c 16 0d 2b 17 08 17 5f 17 2e 07 08 17 64 25 0c 2b 05 08 17 64 02 61 0c 09 17 58 0d 09 1e}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ABP_2147963615_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ABP!MTB"
        threat_id = "2147963615"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {11 05 18 91 13 0a 38 ?? fe ff ff 11 02 75 ?? 00 00 02 14 fe 03 13 2a 38 ?? fd ff ff 38 ?? 04 00 00 38 ?? 01 00 00 02 11 03 11 04 6f ?? 00 00 0a 13 07 38 ?? 02 00 00 11 06 03 fe 04 16 fe 01 13 13}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ABZ_2147966332_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ABZ!MTB"
        threat_id = "2147966332"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {06 11 04 5d 13 10 06 11 04 5b 13 11 09 11 10 11 11 6f ?? 01 00 0a 13 16 11 06 11 05 12 16 28 ?? 01 00 0a 9c 11 05 17 58 13 05 06 17 58 0a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ANM_2147968387_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ANM!MTB"
        threat_id = "2147968387"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {0a 06 02 7d ?? 00 00 04 06 03 7d ?? 00 00 04 02 7b ?? 00 00 04 02 7b ?? 00 00 04 6f ?? 01 00 0a 28 ?? 00 00 0a 06 fe ?? b3 00 00 06 73 ?? 00 00 0a 28 ?? 00 00 2b 2a}  //weight: 8, accuracy: Low
        $x_2_2 = "GetPixel" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_AMG_2147968388_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.AMG!MTB"
        threat_id = "2147968388"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0d 09 2c 05 38 ?? 00 00 00 03 7b ?? 00 00 04 04 7b ?? 00 00 04 02 6f ?? 00 00 0a 0a 03 7b ?? 00 00 04 03 7b ?? 00 00 04 6f ?? 00 00 0a 59 0b 03 7b ?? 00 00 04 13 04 11 04 2c 61 00 03 7b ?? 00 00 04 12 00 28 ?? 00 00 0a 6f ?? 00 00 0a 00 07 17 59 25 0b 16 fe 02 16 fe 01 13 05 11 05 2c 02}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_AZZ_2147970957_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.AZZ!MTB"
        threat_id = "2147970957"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {11 0c 11 0d 6f ?? 00 00 0a 13 0f 02 11 0b 6f ?? 00 00 0a 59 13 0e 11 10 11 21 17 58 19 6f ?? 00 00 0a 00 00 38 22 01 00 00 11 22 19 fe 01 13 2b 11 2b}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ATZ_2147971026_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ATZ!MTB"
        threat_id = "2147971026"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {11 06 11 07 6f ?? 00 00 0a 13 0f 11 05 11 0f 6f ?? 00 00 0a 16 fe 01 13 13 11 13 2c 03 00 2b 15 11 07 17 58 13 07 11 08 17 58 13 08 00 17 13 14}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ARN_2147971098_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ARN!MTB"
        threat_id = "2147971098"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {11 12 11 13 6f ?? 00 00 0a 13 14 03 11 06 6f ?? 00 00 0a 59 13 15 11 06 12 14 28 ?? 00 00 0a 6f ?? 00 00 0a 00 11 15 17 59 25 13 15 16 fe 02 16 fe 01 13 1a 11 1a 2c 02}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ZOB_2147971346_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ZOB!MTB"
        threat_id = "2147971346"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {5d 0b 02 7b ?? 00 00 04 06 07 6f ?? 00 00 0a 0c 19 8d ?? 00 00 01 25 16 12 02 28 ?? 00 00 0a 9c 25 17 12 02 28 ?? 00 00 0a 9c 25 18 12 02 28 ?? 00 00 0a 9c 0d 2b 00}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_AMZN_2147971419_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.AMZN!MTB"
        threat_id = "2147971419"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {18 fe 02 16 fe 01 13 0c 11 05 18 63 1f 10 58 13 0d 11 0d 1f 3f 58 1f c0 5f 13 0e 19 13 0f 11 05 11 0f 5b 13 10 11 05 11 0f 5d 13 11 09 39 15 00 00 00 11 05 6c 23 00 00 00 00 00 00 59 40 5a 09 6c 5b 38 09 00 00 00 23 00 00 00 00 00 00 00 00 13 12 11 07 11 05 61}  //weight: 5, accuracy: High
        $x_3_2 = {25 16 11 02 17 9a a2 25 17 11 02 18 9a a2 25 18 72 ?? ?? 00 70 a2 13 03 38 ?? ?? 00 00 00 02}  //weight: 3, accuracy: Low
        $x_2_3 = "GetPixel" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_AMSN_2147971664_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.AMSN!MTB"
        threat_id = "2147971664"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {13 1e 11 1d 11 1e 06 fe ?? ?? 00 00 06 73 ?? 00 00 0a 28 ?? 00 00 2b 7e ?? 00 00 04 25 2d 17 26 7e ?? 00 00 04 fe ?? ?? 00 00 06 73 ?? 00 00 0a 25 80 ?? 00 00 04 28 ?? 00 00 2b 11 05 28 ?? 00 00 2b 28 ?? 00 00 2b 13 20 2b 00 11 20 2a}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ABXW_2147972533_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ABXW!MTB"
        threat_id = "2147972533"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {11 13 fe 01 16 fe 01 2b 01 17 13 1e 11 1e 2c 63 00 02 06 7b ?? 00 00 04 06 7b ?? 00 00 04 6f ?? 00 00 0a 13 11 06 7b ?? 00 00 04 13 12 06 7b ?? 00 00 04 13 13 08 06 7b ?? 00 00 04 08 6f ad 00 00 0a 5d 6f ?? 00 00 0a 13 1f 11 1f 6f ?? 00 00 06 11 05 23 ?? ?? ?? ?? ?? ?? ?? ?? 58 5b 13 20 11 20 28 ?? 00 00 0a 13 21 11 21 2c 05 38 ?? 00 00 00 00 11 10 06}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_BAD_2147973693_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.BAD!MTB"
        threat_id = "2147973693"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {00 11 04 09 11 09 91 58 07 11 09 07 8e 69 5d 91 58 20 00 01 00 00 5d 13 04 09 11 09 91 13 0a 09 11 09 09 11 04 91 9c 09 11 04 11 0a 9c 00 11 09 17 58 13 09 11 09 20 00 01 00 00 fe 04 13 0b 11 0b 2d bd}  //weight: 2, accuracy: High
        $x_1_2 = "Invoke" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ABFK_2147973805_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ABFK!MTB"
        threat_id = "2147973805"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {18 58 19 5b 28 ?? 00 00 0a 13 15 16 11 15 28 ?? 00 00 0a 06 fe ?? ?? 00 00 06 73 ?? 00 00 0a 28 ?? 00 00 2b 13 16 16 11 15 28 ?? 00 00 0a 7e ?? 00 00 04 25 2d 17 26 7e 21 00 00 04 fe 06 33 00 00 06 73 3e 00 00 0a 25}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ABFG_2147975135_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ABFG!MTB"
        threat_id = "2147975135"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 7b 68 00 00 04 6f ?? 00 00 0a 0a 03 7b ?? 00 00 04 16 fe 01 0c 08 2c 0a 12 00 28 ?? 00 00 0a 0b 2b 1f 03 7b ?? 00 00 04 17 fe 01 0d 09 2c 0a 12 00}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ABTG_2147975184_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ABTG!MTB"
        threat_id = "2147975184"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {13 04 11 04 2c 37 00 02 02 7b ?? 00 00 04 02 7b ?? 00 00 04 02 7b ?? 00 00 04 6f ?? ?? 00 0a 7d 76 00 00 04 02 02 7b 73 00 00 04 7d 77 00 00 04 02 02 7b 74 00 00 04 7d 78 00 00 04 00 02 7b 75 00 00 04 16 fe 01 13 05 11 05 2c 13 02 02 7c ?? 00 00 04 28 ?? ?? 00 0a 7d ?? 00 00 04 2b 33}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ABSN_2147976115_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ABSN!MTB"
        threat_id = "2147976115"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {13 0c 06 7b ?? 00 00 04 11 08 11 05 7b ?? 00 00 04 5a 19 5a 28 ?? 00 00 0a 73 ?? 00 00 0a 13 0d 11 0d 11 0c 6f ?? 00 00 0a 00 11 0d 13 04 de 0b 00 02 08 6f ?? 00 00 0a 00 00 dc 11 04 2a}  //weight: 5, accuracy: Low
        $x_5_2 = {11 05 16 19 28 ?? 00 00 0a 28 ?? 00 00 2b 16 28 ?? 00 00 2b 28 03 00 00 2b 7d ?? 00 00 04 11 06 13 08 11 05 11 07 7d ?? 00 00 04 11 05 7e ?? 00 00 04 25 2d 17 26}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_ABNN_2147976226_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.ABNN!MTB"
        threat_id = "2147976226"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {11 05 16 19 28 ?? 00 00 0a 28 ?? 00 00 2b 16 28 ?? 00 00 2b 28 ?? 00 00 2b 7d ?? 00 00 04 11 06 13 08 11 05 11 07 7d ?? 00 00 04 11 05 7e ?? 00 00 04 25}  //weight: 5, accuracy: Low
        $x_5_2 = {13 0c 06 7b ?? 00 00 04 11 08 11 05 7b ?? 00 00 04 5a 19 5a 28 ?? 00 00 0a 73 ?? 00 00 0a 13 0d 11 0d 11 0c 6f ?? 00 00 0a 00 11 0d 13 04 dd ?? 00 00 00 00 02 08}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_AC_2147977392_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.AC!MTB"
        threat_id = "2147977392"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {11 41 11 42 6f ?? 00 00 0a 13 1a 38 ?? ?? ff ff 11 00 7b ?? 00 00 04 6f ?? 00 00 0a 72 e1 06 00 70 d0 ?? 00 00 01 28 ?? 00 00 0a 6f ?? 00 00 0a 26 20 15 00 00 00 38 74 f6 ff ff 11 45}  //weight: 5, accuracy: Low
        $x_5_2 = {11 02 12 1a 28 ?? 00 00 0a 6f ?? 00 00 0a 38 68 fe ff ff 38 93 f7 ff ff 38 17 f9 ff ff 00 11 18 72 01 06 00 70 16 6f ?? 00 00 0a 38 01 fb ff ff 11 00 72 17 07 00 70 73 1e 00 00 0a 7d 15 00 00 04 38 b5 fa ff ff 12 08 11 05}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_AD_2147977535_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.AD!MTB"
        threat_id = "2147977535"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {11 19 2c 55 00 02 11 05 28 ?? 00 00 06 11 05 28 ?? 00 00 06 6f ?? ?? 00 0a 13 06 11 16 13 07 7e ?? 00 00 04 11 05 28 ?? 00 00 06 11 05 28 ?? 00 00 06 19 5a 58 7e ?? 00 00 04 8e 69 5d 91 13 1a 7e ?? 00 00 04 11 1a 6a}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_AE_2147977598_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.AE!MTB"
        threat_id = "2147977598"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {11 4c 11 4d 6f ?? 00 0a 13 20 11 4f 13 21 11 4e 2d 0b 12 20 28 ?? 00 0a 13 50 2b 19 11 4e 17 33 0b 12 20 28 ?? 00 0a 13 50 2b 09 12 20 28 ?? 00 0a 13 50 08 11 50}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_XN_2147977708_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.XN!MTB"
        threat_id = "2147977708"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {5a 59 13 4e 03 11 4d 11 4e 6f ?? ?? 00 0a 13 26 11 4a 13 27 07 11 4a 09 5d 9a 6f ?? ?? 00 0a 8e 69 13 4f 02 02 7b ?? ?? 00 04 11 4f 6a 58}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_AF_2147977952_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.AF!MTB"
        threat_id = "2147977952"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {02 11 41 11 42 6f ?? 00 00 0a 13 1a 38 e2 09 00 00 11 02 12 1a 28 ?? 00 00 0a 6f ?? 00 00 0a 38 b4 09 00 00 00 11 00 7b 13 00 00 04 6f ?? 00 00 0a 13 16 38 d1 08 00 00 00 11 1d}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_AG_2147979413_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.AG!MTB"
        threat_id = "2147979413"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {fe 01 16 fe 01 0b 07 2c 26 00 02 02 7b ?? 00 00 04 02 7b ?? 00 00 04 02 7b ?? 00 00 04 6f ?? ?? 00 0a 7d ?? 00 00 04 02 06 7d ?? 00 00 04 00 02 18}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_XQ_2147980964_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.XQ!MTB"
        threat_id = "2147980964"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {04 2f 53 03 11 04 11 05 6f ?? 00 00 0a 13 07 07 12 07 28 ?? 00 00 0a 6f ?? 00 00 0a 26 07 6f ?? 00 00 0a 04 2f 30 07 12 07 28 ?? 00 00 0a 6f ?? 00 00 0a 26 07}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_AV_2147982463_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.AV!MTB"
        threat_id = "2147982463"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {08 0b 1b 13 06 38 ?? ff ff ff 02 8c 27 00 00 1b 03 04 6f ?? ?? 00 0a 0b 1b 13 06 38 ?? ff ff ff 06 17 58 0a 20 e4 03 00 00 0d 1a 13 04 20 4c 01 00 00 09 19 5b 11 04 59 32 15}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_AI_2147982928_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.AI!MTB"
        threat_id = "2147982928"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {11 06 11 04 6f ?? 00 00 0a 7d ?? 00 00 04 38 ?? ff ff ff 04 7c ?? 00 00 04 28 ?? 00 00 0a 38 ?? 00 00 00 38 ?? 00 00 00 38 ?? ff ff ff 38 ?? ff ff ff 03 11 00 19 5a 59 13 01}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_AI_2147982928_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.AI!MTB"
        threat_id = "2147982928"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {00 04 03 5b 0a 04 03 5d 0b 02 06 07 6f ?? ?? 00 0a 0c 2b 00 08 2a}  //weight: 10, accuracy: Low
        $x_4_2 = {03 2c 16 03 17 2e 09 0f 00 28 ?? ?? 00 0a 2b 07 0f 00 28 ?? ?? 00 0a 2b 07 0f 00 28 ?? ?? 00 0a 0a 2b 00 06 2a}  //weight: 4, accuracy: Low
        $x_6_3 = {0b 06 07 5a 19 5a 0c 16 08 03 28 ?? 00 00 0a 28 ?? 00 00 0a 0d 09 28 ?? ?? 00 06 13 04 06 1f 61 5a 07 20 ?? 00 00 00 5a 58 1b}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Noon_AR_2147984353_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Noon.AR!MTB"
        threat_id = "2147984353"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Noon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "22"
        strings_accuracy = "Low"
    strings:
        $x_7_1 = {11 0a 1f 61 2e 58 11 0a 1f 68 2e 2c 11 0a 1f 70 2e 39 38 ?? ?? ?? ?? 11 08 18 28 ?? ?? ?? ?? 13 0a 11 0a 1f 6b 2e 4d 11 0a 1f 70 2e 6a 11 0a 1f 74 2e 54}  //weight: 7, accuracy: Low
        $x_5_2 = {02 11 07 17 58 25 13 07 9a 0c 2b 2d 17 0d 2b 29 02 11 07 17 58 25 13 07 9a 13 04 11 04}  //weight: 5, accuracy: High
        $x_1_3 = "<Fetch>b__7_0" ascii //weight: 1
        $x_3_4 = "p4WQg4aGi8XfxNrKwr2DhI6FnZnKpL7K29rE2tHKvYOE3N7RypLc3sPKq5qaho+9j4ihg57F39ndx" ascii //weight: 3
        $x_2_5 = "sKW3r6+tqKg=" ascii //weight: 2
        $x_4_6 = "0MPWjM7DwA==" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

