rule Trojan_Win64_GlassWorm_2147959907_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/GlassWorm!MTB"
        threat_id = "2147959907"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "GlassWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4d 8b 14 01 48 8b 0c 02 4c 31 d1 4c 21 c1 49 31 ca 4d 89 14 01 48 31 0c 02 48 83 c0 08 48 83 f8 28 75 dd}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_GlassWorm_AGL_2147964444_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/GlassWorm.AGL!MTB"
        threat_id = "2147964444"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "GlassWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {31 f6 eb 07 40 88 3c 31 48 ff c6 48 39 f3 7e 0e 0f b6 3c 30 31 d7}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_GlassWorm_AGW_2147967902_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/GlassWorm.AGW!MTB"
        threat_id = "2147967902"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "GlassWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {41 89 c8 41 c1 e0 05 41 01 c8 41 01 d0 41 81 f0 ef be ad de 41 0f b6 4c 06 fd 44 01 c1 41 c1 e0 05 44 01 c1 81 f1 ef be ad de 41 0f b6 54 06 fe 01 ca c1 e1 05 01 ca 81 f2 ef be ad de 45 0f b6 44 06 ff 41 01 d0 c1 e2 05 41 01 d0}  //weight: 2, accuracy: High
        $x_1_2 = {4c 89 f8 48 f7 ea 49 89 d4 49 c1 f8 3f 49 b9 7b 83 2f 4c a6 0a 46 25 4d 0f af cf 49 ba 44 fa ed eb c0 39 23 4a 4c 89 f8 49 f7 e2 48 c1 f9 3f 4c 01 ca 4d 0f af c2 49 01 d0 48 ba 00 0b 27 69 fe 98 d6 a6 48 01 c2 48 b8 b1 bd 16 f4 de 18 02 00 4c 11 c0 49 89 c0 49 0f ac d0 06 48 0f a4 d0 3a 31 ed 48 ba 59 38 49 f3 c7 b4 36 8d 48 39 d0 48 b8 ed b5 a0 f7 c6 10 00 00 49 19 c0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_GlassWorm_DB_2147967962_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/GlassWorm.DB!MTB"
        threat_id = "2147967962"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "GlassWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {66 6b bb 5c 66 6b bb 5c 66 6b bb 48 0d 68 ba 56 66 6b bb 48 0d 6f ba 4f 66 6b bb 48 0d 6e ba fe 66 6b bb 0e 0e 68 ba 55 66 6b bb 48 0d 6d ba 5d 66 6b bb 0e 0e 6f ba 7d 66 6b bb 0e 0e 6e ba 1c 66 6b bb 48 0d 6a ba 53 66 6b bb 5c 66 6a bb c8 66 6b bb f2 0f 62 ba 5d 66 6b bb f2 0f 94 bb 5d 66 6b bb 5c 66 fc bb 5d 66 6b bb f2}  //weight: 10, accuracy: High
        $x_10_2 = {6e 32 f2 cb 6f 2d 99 cf 6e 32 f2 cc 6f 23 99 cf 6e 32 f2 ca 6f b2 99 cf 6e 74 f1 cb 6f 37 99 cf 6e 74 f1 cc 6f 2e 99 cf 6e 74 f1 ca 6f 0f 99 cf 6e 32 f2 ce 6f 2d 99 cf 6e 26 99 ce 6e 58 99 cf 6e 88 f0 c6 6f 27 99 cf 6e 88 f0 30 6e 27 99 cf 6e 26 99 58 6e 27 99 cf 6e 88 f0 cd 6f 27 99 cf 6e 52 69 63}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_GlassWorm_DA_2147968075_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/GlassWorm.DA!MTB"
        threat_id = "2147968075"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "GlassWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "BjVeAjPrSKFiingBn4vZvghsGj9KCE8AJVtbc9S8o8SC" ascii //weight: 20
        $x_5_2 = "n4vZvghsGj9KCE8AJVtbc9S8o8SC" ascii //weight: 5
        $x_5_3 = "CE8AJVtbc9S8o8SC" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_GlassWorm_DC_2147983208_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/GlassWorm.DC!MTB"
        threat_id = "2147983208"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "GlassWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {95 05 60 76 00 00 01 03 7d 07 90 1f 01 00 4e a6 00 3c 02 40 04 21 02 06 81 04 0a 68 0c 29 02 0a 7e 10 b0 12 9c 2e 81 02 30 55 02 12 c4 2a 15 03 2c c5 03 2a 35 04 14 dc 1e ba 20 88 22 62 24 6a 20 81 02 26 66 20 a2 28 e9 02 20 ed 03 14 31 02 16 39 04 18 88 16 21 03 1a a1 03 16 31 08 00 7a 30 16 08 1e 06 16 30 0c 14 0c 20 18 14 00}  //weight: 10, accuracy: High
        $x_10_2 = {f4 ab c7 90 b0 ca a9 c3 b0 ca a9 c3 b0 ca a9 c3 c9 4b ac c2 10 ca a9 c3 c9 4b ad c2 a2 ca a9 c3 c9 4b aa c2 b8 ca a9 c3 39 41 aa c2 ba ca a9 c3 39 41 ad c2 a0 ca a9 c3 39 41 ac c2 e8 ca a9 c3 c9 4b a8 c2 b3 ca a9 c3 b0 ca a8 c3 cc ca a9 c3 2c 47 a0 c2 b2 ca a9 c3 2c 47 ab c2 b1 ca a9 c3 52 69 63 68 b0 ca a9 c3 00}  //weight: 10, accuracy: High
        $x_10_3 = {02 3a c0 78 00 00 90 36 1d 02 02 dd 02 04 28 06 0d 02 04 28 06 d8 04 42 0a 2a 08 a2 04 cd 02 0c 9e 0e 11 02 04 59 06 06 71 02 04 6d 02 06 aa 04 c0 06 29 02 04 f0 06 6e 04 61 02 06 f2 04 ce 06 2e 04 be 06 fe 02 5c 04 00 19 2a 0b 00 1c 34 1e 00}  //weight: 10, accuracy: High
        $x_10_4 = {0d bc 5d fd ff 4b 8d 14 fe 4b 8b 8c e9 c0 51 04 00 42 8a 04 36 88 44 0a 3e ff c7 49 ff c6 48 63 c7 49 3b c0 7c df 44 01 43 04 eb 56 4d 85 c9 7e 28 4c 8b c7 4c 8b 55 c7 4b 8d 14 f8 4b 8b 8c d4 c0 51 04 00 41 8a 04 30 88 44 0a 3e ff c7 49 ff c0 48 63 c7 49 3b c1 7c df 44 01 4b 04 eb 23 47 88 4c f8 3e 4b 8b 84 eb c0 51 04 00 42 80 4c f8 3d 04 8d 42}  //weight: 10, accuracy: High
        $x_10_5 = {5b 4d 45 4d 4c 4f 41 44 45 52 5d 20 50 6c 75 67 69 6e 20 6c 6f 61 64 65 64 20 73 75 63 63 65 73 73 66 75 6c 6c 79 3a 20 25 73 0a}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

