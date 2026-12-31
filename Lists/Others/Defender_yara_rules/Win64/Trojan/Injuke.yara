rule Trojan_Win64_Injuke_CRUV_2147848209_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injuke.CRUV!MTB"
        threat_id = "2147848209"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injuke"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {89 44 24 18 8b 44 24 08 99 83 e0 ?? 33 c2 2b c2 85 c0 74}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injuke_CRUW_2147848211_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injuke.CRUW!MTB"
        threat_id = "2147848211"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injuke"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8b 44 24 74 99 83 e0 ?? 33 c2 2b c2 85 c0 74 ?? 8b 44 24 74 ff c0 89 44 24 74 eb}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injuke_NI_2147924817_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injuke.NI!MTB"
        threat_id = "2147924817"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injuke"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {45 0f b7 df 44 0f af da 4d 63 db 49 63 fd 4d 01 cb 42 80 3c 1f 05}  //weight: 3, accuracy: High
        $x_2_2 = {45 0f b7 df 44 0f af da 4d 63 db 42 80 7c 1e 06 00}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injuke_GVA_2147940271_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injuke.GVA!MTB"
        threat_id = "2147940271"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injuke"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 89 c2 46 8a 1c 00 89 c1 80 e1 03 41 d2 cb 41 83 e2 0f 43 8a 0c 0a 80 e1 0f 44 30 d9 88 0c 32 48 ff c6 48 ff c0 48 3d}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injuke_AHB_2147950172_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injuke.AHB!MTB"
        threat_id = "2147950172"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injuke"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8b c8 c1 e9 1e 33 c1 69 c0 ?? ?? ?? ?? 03 c7 89 84 95 84 00 00 00 ff c7 48 ff c2 48 81 fa 70 02 00 00 7c}  //weight: 10, accuracy: Low
        $x_10_2 = {8b c8 c1 e9 1e 33 c1 69 c0 ?? ?? ?? ?? 03 c7 89 44 95 34 ff c7 48 ff c2 48 81 fa 70 02 00 00 7c}  //weight: 10, accuracy: Low
        $x_20_3 = {5c 44 42 47 c7 85 ?? ?? 00 00 42 75 66 66 c7 85 ?? ?? 00 00 65 72 70 2e c7 85 ?? ?? 00 00 64 6c 6c 00 4c 8d 85}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*) and 1 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Injuke_MK_2147951461_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injuke.MK!MTB"
        threat_id = "2147951461"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injuke"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b 45 fc 48 98 48 8d 15 ?? ?? ?? ?? 88 0c 10 8b 45 fc 48 98 48 8d 15 ?? ?? ?? ?? 0f b6 04 10 83 f0 a5}  //weight: 20, accuracy: Low
        $x_10_2 = {8b 55 1c 48 8b 45 10 48 01 d0 44 0f b6 00 0f b6 0d ?? ?? ?? ?? 8b 55 1c 48 8b 45 10 48 01 d0 44 89 c2 31 ca 88 10}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injuke_AHD_2147958255_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injuke.AHD!MTB"
        threat_id = "2147958255"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injuke"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {4c 8b c1 49 d1 e8 4d 8b c8 4d 03 c9 4e 39 24 ca 73 ?? 4a 8d 14 ca 48 83 c2 ?? 48 83 c8 ?? 49 2b c0 48 03 c8 eb}  //weight: 30, accuracy: Low
        $x_20_2 = {8b 42 0c 48 03 05 ?? ?? ?? ?? 4c 8d 45 ?? 33 d2 48 8b ce ff d0 8b f8 eb}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injuke_PGIN_2147959660_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injuke.PGIN!MTB"
        threat_id = "2147959660"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injuke"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 8b 44 24 08 48 3b 44 24 18 0f 83 47 00 00 00 48 8b 44 24 20 48 89 04 24 48 8b 44 24 08 31 c9 89 ca 48 f7 74 24 28 48 8b 04 24 44 0f b6 04 10 48 8b 44 24 10 48 8b 4c 24 08 0f b6 14 08 44 31 c2 88 14 08 48 8b 44 24 08 48 83 c0 01 48 89 44 24 08 e9}  //weight: 5, accuracy: High
        $x_5_2 = "_ScreenConnect" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injuke_GHM_2147963046_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injuke.GHM!MTB"
        threat_id = "2147963046"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injuke"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 8b 44 24 08 48 ff c0 48 89 44 24 08 48 8b 44 24 28 48 39 44 24 08 ?? ?? 33 d2 48 8b 44 24 08 48 f7 74 24 38 48 8b c2 48 8b 4c 24 30 0f b6 04 01 48 8b 4c 24 08 48 8b 54 24 20 48 03 d1 48 8b ca 0f b6 09 33 c8 8b c1 48 8b 4c 24 08 48 8b 54 24 20 48 03 d1 48 8b ca 88 01}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injuke_LVK_2147969878_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injuke.LVK!MTB"
        threat_id = "2147969878"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injuke"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {b9 d8 85 40 00 ?? ?? ?? ?? ?? 81 c7 5d 13 3c 25 bf c9 54 66 51 31 0e 81 c7 e2 c3 da bf 81 ef 37 b8 36 dd 81 c6 01 00 00 00 81 ef 01 00 00 00 68 48 d7 a5 49 58 39 d6 75 c7}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injuke_PAA_2147972198_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injuke.PAA!MTB"
        threat_id = "2147972198"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injuke"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {ff 15 08 1f 00 00 48 8b d8 48 85 c0 74 7b 33 d2 c7 44 24 20 40 00 00 00 41 b9 00 10 00 00 41 b8 e9 fc 6d 00 48 8b c8 ff 15 11 1f 00 00 48 8b f8 48 85 c0 74 4b 41 b9 e9 fc 6d 00 48 89 74 24 20 4c 8d 05 3f 2f 00 00 48 8b d0 48 8b cb ff 15 b3 1e}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injuke_LR_2147972299_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injuke.LR!MTB"
        threat_id = "2147972299"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injuke"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b 4d a0 4c 8d 4d 98 c7 85 40 10 00 00 76 00 34 00 4c 8d 05 5f 55 01 00 c7 85 44 10 00 00 2e 00 30 00 48 8d 95 40 10 00 00 c7 85 48 10 00 00 2e 00 33 00 c7 85 4c 10 00 00 30 00 33 00 c7 85 50 10 00 00 31 00 39 00 66 44 89 ad 54 10 00 00 48 8b 01}  //weight: 20, accuracy: High
        $x_10_2 = {48 8b 4c 24 60 4c 8d 4d e8 33 c0 0f 29 45 b0 48 89 45 c0 48 8d 55 b0 45 33 c0 48 8b 01}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injuke_SR_2147974476_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injuke.SR!MTB"
        threat_id = "2147974476"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injuke"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {42 8a 0c 00 32 0c 10 88 8c 04 6a 2b 00 00 48 ff c0}  //weight: 3, accuracy: High
        $x_1_2 = {4c 89 7c 24 20 41 b8 04 00 00 00 41 b9 08 00 00 00 48 89 e9 31 d2}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injuke_GB_2147977583_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injuke.GB!MTB"
        threat_id = "2147977583"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injuke"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 0f b6 14 02 32 54 03 ?? 88 14 07 48 83 c0 01 49 39 c1}  //weight: 10, accuracy: Low
        $x_10_2 = {41 0f b6 14 00 41 32 54 01 ?? 41 88 14 02 48 83 c0 ?? 48 39 c1}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Injuke_AB_2147978343_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injuke.AB!MTB"
        threat_id = "2147978343"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injuke"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {49 39 c5 74 ?? 89 c1 83 e1 0f 8a 8c 0c ?? ?? ?? ?? 30 4c 05 00 48 ff c0 eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injuke_AR_2147983727_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injuke.AR!MTB"
        threat_id = "2147983727"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injuke"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "{XVS{^UEVENv" ascii //weight: 5
        $x_2_2 = "rO^CgEXTRDD" ascii //weight: 2
        $x_4_3 = "pRCzXSB[Rq^[RyVZRv" ascii //weight: 4
        $x_1_4 = "pRC{VDCrEEXE" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injuke_AL_2147985692_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injuke.AL!MTB"
        threat_id = "2147985692"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injuke"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {49 8b 17 41 8b c9 83 e1 ?? 45 8b c1 41 ff c1 41 0f b6 8c 0c ?? ?? ?? ?? 41 30 0c 10 45 3b 0e 72}  //weight: 15, accuracy: Low
        $x_5_2 = {42 0f b6 04 39 88 04 11 48 ff c1 48 3b cb 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

