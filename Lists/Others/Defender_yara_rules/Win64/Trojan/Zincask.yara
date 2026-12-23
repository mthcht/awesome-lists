rule Trojan_Win64_Zincask_AA_2147982843_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zincask.AA!MTB"
        threat_id = "2147982843"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zincask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {49 01 e9 4c 01 ca 48 89 d6 48 c1 ee ?? 48 31 d6 49 0f af f4 49 89 f1 49 c1 e9 ?? 4c 33 ce c1 e1 ?? 49 8b f1 48 d3 ee 41 30 32 31 c9}  //weight: 10, accuracy: Low
        $x_2_2 = {44 89 d6 45 8b 13 44 3b d6 73 ?? 49 ff c1 49 83 c3 ?? 4c 3b ca 75}  //weight: 2, accuracy: Low
        $x_8_3 = {4d 89 ce 49 c1 ee ?? 4d 89 f7 4b 8d 04 f6 4c 8d 24 40 49 c1 e7 ?? 4d 03 e6 48 89 f9 4d 89 f1 4e 8d 04 27 4a 8d 14 3f}  //weight: 8, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zincask_AJ_2147983463_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zincask.AJ!MTB"
        threat_id = "2147983463"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zincask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_9_1 = {31 d2 66 8b c1 66 41 f7 f7 0f b7 c0 0f b7 04 43 66 42 89 44 34 2a 66 b9 ?? ?? 80 c1 a6 d3 e5 0f b7 c5 0f b7 04 18}  //weight: 9, accuracy: Low
        $x_11_2 = {45 30 da 41 f6 d2 44 88 14 01 48 ff c0 49 ff c1 49 c7 c3}  //weight: 11, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zincask_AJ_2147983463_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zincask.AJ!MTB"
        threat_id = "2147983463"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zincask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {4d 8b c6 4d 29 f8 49 83 c0 ?? 4d 0f 42 c5 49 c1 e8 ?? 66 83 fe 01 49 83 d8 ?? 48 c7 44 24}  //weight: 10, accuracy: Low
        $x_6_2 = {65 4c 8b 04 25 ?? ?? ?? ?? 4f 8b 14 d0 4d 8b 04 0b 49 01 c0 4f 89 84 1a ?? ?? ?? ?? ff c2 49 83 c3 ?? 49 03 c1 83 fa}  //weight: 6, accuracy: Low
        $x_4_3 = "m.v8liliouhofh4hv70cepbgepvzj1fpe4fgpqac2o8qvno7jiy.7i9efr2nv2btsbss190zdpyrpmrtjtqgnkzmr9y7j7o8nkkdt" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zincask_AE_2147984738_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zincask.AE!MTB"
        threat_id = "2147984738"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zincask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {30 11 48 ff c1 48 c1 c2 ?? 48 39 c8 75}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zincask_AR_2147985132_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zincask.AR!MTB"
        threat_id = "2147985132"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zincask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {4f 8b 0c ca 44 0f b6 14 11 41 30 c2 45 88 94 09 ?? ?? ?? ?? 04 bb 48 ff c1 83 f9}  //weight: 11, accuracy: Low
        $x_9_2 = {4d 31 d6 48 c7 c1 ?? ?? ?? ?? 49 83 f6 ?? 80 c1 ?? 49 d3 ee 49 f7 df 49 c1 ea ?? 4d 0b d6 49 8b cf 4d 23 d1 4d 8b fa 4c 2b f9}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

