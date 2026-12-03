rule Trojan_Win64_SmokeLoader_RPQ_2147846187_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SmokeLoader.RPQ!MTB"
        threat_id = "2147846187"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SmokeLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {ff d0 48 89 c1 48 89 4c 24 50 48 8d 54 24 60 4d 33 c0 4d 33 c9 c7 44 24 20 02 00 00 80 48 c7 44 24 28 00 00 00 00 ff d6 48 89 44 24 48 48 33 c9 c7 c2 80 84 1e 00 41 c7 c0 00 10 00 00 41 c7 c1 04 00 00 00 ff d3 48 89 44 24 58 48 8b 4c 24 48 48 8b 54 24 58 41 c7 c0 80 84 1e 00 4c 8d 8c 24 0c 01 00 00 ff d7}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SmokeLoader_LR_2147980988_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SmokeLoader.LR!MTB"
        threat_id = "2147980988"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SmokeLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {83 e2 07 8d 3c 02 8b 45 fc 8b d3 c1 ff 03 8b 5d f4 0f af f9 8b 4d 08 0f af d6 8a 04 08 0f b6 c9 03 d7 03 da 0f af df 2b 5d f8 2b de 32 c3 85 f6 8b 75 08 0f b6 c0 0f 45 c8 8b 45 fc 88 0c 30 8b 75 10 8b 45 10 03 f7}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SmokeLoader_LR_2147980988_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SmokeLoader.LR!MTB"
        threat_id = "2147980988"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SmokeLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {83 7d e8 04 73 ?? 8b 4d fc 8b 51 65 0f b6 45 dd 8b 4d e8 0f b6 14 0a 33 d0 8b 45 fc 8b 48 65 8b 45 e8 88 14 01 8b 4d e8 83 c1 01}  //weight: 20, accuracy: Low
        $x_10_2 = {8b 4d fc 8b 91 cb 01 00 00 81 f2 d0 a4 21 33 8b 45 fc 3b 90 8b 03 00 00 75 ?? 8b 4d fc c7 41 61 e1 49 04 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SmokeLoader_LR_2147980988_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SmokeLoader.LR!MTB"
        threat_id = "2147980988"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SmokeLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {02 28 e4 00 00 0a 0a 06 03 04 05 73 e5 00 00 0a 6f e8 00 00 0a 02 06 28 e7 00 00 0a dd 06 00 00 00 26 dd 00 00 00 00 2a}  //weight: 20, accuracy: High
        $x_10_2 = {02 7b 48 00 00 04 39 31 00 00 00 02 16 7d 48 00 00 04 03 74 0a 00 00 02 17 8d 01 00 00 01 25 16 72 47 29 00 70 00 a2 28 94 00 00 06 6f 26 00 00 06 02 28 6c 00 00 06 28 d5 00 00 0a 2a}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_SmokeLoader_LR_2147980988_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SmokeLoader.LR!MTB"
        threat_id = "2147980988"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SmokeLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {83 7d c0 05 73 ?? 8b 45 c0 8b 8d 60 ff ff ff 8b 55 fc 8b 04 81 33 82 47 03 00 00 8b 4d c0 8b 95 60 ff ff ff 89 04 8a}  //weight: 20, accuracy: Low
        $x_10_2 = {8b 45 fc 8b 88 a9 04 00 00 81 f1 ac 7f 75 a6 8b 55 fc 3b 8a f5 02 00 00 0f 85 ?? ?? ?? ?? 8b 45 fc 8b 88 93 00 00 00 89 4d f0 8b 55 f0 8b 42 7c 83 e8 72 8b 4d f0 89 41 7c 8b 55 f0 8b 42 70 83 c0 0f}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

