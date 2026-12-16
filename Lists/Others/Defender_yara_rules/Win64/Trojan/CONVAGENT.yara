rule Trojan_Win64_CONVAGENT_DA_2147977151_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CONVAGENT.DA!MTB"
        threat_id = "2147977151"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CONVAGENT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {6a 02 42 04 52 06 42 08 52 0a 54 0c 6a 0e 5a 10 6a 12 5a 14 6a 16 5a 18 6a 1a 5a 1c 6a 1e 5a 20 6a 22 5a 24 78 26 8a 28 68 2a 8a 2c 68 2e 8a 30 68 32 8a 34 68 36 8a 38 68 3a 8a 3c 68 3e 8a 40 68 42 8a 44 68 46 5c 4a 1c 4c 1c 4e 1c 50 1c 52 1c 54 1c 56 1c 58 1c 5a 1c 5c 1c 5e 1c 60 1c 62 1c 64 1c 66 1c 68 1c 6a 1c 6c 1c 6e 1c 70 1c}  //weight: 10, accuracy: High
        $x_10_2 = {34 2e 18 36 35 39 31 00 00 1e 3f 29 2e 28 35 23 1f 34 2c 33 28 35 34 37 3f 34 2e 18 36 35 39 31 00 08 2a 39 09 2e 28 33 34 3d 18 33 34 3e 33 34 3d 19 35 37 2a 35 29 3f 0d 08 2a 39 18 33 34 3e 33 34 3d 1c 28 35 37 09 2e 28 33 34 3d 18 33 34 3e 33 34 3d 0d}  //weight: 10, accuracy: High
        $x_10_3 = {34 12 2e 2e 2a 1b 3e 3e 08 3f 2b 2f 3f 29 2e 12 3f 3b 3e 3f 28 29 0d 33 34 12 2e 2e 2a 09 3f 2e 15 2a 2e 33 35 34 13 34 2e 3f 28 34 3f 2e 15 2a 3f 34 1b 00 00 00 13 34 2e 3f 28 34 3f 2e 19 35 34 34 3f 39 2e 1b 1c 2e 2a 1c 33 34 3e 1c 33 28}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_CONVAGENT_DB_2147977285_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CONVAGENT.DB!MTB"
        threat_id = "2147977285"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CONVAGENT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {a1 02 02 e4 04 8c 06 89 03 08 ae 0a 8c 0c 3c 0e d0 10 ae 12 98 14 22 16 ad 06 18 49 03 1a 56 1c 41 02 20 d9 03 22 b2 24 ce 26 84 28 1a 26 b5 06 2c 66 30 3c 32 ba 34 2a 2a b0 36 2a 20 6d 0a 00 56 20 0c 00 b1 02 32 32 1a 9c 20 00 00 00 19 30 0b 00 1f 34 5e 00}  //weight: 10, accuracy: High
        $x_10_2 = {80 24 19 03 00 ca 02 d2 04 a4 06 cc 08 a4 0a a0 0c 8e 0e a0 10 86 12 a0 14 86 16 a0 18 86 1a b2 1c 90 1e c9 11 00 86 1c 19 36 0f 00 28 68 15 00 24 74 35 00 24 64 34 00 24 34 33 00 24 01 2c 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

