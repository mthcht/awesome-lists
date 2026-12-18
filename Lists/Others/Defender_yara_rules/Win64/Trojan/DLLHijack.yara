rule Trojan_Win64_DLLHijack_EC_2147923737_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.EC!MTB"
        threat_id = "2147923737"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {0f b6 08 48 8d 40 01 80 c1 4b 80 f1 3f 80 e9 4b 88 48 ff 48 83 ea 01 75 e7}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DC_2147933584_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DC!MTB"
        threat_id = "2147933584"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "mpclient.dll" ascii //weight: 5
        $x_10_2 = "Hijackdll|Set COM Startup" ascii //weight: 10
        $x_10_3 = "Hijackdll|ReadBuffer" ascii //weight: 10
        $x_1_4 = "Wow64DisableWow64FsRedirection" ascii //weight: 1
        $x_1_5 = "dllhost.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DD_2147939089_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DD!MTB"
        threat_id = "2147939089"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "mpclient.dll" ascii //weight: 5
        $x_10_2 = "C:/ProgramData/PowerToys/" ascii //weight: 10
        $x_10_3 = "d2vtkt11b1a7zs.cloudfront.net" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DE_2147939090_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DE!MTB"
        threat_id = "2147939090"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "taskkill /F /IM msedge.exe" ascii //weight: 1
        $x_1_2 = "note.html" ascii //weight: 1
        $x_1_3 = "ransomsvc" ascii //weight: 1
        $x_1_4 = "start-fullscreen" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_ARR_2147956040_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.ARR!MTB"
        threat_id = "2147956040"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_12_1 = {0f b6 0a 48 8d 52 ?? 03 c8 69 c1 ?? ?? ?? ?? 8b c8 c1 e9 06 33 c1 49 83 e8}  //weight: 12, accuracy: Low
        $x_8_2 = {8d 0c c0 8b c1 c1 e8 ?? 33 c1 69 c0}  //weight: 8, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_ARR_2147956040_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.ARR!MTB"
        threat_id = "2147956040"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_16_1 = {0f b6 c1 42 32 44 05 c4 42 88 44 04 2c 69 c9 ?? ?? ?? ?? b8 ?? ?? ?? ?? f7 e1 8b c1 2b c2 d1 e8 03 c2}  //weight: 16, accuracy: Low
        $x_4_2 = {0f b6 04 0a 49 ba ?? ?? ?? ?? ?? ?? ?? ?? 4c 33 c0 48 ff c2 4d 0f af c2 49 3b d1 72}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_ARR_2147956040_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.ARR!MTB"
        threat_id = "2147956040"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {44 8b c0 8b d8 4c 8b 0c 0f 49 8b cd e8 ?? ?? ?? ?? 48 8b c8 48 8d 7f f8 8b 45 f0 33 01 89 5d f0 48 83 ee}  //weight: 8, accuracy: Low
        $x_12_2 = {49 8b cd e8 ?? ?? ?? ?? 48 8b c8 48 8d 7f ?? 8b 45 f0 33 01 89 5d f0 48 83 ee}  //weight: 12, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_ARR_2147956040_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.ARR!MTB"
        threat_id = "2147956040"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_25_1 = {48 89 45 f8 48 8b 45 20 48 8b 4d f8 48 89 08 48 8b 45 10 38 00 48 8b 45 10 48 83 c0 ?? 48 8b 4d 10 38 09 48 8b 4d 10 48 83 c1 08 48 2b c1 48 83}  //weight: 25, accuracy: Low
        $x_5_2 = {48 8b 45 20 48 8b 8d 68 ff ff ff 48 89 08 48 8b 45 10 38 00 48 8b 45 10 48 83 c0 48 48 2b 45 10 89 85 44}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DI_2147961773_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DI!MTB"
        threat_id = "2147961773"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 63 c2 48 8d 4c 24 20 48 03 c8 0f b6 01 41 88 00 44 88 11 41 0f b6 08 49 03 ca 0f b6 c1 0f b6 4c 04 20 30 0b 48 ff c3 49 83 eb 01 75}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_CH_2147961785_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.CH!MTB"
        threat_id = "2147961785"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {49 63 ca 8a 44 0c 40 88 44 14 40 88 5c 0c 40 0f b6 44 14 40 03 c3 0f b6 c0 8a 54 04 40 41 30 11 49 ff c1 49 83 eb 01 75 a0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DL_2147963407_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DL!MTB"
        threat_id = "2147963407"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8b c2 83 e0 0f 42 0f b6 0c 08 48 8d 44 24 [0-4] 48 83 7d 88 10 48 0f 43 44 24 [0-4] f6 d1 30 0c 10 48 ff c2 49 3b d0 72}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DN_2147964497_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DN!MTB"
        threat_id = "2147964497"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 8d 52 01 48 8b cb 49 0f 45 c9 41 ff c0 0f b6 44 0c [0-1] 4c 8d 49 01 30 42 ff 49 63 c0 48 3b c7 04 00 49 83 f9}  //weight: 10, accuracy: Low
        $x_10_2 = {33 c9 48 8d 52 01 49 83 f9 15 49 0f 45 c9 41 ff c0 0f b6 44 0c [0-1] 4c 8d 49 01 30 42 ff 49 63 c0 48 3b c3}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_DLLHijack_AKSB_2147965090_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.AKSB!MTB"
        threat_id = "2147965090"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 8d 3c 06 48 39 cf 74 56 48 83 a5 ?? ?? ?? ?? ?? 48 c7 85 ?? ?? ?? ?? ?? ?? ?? ?? 48 89 95 ?? ?? ?? ?? 48 89 95 ?? ?? ?? ?? 45 31 c0 45 31 c9 49 83 f9 04 74 18 4e 8b 94 cd ?? ?? ?? ?? 45 8b 1c 0a 46 33 1c 17 45 09 d8 49 ff c1 eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_NUK_2147965968_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.NUK!MTB"
        threat_id = "2147965968"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "4i2XrnKVQy3dn5ZvfZOcW9RHaQE" ascii //weight: 1
        $x_1_2 = "9K8XRsCvR3mb59FV5F4Ygf" ascii //weight: 1
        $x_1_3 = "GWFSo8GYt8xjgqPb29LhQ21yh" ascii //weight: 1
        $x_1_4 = "jM961zeu4EKs8eDo3JnnV2Xg3m5N" ascii //weight: 1
        $x_2_5 = "9XN5Pkfvh23isxmLES4" ascii //weight: 2
        $x_1_6 = "2344uOF5778Ku4lb1b5hZl4mE" ascii //weight: 1
        $x_1_7 = "Encrypted" ascii //weight: 1
        $x_1_8 = "K1Xa6uShOyfaoPF6XD1MSVSt5tU5" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_NVB_2147967591_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.NVB!MTB"
        threat_id = "2147967591"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "_sqlite_" ascii //weight: 1
        $x_1_2 = {49 c1 c0 28 4d 21 c8 49 09 d0 48 89 f9 4c 31 d1 49 31 ce 48 31 cb 4c 31 c3}  //weight: 1, accuracy: High
        $x_2_3 = {49 89 c2 49 c1 c2 30 49 89 c9 49 c1 c1 30 4c 89 c2 48 c1 c2 30 4d 31 fd 49 31 dc 4c 31 df 49 31 c2 49 31 c9 4c 31 c2 4c 31 eb 48 31 f8}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_NVD_2147967835_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.NVD!MTB"
        threat_id = "2147967835"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "_sqlite_" ascii //weight: 1
        $x_1_2 = {48 8b 85 90 07 00 00 48 33 07 48 8b 8d 98 07 00 00 48 33 4f 08 48 09 c1}  //weight: 1, accuracy: High
        $x_1_3 = {48 d3 e0 48 83 c2 04 48 89 d7 48 89 95 90 16 00 00 49 09 c7 83 c9 20}  //weight: 1, accuracy: High
        $x_2_4 = {4c 39 c1 0f 93 c1 4d 89 cb 49 f7 db 49 39 c3 41 0f 92 c3 41 20 cb 41 80 fb 01}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_NWA_2147969420_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.NWA!MTB"
        threat_id = "2147969420"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 ff c8 48 d1 c0 49 89 c1 4d 31 c1 48 01 d0 48 d1 c0 49 89 c2 4d 31 c2 4d 01 ca}  //weight: 2, accuracy: High
        $x_1_2 = {41 81 f6 22 40 c0 ca 41 83 c6 1f 41 c1 c6 15 48 ff c1}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_NWD_2147969421_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.NWD!MTB"
        threat_id = "2147969421"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {44 88 44 04 20 88 4c 14 20 02 4c 04 20 0f b6 c1 44 32 64 04 20 4c 3b 36}  //weight: 2, accuracy: High
        $x_1_2 = {81 74 24 2c 67 68 69 6a c7 44 24 30 61 6d 44 61 81 74 24 34 6f 70 71 72}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DS_2147972427_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DS!MTB"
        threat_id = "2147972427"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {37 00 73 65 61 31 30 35 00 66 6f 72 74 75 6e 65 35 36 00 70 61 6c 65 00 66 72 6f 6d 00 6c 65 74 31 30 36 00 69 74 37 35 00 74 72 75 65 37 37 00 74 68 79 31 32 38 00 69 74 73 00 69 6e 32 34 00 68 75 73 68 39 34 00 66 72 6f 6d 00 6c 65 74 31 30 36 00 6b 65 65 70 73 35 31 00}  //weight: 10, accuracy: High
        $x_10_2 = {6f 70 65 39 38 37 34 00 66 72 6f 6d 39 38 37 35 00 65 6d 62 65 72 73 39 38 37 36 00 6f 66 39 38 37 37 00 64 61 79 39 38 37 38 00 75 6e 66 75 72 6c 39 38 37 39 00 74 68 79 39 38 38 30 00 77 69 6e 67 39 38 38 31 00 74 69 72 65 64 39 38 38 32 00 68 65 61}  //weight: 10, accuracy: High
        $x_10_3 = {69 65 66 73 31 38 31 00 63 61 6c 6d 65 72 31 38 32 00 74 69 64 65 73 31 38 33 00 61 62 69 64 65 31 38 34 00 67 65 6e 74 6c 65 31 38 35 00 68 75 73 68 31 38 36 00 74 68 61 74 31 38 37 00 77 72 61 70 73 31 38 38 00 74 68 65 31 38 39 00 6d 69 64 6e 69 67}  //weight: 10, accuracy: High
        $x_10_4 = {68 00 73 70 69 72 69 74 36 32 00 73 70 69 72 69 74 00 63 6f 64 65 38 30 00 6c 61 79 38 37 00 66 6f 72 00 61 69 72 37 00 61 69 72 37 00 77 68 65 72 65 38 00 67 72 69 65 66 73 38 39 00 6d 69 64 6e 69 67 68 74 36 00 63 68 61 69 72 00 73 6f 72 72 6f 77 31 36 00 66 6f 72}  //weight: 10, accuracy: High
        $x_10_5 = {63 69 38 35 36 31 00 66 61 75 63 69 62 75 73 31 31 30 39 38 00 6f 72 63 69 38 35 36 31 00 6f 72 63 69 38 35 36 31 00 6e 69 62 68 32 38 35 30 00 66 61 75 63 69 62 75 73 31 31 30 39 38 00 6e 69 62 68 32 38 35 30 00 6e 69 62 68 32 38 35 30 00 65 78 32 30 36 30 33 00 6c 6f 72 65 6d 35 39 30 35 00 68 61 62}  //weight: 10, accuracy: High
        $x_10_6 = {75 65 31 37 37 37 39 00 72 69 73 75 73 32 31 31 36 00 64 61 70 69 62 75 73 37 38 39 33 00 6e 61 6d 36 36 30 38 00 69 64 35 30 35 38 00 71 75 69 73 37 37 33 34 00 64 75 69 73 38 38 37 00 72 69}  //weight: 10, accuracy: High
        $x_10_7 = {76 65 73 74 69 62 75 6c 75 6d 32 30 38 33 33 00 61 64 69 70 69 73 63 69 6e 67}  //weight: 10, accuracy: High
        $x_10_8 = {6e 73 65 71 75 61 74 31 39 36 39 31 00 64 61 70 69 62 75 73 31 34 33 37 33 00}  //weight: 10, accuracy: High
        $x_10_9 = {6d 61 6c 65 73 75 61 64 61 31 35 35 39 36 00 63 6f 6e 75 62 69 61 31 35 30}  //weight: 10, accuracy: High
        $x_10_10 = {77 61 6c 6b 32 30 31 39 39 00 74 65 6d 70 65 73 74 31 32 38 34 33 00 74 65 6d 70 65 73 74 39 33}  //weight: 10, accuracy: High
        $x_10_11 = {67 65 6e 74 6c 65 31 00 68 75 73 68 32 00 74 68 61 74 33 00 77 72 61 70 73 34 00 74 68 65 35 00 6d 69 64 6e 69 67}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_DLLHijack_PAA_2147972437_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.PAA!MTB"
        threat_id = "2147972437"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {48 81 ec 98 09 00 00 48 8d ac 24 80 00 00 00 48 8d 4d c0 ba 00 02 00 00 e8 fa 05 00 00 48 85 c0 0f 84 3f 01 00 00 48 89 d6 48 81 fa f7 01 00 00 0f 87 2f 01 00 00 4c 8d 04 36 48 8d bd c0 03 00 00 48 89 f9 48 89 c2}  //weight: 3, accuracy: High
        $x_2_2 = "data.bin" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_GPKE_2147972483_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.GPKE!MTB"
        threat_id = "2147972483"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {76 2d d7 7b 32 4c b9 28 32 4c b9 28 32 4c b9 28 3b 34 2a 28 3e 4c b9 28 27 33 bd 29 3a 4c b9 28 27 33 ba 29 36 4c b9 28 27 33 bc 29 2c 4c b9 28}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_MCX_2147972812_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.MCX!MTB"
        threat_id = "2147972812"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {6c 69 62 68 35 75 69 63 65 66 2e 64 6c 6c 00 68 35 75 69 5f 63 65 66 5f 61 70 69 5f 68 61 73 68 00 68 35 75 69 5f 63 65 66 5f 62 61 73 65 36 34 65 6e 63 6f 64 65 00 68 35}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DV_2147973510_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DV!MTB"
        threat_id = "2147973510"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {e4 84 dc 83 a0 e5 7a 84 dc 83 a0 e6 84 dc 83 a0 e8 84 dc 83 a0 55 e9 84 dc 83 a0 ea 84 dc 83 a0 eb 84 dc 0c 83 a0 ed 84 dc 83 a0 ee 84 dc 83 a0 ef 7a 84 dc 83 a0 f1 84 dc 83 a0 f5 84 dc 83 a0}  //weight: 1, accuracy: High
        $x_1_2 = {a2 af eb 2a ac 9d 4f be e0 9e 70 bf 9e a4 64 60 a0 f2 4c 8a a1 a2 cf b8 81 d6 2a 13 c3 d7 e7 2a a5 1b 1f cc 8f d1 e0 fd 62 58 a6 aa 91 aa 4f a4 2f d8 e4 cf df 29 98 a7 2a a4 24 8f a2 24 5f 1e}  //weight: 1, accuracy: High
        $x_1_3 = {8d 1d c2 80 ff ff 74 34 c6 03 0d eb 2c c6 03 0d 4c 8d 1d b1 80 ff ff eb 20 4f 8b 84 fb 00 de 01 00 4b 8d 14 f6 41 8a 44 d0 38 a8 40 75 09 0c 02 41 88 44 d0 38 eb 05 88 0b 49 03 dd 2b df 75 07}  //weight: 1, accuracy: High
        $x_1_4 = {78 00 74 62 4c 8d 1d 16 81 ff ff 4b 8b 84 fb 00 de 01 00 f6 44 f0 38 48 74 1f 8a 4c 24 70 80 f9 0a 75 05 c6 03 0a eb 6a c6 03 0d 4b 8b 84 fb 00 de 01 00 88 4c f0 3a eb 59 80 7c 24 70 0a 75 05}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_DLLHijack_DW_2147973511_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DW!MTB"
        threat_id = "2147973511"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "cmd /c sc create MixedSvc binPath= \"C:\\Program Files\\Windows Media Player\\Mixed Reality.exe\" start= auto displayname= \"Windows Mixed Reality Service\"" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DX_2147973514_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DX!MTB"
        threat_id = "2147973514"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {02 77 02 26 04 78 02 27 04 79 02 28 04 7a 02 29 04 7b 02 7c 02 2a 04 7d 02 7e 02 2b 04 7f 02 80 02 2c 04 81 02 82 02 2d 04 83 02 84 02 2e 04 85 02 86 02 2f 04 87 02 88 02 30 04 89 02 8a 02 31 04 8b 02 8c 02 32 04 8d 02 8e 02 33 04 8f 02 90 02 34 04 91 02}  //weight: 1, accuracy: High
        $x_1_2 = {01 b5 01 b6 01 b7 01 b8 01 ea 03 b9 01 eb 03 ba 01 ec 03 bb 01 ed 03 bc 01 ee 03 bd 01 be 01 ef 03 bf 01 f0 03 c0 01 f1 03 c1 01 f2 03 c2 01 f3 03 c3 01 f4 03 c4 01 c5 01 f5 03 c6 01 f6 03 c7 01 f7 03 c8 01 f8 03 c9 01 f9 03 ca 01 cb 01 cc 01 fa 03 cd 01 fb 03 ce 01 cf 01 d0 01 d1 01 fc 03 d2 01 d3 01 fd 03 d4 01 d5 01 fe 03 d6 01 d7 01}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_DLLHijack_DZ_2147973519_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DZ!MTB"
        threat_id = "2147973519"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "q r!s\"t#u$v%w&x'y(z){*|+},-~." wide //weight: 1
        $x_1_2 = {0d 00 13 ad 0d 00 24 ad 0d 00 35 ad 0d 00 4a ad 0d 00 5f ad 0d 00 85 ad 0d 00 b0 ad 0d 00 ca ad 0d 00 df ad 0d 00 f3 ad 0d 00 08 ae 0d 00 1d ae 0d 00 35 ae 0d 00 4b ae 0d 00 62 ae 0d 00 76 ae 0d 00 8f ae 0d 00 a7 ae 0d 00 c4 ae 0d 00 df ae 0d 00 f6 ae 0d 00 0d af 0d 00 25 af 0d 00 35 af 0d 00 4d af 0d 00 62 af 0d 00 72 af 0d 00 88 af 0d 00 9d af 0d 00 a8 af 0d 00 b3 af 0d 00 c6 af 0d 00}  //weight: 1, accuracy: High
        $x_1_3 = {2b 49 04 00 3e 49 04 00 55 49 04 00 71 49 04 00 95 49 04 00 a7 49 04 00 c0 49 04 00 db 49 04 00 f8 49 04 00 15 4a 04 00 2f 4a 04 00 52 4a 04 00 63 4a 04 00 7e 4a 04 00 ad 4a 04 00 c5 4a 04 00 dd 4a 04 00 02 4b 04 00 15 4b 04 00 2f 4b 04 00}  //weight: 1, accuracy: High
        $x_1_4 = {39 4c 74 0b 48 8d 41 e0 ba 01 00 00 00 eb 14 80 79 01 8b 75 ef 80 79 02 d1 75 e9 80 79 03 b8 75 e3 eb 6f 49 89 c0 80 38 4c 75 1b 80 78 01 8b 75 15 80 78 02 d1 75 0f 80 78 03 b8 75 09 89 d0 66 41 03 40 04 eb 50 83 c2 01 48 83 e8 20 81 fa f4 01 00 00 75 ce 48 8d 41 20 66 ba 01 00 80 38 4c 75 1a}  //weight: 1, accuracy: High
        $x_1_5 = {0d d2 02 00 13 d2 02 00 19 d2 02 00 1f d2 02 00 27 d2 02 00 2f d2 02 00 36 d2 02 00 3b d2 02 00 42 d2 02 00 4a d2 02 00 50 d2 02 00 57 d2 02 00 5f d2 02 00 67 d2 02 00 72 d2 02 00 7f d2 02 00 8a d2 02 00 91 d2 02 00 98 d2 02 00 a2 d2 02 00 a9 d2 02 00 b1 d2 02 00 bb d2 02 00 c2 d2 02 00 ca d2 02 00 d1 d2 02 00 da d2 02 00 e5 d2 02 00 f0}  //weight: 1, accuracy: High
        $x_1_6 = {74 21 80 38 4c 75 ec 80 78 01 8b 75 e6 80 78 02 d1 75 e0 80 78 03 b8 75 da 0f b7 40 04 29 d0 5d c3 66 90 31 c0 5d c3 80 79 01 8b 0f 85 7b ff ff ff 80 79 02 d1 0f 85 71 ff ff ff 80 79 03 b8 0f}  //weight: 1, accuracy: High
        $x_1_7 = {4c 8d 25 e6 fd ff ff 29 f6 48 89 df f3 48 ab 48 89 d7 49 29 ec b1 20 f3 48 ab 48 89 d7 eb 2e c6 07 09 44 89 67 04 48 83 c6 01 8b 50 0c 48 83 c3 0c 89 53 f4 03 50 08 48 89 f8 48 29 e8 48 83 c7 08 89 43 fc 89 53 f8 48 83 fe 20 74 35 48 89 f1 e8 38 05 00 00 48 85 c0 75 c5 48 85 f6}  //weight: 1, accuracy: High
        $x_1_8 = {07 c3 0d 5a 07 c4 0d 5b 07 5c 07 c5 0d 5d 07 5e 07 c6 0d 5f 07 c7 0d 60 07 c8 0d 61 07 c9 0d 62 07 ca 0d 63 07 cb 0d 64 07 cc 0d 65 07 cd 0d 66 07 ce 0d 67 07 cf 0d 68 07 d0 0d 69 07 d1 0d 6a 07 d2 0d 6b 07 d3 0d 6c 07 6d}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_DLLHijack_AGXB_2147973586_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.AGXB!MTB"
        threat_id = "2147973586"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 8d 0c 11 0f b6 c9 0f b6 84 0c ?? ?? ?? ?? 41 01 c0 45 0f b6 d8 42 0f b6 bc 1c ?? ?? ?? ?? 40 88 bc 0c ?? ?? ?? ?? 42 88 84 1c ?? ?? ?? ?? 02 84 0c ?? ?? ?? ?? 0f b6 c0 0f b6 84 04 ?? ?? ?? ?? 30 02 48 83 c2 01 49 39 d2 75 b4}  //weight: 5, accuracy: Low
        $x_1_2 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
        $x_1_3 = "powershell.exe -w hidden -nop -c" ascii //weight: 1
        $x_1_4 = "Get-Partition -DriveLetter" ascii //weight: 1
        $x_1_5 = "(Get-DiskImage -DevicePath $" ascii //weight: 1
        $x_1_6 = ".DriveLetter -eq" ascii //weight: 1
        $x_1_7 = ".InvokeVerb(" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_NYB_2147973655_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.NYB!MTB"
        threat_id = "2147973655"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {41 81 f0 5a 5a 5a 5a 45 69 c0 6d 4e c6 41 44 8d 49 01}  //weight: 2, accuracy: High
        $x_1_2 = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" ascii //weight: 1
        $x_1_3 = "Microsoft\\Crypto\\RuntimeBroker" ascii //weight: 1
        $x_1_4 = "%s\\nvml.dll" ascii //weight: 1
        $x_1_5 = "ShellExecuteExW" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_BAA_2147973697_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.BAA!MTB"
        threat_id = "2147973697"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 c1 eb 1c 43 0f b6 14 02 49 8b c2 83 e0 03 8a ca 32 4c 05 e7 41 32 c9 45 0f af cf 43 88 0c 02 41 8b cb 4d 03 d4 44 03 ca 41 d3 c1 49 81 fa ?? ?? ?? ?? 72}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_GMX_2147973943_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.GMX!MTB"
        threat_id = "2147973943"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {0c 12 4f d2 2b 4a d3 fc c0 18 d2 d7 33 de ec 98 8b 4e c8 3e 95 9f 8e 27}  //weight: 10, accuracy: High
        $x_1_2 = "UxEnhance64.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_GXM_2147973944_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.GXM!MTB"
        threat_id = "2147973944"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 89 c7 b8 01 00 00 00 0f 1f 44 00 00 0f b6 14 06 31 c2 83 f2 87 88 14 01 48 83 c0 01 48 83 f8 0d}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_GPKD_2147974203_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.GPKD!MTB"
        threat_id = "2147974203"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {b6 f3 6a b8 f2 92 04 eb f2 92 04 eb f2 92 04 eb 8b 13 01 ea 7b 92 04 eb 8b 13 00 ea fe 92 04 eb 8b 13 07 ea f4 92 04 eb 7b 19 07 ea fb 92 04 eb}  //weight: 10, accuracy: High
        $x_5_2 = "DLL Hijacked" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_AXXB_2147974214_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.AXXB!MTB"
        threat_id = "2147974214"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b c7 c1 e8 10 41 33 c7 69 c8 6b ca eb 85 8b c1 c1 e8 ?? 33 c1 69 c8 ?? ?? ?? ?? 8b c1 c1 e8 10 32 c1 28 02 0f b6 02 45 0f af fd 44 03 f8 41 8a c9 41 d3 c7 48 ff c2 49 83 e8 01 75}  //weight: 5, accuracy: Low
        $x_1_2 = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_CAQ_2147974465_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.CAQ!MTB"
        threat_id = "2147974465"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {45 0f b6 c9 c1 ee 03 ff ce 8a 1c 0e 41 32 1c 01 45 89 d9 eb}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DAA_2147974526_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DAA!MTB"
        threat_id = "2147974526"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {3b 2a a6 e8 5d 07 00 00 48 63 8e 28 08 00 00 48 81 f9 00 01 00 00 0f 8d 55 06 00 00 8d 51 01 89 96 28 08 00 00 48 89 44 ce 28 e9 87 fc ff ff 48 83 c0 02 48 39 d0 0f 87 e4 03 00 00 48 89 46 20}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_SPR_2147974575_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.SPR!MTB"
        threat_id = "2147974575"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c7 44 24 04 fd 71 3c ee 8b 4c 24 04 89 ca 81 f2 db 3c 88 60 89 15 0b 95 11 00 8b 05 01 95 11 00 41 89 c0 41 31 d0 f0 44 0f b1 05 f2 94 11 00 75}  //weight: 1, accuracy: High
        $x_2_2 = {2e 74 65 78 74 00 00 00 70 3e 14 00 00 10 00 00 00 40 14 00 00 04 00 00 00 00 00 00 00 00 00 00 00 00 00 00 20 00 00 60 2e 72 64 61 74 61 00 00 2a 8a 01 00 00 50 14 00 00 8c 01 00 00 44 14 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40 2e 64 61 74 61}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_AEYB_2147974752_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.AEYB!MTB"
        threat_id = "2147974752"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 8b d5 48 8d 0d ?? ?? ?? ?? 8d 47 05 25 ?? ?? ?? ?? 7d ?? ff c8 83 c8 e0 ff c0 48 98 ff c7 0f b6 04 08 30 02 48 ff c2 48 63 c7 48 3b c6 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_CAR_2147974759_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.CAR!MTB"
        threat_id = "2147974759"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 8b c1 45 8b c1 2b c2 41 ff c1 0f b6 54 08 ?? 43 30 14 18 8b 54 24 ?? 45 3b ca 72}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_GPKL_2147976082_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.GPKL!MTB"
        threat_id = "2147976082"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_7_1 = "powershell -NoProfile -WindowStyle Hidden -Command \"Start-Process -FilePath" ascii //weight: 7
        $x_2_2 = "libcurl/8.8.8" ascii //weight: 2
        $x_1_3 = "nul 2>&1 & del /F /Q" ascii //weight: 1
        $x_1_4 = "Verb RunAs -WindowStyle Hidden\" >nul 2>&1 & ping -n 211 127.0.0.1 >nul 2>&1 & rd /s /q" ascii //weight: 1
        $x_1_5 = "1277444444.cmd" ascii //weight: 1
        $x_1_6 = "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers" ascii //weight: 1
        $x_1_7 = "RUNASADMIN" ascii //weight: 1
        $x_1_8 = "Unblock-File -Path '12.cmd" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_MK_2147976437_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.MK!MTB"
        threat_id = "2147976437"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {0f b7 01 41 0f b6 50 01 48 83 c1 02 49 83 c0 02 49 83 c1 02 30 e2 41 32 40 fe c1 e2 08 0f b6 c0 09 d0 66 41 89 41 fe 4c 39 d1}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_MK_2147976437_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.MK!MTB"
        threat_id = "2147976437"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {8b 44 24 1c 48 8b 4c 24 08 48 8b 14 24 4c 8b 44 24 10 4c 63 c8 47 8a 04 08 41 89 c1 41 83 e1 0f 4d 63 c9 46 32 04 0a 48 63 d0 44 88 04 11 83 c0 01 83 f8 0a}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_MK_2147976437_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.MK!MTB"
        threat_id = "2147976437"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b 55 fc 48 8b 45 18 48 01 d0 0f b6 00 83 f0 5a 89 c1 8b 55 fc 48 8b 45 10 48 01 d0 89 ca 88 10 83 45 fc 01}  //weight: 20, accuracy: High
        $x_15_2 = "payload_bin.dll" ascii //weight: 15
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_MK_2147976437_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.MK!MTB"
        threat_id = "2147976437"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8d 44 24 60 48 8b f8 33 c0 b9 7e 00 00 00 f3 aa 48 8d 44 24 40 48 8b f8 33 c0 b9 0c}  //weight: 20, accuracy: High
        $x_15_2 = {8a 44 24 0c 88 44 24 05 48 63 04 24 48 8b 4c 24 50 0f be 04 01 83 f8 41}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_MK_2147976437_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.MK!MTB"
        threat_id = "2147976437"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c7 45 e4 64 00 6c 00 c7 45 e8 6c 00 68 00 c7 45 ec 6f 00 73 00 c7 45 f0 74 00 2e 00 c7 45 f4 65 00 78 00 c7 45 f8 65}  //weight: 20, accuracy: High
        $x_15_2 = {8d 45 e0 50 68 00 50 00 00 68 90 dd 00 10 56 ff b5 c0 fc ff ff}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_MK_2147976437_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.MK!MTB"
        threat_id = "2147976437"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {48 8b 15 2d 1f 00 00 41 8b c9 83 e1 07 49 8b c2 c1 e1 03 83 e0 07 48 d3 ea 49 ff c2 48 8d 0d 09 1f 00 00 8a 04 08 32 c2 0f b6 d0 41 0f b7 c1 41 ff c1 6b c8 11 66 2b d1 66 2b d3 66 41 89 13 4d 8d 5b 02 41 83 f9 06}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_MK_2147976437_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.MK!MTB"
        threat_id = "2147976437"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {48 8b 85 c8 04 00 00 48 8d 4c 24 50 48 89 85 e8 00 00 00 33 d2 48 8d 85 c8 04 00 00 41 b8 98 00 00 00 48 83 c0 08 48 89 85 88 00 00 00 e8 45 9e 01 00 48 8b 85 c8 04 00 00 48 89 44 24 60 c7 44 24 50 15 00 00 40 c7 44 24 54 01}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_MK_2147976437_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.MK!MTB"
        threat_id = "2147976437"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {49 8d 50 04 48 89 95 38 08 00 00 45 0f b6 58 03 41 83 e2 07 41 c1 e2 12 41 c1 e1 06 41 83 e3 3f 45 09 cb 45 09 d3 45 89 d9}  //weight: 20, accuracy: High
        $x_15_2 = {41 8a 0c 00 8d 51 bf 80 fa 1a 0f 92 c2 c0 e2 05 08 ca 88 14 1f 48 ff c3 48 ff c0 49 39 c4}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_MK_2147976437_8
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.MK!MTB"
        threat_id = "2147976437"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 8b 5c 08 20 49 8d 04 08 8b 78 24 49 03 d8 8b 70 1c 49 03 f8 44 8b 50 18 49 03 f0 41 83 ea 01 4d 63 ca}  //weight: 20, accuracy: High
        $x_15_2 = {8d 48 20 44 8d 40 bf 0f b6 d1 0f b6 c8 4d 8d 52 02 66 41 83 f8 19 0f 47 d1 0f b6 c2 41 33 c3 44 69 d8 93 01 00 01 41 0f b7 02 66 85 c0}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_MK_2147976437_9
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.MK!MTB"
        threat_id = "2147976437"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c7 44 24 0c 43 00 65 61 c7 44 24 10 00 65 00 68 c6 44 24 18 00 c7 44 24 14 72 65 61 64 c6 44 24 0d 72 c6 44 24 10 74 c6 44 24 12 54}  //weight: 20, accuracy: High
        $x_15_2 = {c7 04 24 2f 00 77 6c c7 44 24 04 00 62 2e 00 c7 44 24 07 00 61 74 00 c6 44 24 01 77 c6 44 24 04 69 c6 44 24 07 64}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DAB_2147977219_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DAB!MTB"
        threat_id = "2147977219"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {70 3d 00 00 70 3d 00 00 70 3d 00 00 70 3d 00 00 70 3d 00 00 70 3d 00 00 70 3d 00 00 70 3d 00 00 70 3d 00 00 70 3d 00 00 70 3d 00 00 70 3d 00 00 70 3d 00 00 00 00 50 41}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_AW_2147977313_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.AW!MTB"
        threat_id = "2147977313"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {46 0f b6 1c 16 41 83 f3 57 44 88 5d db 44 0f b6 45 db 44 0f b6 4d db 46 88 1c 17 49 83 c2 01 41 c1 e0 04 41 c1 f9 04 45 09 c8 44 39 d3 44 88 45 db 44 0f b6 45 db 41 f7 d0 44 88 45 db 7f}  //weight: 4, accuracy: High
        $x_2_2 = {80 30 5a 48 83 c0 01 48 39 c8 75}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_FF_2147977712_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.FF!MTB"
        threat_id = "2147977712"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {0f b6 c8 8b c7 88 4c 03 10 41 8b ce e8 7f fc ff ff 89 44 24 34 41 8b cd e8 23 fd ff ff 33 44 24 34 89 44 24 34 8b 4c 24 30 e8 92 fc ff ff 33 44 24 34 89 44 24 34 8b 4c 24 2c e8 c1 fc ff ff 33 44 24 34 0f b6 c8 42 88 4c 3b 10 41 8b ce e8 ad fc ff ff 44 8b f8 41 8b cd e8 32 fc ff ff 44 33 f8 8b 4c 24 30 e8 d6 fc ff ff}  //weight: 5, accuracy: High
        $x_1_2 = "3ZnYXgdfx1mi" ascii //weight: 1
        $x_1_3 = "4mB2zpGId" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DAI_2147978265_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DAI!MTB"
        threat_id = "2147978265"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {a7 ce 6a 81 e3 af 04 d2 e3 af 04 d2 e3 af 04 d2 9a 2e 01 d3 6a af 04 d2 9a 2e 00 d3 ef af 04 d2 9a 2e 07 d3 eb af 04 d2 64 26 07 d3 ea af 04 d2 64 26 00 d3 ec af 04 d2 64 26 01 d3 c3 af 04 d2 9a 2e 05 d3 e6 af 04 d2 e3 af 05 d2 8c af 04 d2 e3 af 04 d2 e6 af 04 d2 75 26 07 d3 e2 af 04 d2 75 26 04 d3 e2 af 04 d2 75 26 06 d3 e2 af 04 d2 52 69 63 68 e3 af 04 d2 00 00 00 00 00 00 00 00}  //weight: 10, accuracy: High
        $x_10_2 = {01 5c fb e1 45 3d 95 b2 45 3d 95 b2 45 3d 95 b2 3c bc 90 b3 cc 3d 95 b2 3c bc 91 b3 49 3d 95 b2 3c bc 96 b3 4d 3d 95 b2 c2 b4 96 b3 4c 3d 95 b2 c2 b4 91 b3 4a 3d 95 b2 c2 b4 90 b3 65 3d 95 b2 3c bc 94 b3 42 3d 95 b2 45 3d 94 b2 34 3d 95 b2 45 3d 95 b2 46 3d 95 b2 d3 b4 96 b3 44 3d 95 b2 d3 b4 95 b3 44 3d 95 b2 d3 b4 97 b3 44 3d 95 b2 52 69 63 68 45 3d 95 b2 00 00 00 00 00 00 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_DLLHijack_WV_2147978414_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.WV!MTB"
        threat_id = "2147978414"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {40 fe c7 40 88 7d 50 40 0f b6 ff 44 02 44 3c ?? 44 88 45 51 41 0f b6 d0 8a 4c 3c 50 8a 44 14 50 88 44 3c 50 88 4c 14 50 44 0f b6 45 ?? 0f b6 7d 50 42 0f b6 54 04 ?? 0f b6 44 3c ?? 48 03 d0 0f b6 c2 8a 4c 04 ?? 43 32 0c 39 43 88 0c 31 49 ff c1 4c 3b cb 72}  //weight: 5, accuracy: Low
        $x_2_2 = "SecurityGuardSDK64\\x64\\Release\\SecurityGuardSDK64.pdb" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DAJ_2147978507_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DAJ!MTB"
        threat_id = "2147978507"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {5d 7b f6 ad 6a c1 e7 bc 6f f7 d4 47 e7 a9 ac cb dd 9e 9d 66 57 a2 33 6c 4e bb 6b 79 0c 3a 3a b0 11 46 3e 45 91 56 51 44 11 1a de 5d 58 da 9d 3f 14 9b 60 58 63 73 0b 36 c3 7d 87 0d 1b a9 b0 63 98 25 e0 70 72 98 9c 9c 34}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DAL_2147979702_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DAL!MTB"
        threat_id = "2147979702"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "aogiatch" ascii //weight: 10
        $x_1_2 = "DllMain" ascii //weight: 1
        $x_1_3 = "build.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DAM_2147979869_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DAM!MTB"
        threat_id = "2147979869"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {44 0c 60 32 c2 88 44 0d 00 48 ff c1 48 83 f9 33 72 ed 44 88 75 33 49 8b ce 8a 44 0d 98 32 c2 88 44 0d 50 48 ff c1 48 83 f9 3f 72 ed 44 88 b5 8f 00 00 00 49 8b ce 8a 44 0c 40 32 c2 88 44 0d e0 48 ff c1 48 83 f9 0b 72 ed 44 88 75 eb 49 8b ce 8a 84 0d d0 05 00 00 32 c2 88 44 0d d8 48 ff c1 48 83 f9 03 72 ea 44 88 75 db 49 8b ce 8a 44 0c 50 32 c2 88 44 0d f0 48 ff c1 48 83 f9 0c 72 ed 44 88 75 fc 41}  //weight: 10, accuracy: High
        $x_10_2 = {10 44 cb 20 0f 11 4c cb 38 f2 0f 11 44 cb 48 79 ba 49 63 c0 ff c2 48 8d 0c 80 f2 0f 11 5c cb 42 44 89 64 cb 4a 44 89 74 cb 3c 66 44 89 6c cb 4e 89 74 cb 38 44 88 7c cb 40 44 88 54 cb 41 f3 0f 7f 54 cb 28 3b d7 0f 8c 3e ff}  //weight: 10, accuracy: High
        $x_10_3 = {32 c2 88 44 0d d8 48 ff c1 48 83 f9 03 72 ea 44 88 75 db 49 8b ce 8a 44 0c 50 32 c2 88 44 0d f0 48 ff c1 48 83 f9 0c 72 ed 44 88 75 fc 41 8b de 40 84 ff 0f 85 03 02 00 00 8b c3 48 8d 55 00 41 b9 19 00 02 00 45 33 c0 48 8d 0c 80 48 c1 e1 04 48 8d 85 e8 05 00 00 48 03 d1}  //weight: 10, accuracy: High
        $x_10_4 = {80 8b 74 cb 10 44 8b 74 cb 14 44 8a 7c cb 18 44 8a 54 cb 19 f2 0f 10 5c cb 1a 44 8b 64 cb 22 44 0f b7 6c cb 26 0f 10 14 cb 45 85 c0 78 50 45 33 db 45 84 d2 41 0f 94 c3 33 c0 4b 8d 0c 80 44 8a 4c cb 19 45 84}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_DLLHijack_PA_2147980218_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.PA!MTB"
        threat_id = "2147980218"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8b c2 83 e0 ?? 2b c8 49 8b ?? 48 d3 cf 48 33 fa 48 8b 10 48 89 7a ?? 48 8b 15 [0-4] 8b c2 83 e0 ?? 44 2b c0 49 8b ?? 41 8a c8 48 d3 cb 48 33 da 48 8b 08 33 c0 48 89 59 ?? eb}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DAS_2147980370_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DAS!MTB"
        threat_id = "2147980370"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {36 74 44 c5 d2 b6 1e d9 18 d3 b6 0f 07 52 49 74 e7 ef 1e d2 36 3f 21 a0 d3 36 0b e7 06 d2 b6 37 69 53 c9 6b 08 f9 d3 b6 0b 3f 6f 8e d2 b6 24 47 df 39 8a b2 f3 3e bb c9 fe a6 57 1a 49 e1 33 c2 1b 49 f0 dd 9a b6 8b 45 25 24 1a c9 c0}  //weight: 10, accuracy: High
        $x_10_2 = {28 29 6d 01 8a 9b dd 86 9b 68 45 d5 82 69 45 d5 23 5a 6c 45 d7 8f ae 68 45 d6 f9 c4 69 45 d5 dc 57 60 8d db ab eb e0 a6 ec 2b 7d 98 ba 29 ec b1 99 ba 29 71 0c 98 ba 29 84 54 ed 99 ba 2a d0 ad 98 ba 2a b4 99 ba 2a 0d 8d c8 ba 2b 0b}  //weight: 10, accuracy: High
        $x_10_3 = {36 3f f6 91 3b 9a 12 f1 ba 3a 9a 12 3c 3b 9a 12 bd d5 4d 72 68 38 84 4b 4a 2e 46 66 92 85 8e 2d a7 67 92 85 ca 66 12 86 94 ec e5 67 d2 85 ca 66 92 84 40 d6 67 52 86 a8 da 66 12 85 b0 4b 31 67 12 85 15 1b 59 23 58 75 94 a3 21 5a 05 e4 da c7 f9 44 db 0d 92 84 bf}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_DLLHijack_DAT_2147980451_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DAT!MTB"
        threat_id = "2147980451"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {4c 24 0b 44 30 f1 88 4c 24 0b 45 30 e6 4c 89 b4 24 f8 00 00 00 45 89 e2 41 30 ca 44 30 54 24 06 44 32 54 24 28 41 30 e9 40 88 6c 24 0c 45 89 cc 41 c0 fc 07 41 80 e4 1b 47 8d 04 09 45 30 c4 44 30 db 4c 8b 74 24 38 42 32 74 34 38 40 30 de 48 89 74 24 28 30 d3 30 5c 24 07 32 5c 24 18}  //weight: 10, accuracy: High
        $x_10_2 = {ff 07 40 80 e7 1b 40 30 d7 43 8d 14 1b 41 c0 fb 07 41 80 e3 1b 41 30 d3 0f b6 4c 24 05 89 ca 44 30 c2 8d 2c 12 c0 fa 07 80 e2 1b 48 8b 8c 24 30 01 00 00 42 32 4c 34 32 40 30 ea 41 30 ca 4c 89 ce 44 88 54 24 0a 4c 8b 8c}  //weight: 10, accuracy: High
        $x_10_3 = {38 0f b6 d2 44 0f b6 24 3a 45 89 fe 88 44 24 06 41 30 c6 88 5c 24 0b 43 8d 14 36 45 89 f0 41 c0 f8 07 41 80 e0 1b 41 30 d0 44 88 44 24 0f 45 89 e0 41 30 d8 44 30 fb 8d 14 1b c0 fb 07 80 e3 1b 30 d3 48 89 9c}  //weight: 10, accuracy: High
        $x_10_4 = {45 0f af d5 47 8d 0c 92 41 89 ca 45 0f af d3 45 89 c3 45 0f af da 47 8d 14 9b 44 0f af c6 47 8d 04 80 41 89 cb 44 0f af df 47 8d 1c 9b 01 d8 44 01 c8 42 8d 04 50 46 8d 04 40 45 01 d8 31 c0 44 29 c2 0f 94}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_DLLHijack_DAV_2147980998_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DAV!MTB"
        threat_id = "2147980998"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {b9 ca 35 05 00 e8 ?? ?? ?? ?? 48 89 c7 48 83 c7 27 48 83 e7 e0 48 89 47 f8 48 89 7d 00 4c 8d bf a3 35 05 00 4c 89 7d 10 41 b8 a3 35 05 00 48 89 f9 31 d2 e8 ?? ?? ?? ?? 4c 89 7d 08 48 89 d9 ba e5 64 05 00 45 31 c0 ff 15}  //weight: 10, accuracy: Low
        $x_10_2 = {6a 75 61 76 74 65 2e 64 6c 6c 00 00 00 73 63 61 6c 65 5f 73 68 69 66 74 73 5f 69 00}  //weight: 10, accuracy: High
        $x_10_3 = {46 63 53 72 76 2e 64 6c 6c 00 00 00 00 54 72 65 6e 64 73 53 74 61 72 74 47 72 6f 75 70 46 69 6c 65 00}  //weight: 10, accuracy: High
        $x_10_4 = {64 33 53 72 76 2e 64 6c 6c 00 00 00 00 49 6e 69 74 69 61 6c 69 7a 65 51 52 42 79 00}  //weight: 10, accuracy: High
        $x_10_5 = {48 8d 44 24 30 4c 8b ca 48 8b d6 48 89 44 24 20 ff 15 57 84 1d 00 85 c0 0f 85 87 00 00 00 48 8b 0d 60 2d 2d 00 48 8d 44 24 68 41 b9 04 00 00 00 48 89 44 24 20 4c 8b c7 48 8b d6 ff 15 24 84 1d 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_DLLHijack_MKB_2147981105_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.MKB!MTB"
        threat_id = "2147981105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {44 89 ca 41 89 c1 45 89 d0 44 89 c8 41 c1 e0 0b c1 e8 13 45 31 d0 44 31 c8 45 89 da 44 31 c0 41 c1 e8 08 41 89 d3 44 31 c0 30 01 48 83 c1 01 48 39 cb}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_MKB_2147981105_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.MKB!MTB"
        threat_id = "2147981105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {41 0f b6 40 21 41 0f b6 50 20 48 83 c1 02 49 83 c0 02 83 f0 5a 83 f2 5a c1 e0 08 0f b6 d2 09 d0 66 89 41 1e 4c 39 c9}  //weight: 30, accuracy: High
        $x_3_2 = {49 89 c0 41 83 e0 03 46 0f b6 04 01 45 30 04 02 48 83 c0 01 48 39 c2}  //weight: 3, accuracy: High
        $x_2_3 = "redist\\2022\\mfcm022\\vcom\\msiexec\" /qn /norestart" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DAW_2147981467_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DAW!MTB"
        threat_id = "2147981467"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {57 56 53 89 cb 48 83 ec 48 65 67 48 8b 00 48 8b 40 18 48 8b 50 20 48 8d 70 20 31 c0 48 39 f2 74 72 48 89 e7 b9 10 00 00 00 44 8b 4a 48 48 8b 6a 50 f3 ab 49 89 e2 49 89 e0 66 41 d1 e9 45 0f b7 c9 4c 39 c9 73 25 48 83 f9 3f 74 1f 66 44 8b 5c 4d 00 41 8d 7b bf 40 80 ff 19 77 04 41 83 cb 20 45 88 1a 48 ff c1 49 ff c2 eb d6 b9 05 15 00 00 45 0f be 08 45 84 c9 74 0b 6b c9 21 49 ff c0 44 01 c9 eb ec 39 cb 75 06 48 8b 42 20 eb 07 48 8b 12 eb 89 31 c0 48 83 c4 48 5b}  //weight: 10, accuracy: High
        $x_10_2 = {89 c1 8a 44 24 33 33 44 24 34 31 e8 31 d0 31 f8 44 31 f8 31 f0 31 c8 44 31 d0 44 31 c8 44 31 e0 41 88 00 89 d0 31 e8 32 44 24 35 31 f8 32 44 24 36 31 f0 32 44 24 37 31 c8 44 31 d8 44 31 c8 44 31 e0 41 88 40 01 8a 44 24 34 31 e8 49 83 c0 04 31 f8 32 44 24 36 44 31 f8 31 f0 44 31 f0 31 c8 44 31 d8 44 31 d0 44 31 e0 41 88 40 fe 8a 44 24 33 31 e8 32 44 24 35 31 f8 31 f0 44 31 f0 32 44 24 37 31 c8 44 31 d8 44 31 d0 44 31 c8 41 88 40 ff 4c 39 44}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_DLLHijack_PAB_2147981989_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.PAB!MTB"
        threat_id = "2147981989"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {4c 01 d1 4d 0f 43 ed 90 0f b6 c1 4d 0f 46 c9 90 8a 4c 04 60 77 0b 7f 09 7e 07 7f 05 eb 03 99 e2 71 90 41 30 0b 4d 0f 4b ff 90 49 01 fb}  //weight: 3, accuracy: High
        $x_1_2 = "\\\\.\\NcpLoop" ascii //weight: 1
        $x_1_3 = "MIF32RWSGA" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DAX_2147982687_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DAX!MTB"
        threat_id = "2147982687"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {55 48 81 ec e0 06 00 00 48 8d ac 24 80 00 00 00 48 89 ca 48 89 95 f8}  //weight: 10, accuracy: High
        $x_10_2 = {83 f8 00 75 1e 8b 85 14 03 00 00 b9 10 00 00 00 d3 e8 25 ff 00 00 00 89 45 0c 3d ff 00 00 00 76 10 eb 02 eb 9a 48 8b 8d f8 00 00 00 e8 9b 52 f7 ff 8b 45 0c 88 45 0b 88 85 5f 01 00 00 3c 00 75 07 eb 2b e9 77 ff ff ff 44 8a 4d 0b 48 8b 8d f8 00 00 00 48 8d 95 f0 02 00 00 4c 8d 85 08 02 00 00 e8}  //weight: 10, accuracy: High
        $x_10_3 = {48 8b 4d b0 48 8b 45 c8 4c 8b 4d c0 49 89 c8 4d 01 c8 48 89 c2 4c 01 ca 4c 39 c0 0f 93 c0 48 39 d1 0f 93 c1 08 c8 a8 01 75 33 eb 33 eb d2 48 8b 8d f8 00 00 00 e8 4d 04 ed ff 4c 8b 45 c0 48 8b 55 b0 48 8b 4d c8 e8}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DAZ_2147982755_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DAZ!MTB"
        threat_id = "2147982755"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {33 d2 b9 02 00 00 00 33 f6 ff 15 ?? ?? ?? ?? 48 8b f8 48 83 f8 ff 75 04 33 c0 eb ?? 48 8d 54 24 20 c7 44 24 20 38 02 00 00 48 8b cf ff 15 ?? ?? ?? ?? 85 c0 74 ?? 0f 1f 00 48 83 7b 18 07 48 8b d3 76 03 48 8b 13 48 8d 4c 24 4c e8 ?? ?? ?? ?? 85 c0 74 ?? 48 8d 54 24 20 48 8b cf ff 15 ?? ?? ?? ?? 85 c0 75}  //weight: 10, accuracy: Low
        $x_10_2 = {49 b9 15 ae 47 e1 7a 14 ae 47 4c 8d 15 ?? ?? ?? ?? 0f 1f 40 00 66 0f 1f 84 00 00 00 00 00 49 8b c1 48 f7 e1 48 8b c1 48 2b c2 48 d1 e8 48 03 c2 48 8b d1 48 c1 e8 06 48 6b c0 64 48 2b d0 42 0f b6 04 12 30 04 0f 48 ff c1 49 3b c8 72 d0}  //weight: 10, accuracy: Low
        $x_10_3 = {48 8b 4c 24 70 48 8d 45 98 4c 89 64 24 48 45 33 c9 48 89 44 24 40 45 33 c0 48 8b 45 88 33 d2 4c 89 64 24 38 48 89 44 24 30 44 89 64 24 28 44 89 64 24 20 4c 89 65 98 ff 15}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DBA_2147982756_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DBA!MTB"
        threat_id = "2147982756"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 89 55 10 48 8b 4d 10 e8 ?? ?? ?? ?? 48 89 c1 4c 89 fa 49 89 f0 ff 15 ?? ?? ?? ?? 85 c0 0f 88 ?? ?? ?? ?? 48 83 c6 06 48 83 c7 01 4c 39 e7 0f 85}  //weight: 10, accuracy: Low
        $x_10_2 = {48 8d 45 5c 48 89 44 24 20 48 8d 95 ?? ?? ?? ?? 4c 8d 45 38 48 c7 c1 ff ff ff ff 41 b9 20 00 00 00 e8}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DBB_2147982847_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DBB!MTB"
        threat_id = "2147982847"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {0c 3f 3d f1 b5 79 5e a2 89 91 76 79 e7 70 4b b4 4f 68 47 b3 16 fc c7 41 8a 9f 7e 3a 8b 36 6d f4 6c 89 0f 1f 34 e6 d2 73 5e ac 43 fa 89 51 8b 27 f3 ba 38 eb 7c 9e 57 85 09 4b bb c4 e2 ce 22 85 0d e1 69 22 a6 ad 42 e7 ed 99 0c 3f 21 f1 b0 79 54 a2 8b 91 63 79 fa 70 4d b4 4e 68 75 b3 29 fc c2 41 8b 9f 74 3a 82 36 6f f4 27 89 44 1f 29 e6 cf 73 3b ac 83 04 4c fa 92 51 89 27 f7 ba 32 eb 5c 9e 57 85 09 4b bb c4 c9 ce 06 85 1b e1 6b 22 9f ad 5c e7 de 99 1d 3f 27 f1 b9 79 10 a2 aa 91 70 79 e1 70}  //weight: 10, accuracy: High
        $x_10_2 = {fa 99 51 9c 27 e9 ba 38 eb 61 9e 38 85 3f ca d0 61 d8 17 b1 8a 57 4f fa b0 51 b8 27 c5 ba 16 eb 5b 9e 79 85 6f 4b 68 fa 8f 51 86 27 f5 ba 34 eb 6e 9e 5b 85 07 4b aa c4 e1 ce 0a 85 1a e1 0e 22 52 fa df 51 d7 27 dd ba 14 eb 35 9e 64 85 6f 4b 6f fa 84 51 85 27 e8 ba 39 eb 0f 9e 45 fa ac 51 a7 27 cf ba 12}  //weight: 10, accuracy: High
        $x_10_3 = {fa 99 51 9b 27 f5 ba 32 eb 62 9e 6a 85 00 4b a0 c4 ca ce 67 85 5d fa 99 51 9b 27 f5 ba 32 eb 62 9e 0b 85 5d 4b 93 c4 cd ce 0a 85 08 e1 7c 22 b7 ad 6d e7 cf 99 0e 3f 34 f1 b9 79 53 a2 c6 91 67 79 f6 70 41 b4 21 68 5d fa 99 51 9b 27 f5 ba 32 eb 62 9e 0b 85 5d 4b 93 c4 dd ce 13 85 0f e1 63 22 ac ad}  //weight: 10, accuracy: High
        $x_10_4 = {78 35 c8 7f e4 82 35 db 98 a4 e6 51 06 75 0c b3 0e db e0 10 ac e1 ad 14 d2 f0 07 fd 22 65 53 c7 35 51 3c 26 cd c4 6b b3 51 d1 c7 a3 c7 20 fa 5c 7b 0a e3 f3 76 1a 8f 6a d3 37 52 8c 62 59 a4 f0 94 ef 44 6f 22 2d 49 04 35 a0 4a 37 4b cd d1 fb 79 e8 a8 6f 44 8b 22 9a 86 d1 e9 19 c6 dd f6 cc 47}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_DLLHijack_GQ_2147982884_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.GQ!MTB"
        threat_id = "2147982884"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {66 0f 1f 44 00 00 41 0f b6 0c 12 69 c0 ?? ?? ?? ?? 05 ?? ?? ?? ?? 41 89 c0 41 c1 e8 10 44 31 c1 41 88 0c 11 48 83 c2 01 48 83 fa 0e}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_GR_2147983002_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.GR!MTB"
        threat_id = "2147983002"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {49 89 d2 ba ?? ?? ?? ?? 69 d2 ?? ?? ?? ?? 81 c2 ?? ?? ?? ?? 41 89 d1 41 c1 e9 10 45 32 0c 02 44 88 0c 01 48 ff c0 41 39 c0}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DLLHijack_DBC_2147984258_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DLLHijack.DBC!MTB"
        threat_id = "2147984258"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DLLHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 8b 04 25 60 00 00 00 48 8b 40 18 4c 8d 50 20 48 8b 40 20 49 39 c2 74 4a 66 83 78 48 17 4c 8b 40 50 76 3a 4d 85 c0 74 35 66 45 8b 08 41 83 c9 20 66 41 83 f9 6b 75 26 66 45 8b 48 02 41 83 c9 20 66 41 83 f9 65 75 16 66 41 83 78 0c 33 75 0e 66 41 83 78 0e 32 75 06 48 8b 48 20 eb 05 48 8b 00 eb b1 48 89 0d}  //weight: 10, accuracy: High
        $x_10_2 = {8b 54 24 0c 83 c2 18 88 51 09 c6 41 05 74 c6 41 07 64 c6 41 03 79 c6 41 06 2e c6 41 02 72 8b 54 24 0c 83 c2 53 88 51 09 8b 54 24 0c 83 c2 49 88 11 c6 41 08 6c c6 41 01 63 c6 41 04 70 8b 54 24 0c 8b 4c}  //weight: 10, accuracy: High
        $x_10_3 = {45 31 c0 d1 e8 41 89 c6 45 39 f0 73 36 66 42 8b 44 42 08 89 c7 66 25 ff 0f 66 c1 ef 0c 66 83 ff 0a 75 0c 0f b7 c0 4c 01 c8 48 01 34 03 eb 0f 66 83 ff 03 75 09 0f b7 c0 4c 01 c8 01 34 03 49 ff c0 eb c5 89 c8 41 01 ca 48 01 c2}  //weight: 10, accuracy: High
        $x_10_4 = "{\"mode\":\"stealth_hijack\",\"hijack_dir\":\"%s\",\"e1\":\"%s\",\"e2\":\"%s\"}" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

