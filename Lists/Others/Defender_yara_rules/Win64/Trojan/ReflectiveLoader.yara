rule Trojan_Win64_ReflectiveLoader_EM_2147850298_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ReflectiveLoader.EM!MTB"
        threat_id = "2147850298"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ReflectiveLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {4c 8d 3c 3a 49 83 c7 28 48 89 d6 48 01 fe 4c 89 7c 24 78 89 9c 24 80 00 00 00 48 89 4c 24 58 48 8d 04 31 48 83 c0 28 48 89 44 24 50 48 89 84 24 88 00 00 00 44 89 b4 24 90 00 00 00 48 8d 9c 24 98 00 00 00 48 c7 03 00 00 00 00 48 89 5c 24 20}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ReflectiveLoader_RDA_2147914871_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ReflectiveLoader.RDA!MTB"
        threat_id = "2147914871"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ReflectiveLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "reflective_dll.x64.dll" ascii //weight: 2
        $x_1_2 = "Failed to get the DLL file size" ascii //weight: 1
        $x_1_3 = "[+] Injected the '%s' DLL into process %d." ascii //weight: 1
        $x_1_4 = "Failed to inject the DLL" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ReflectiveLoader_OFA_2147947239_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ReflectiveLoader.OFA"
        threat_id = "2147947239"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ReflectiveLoader"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {5b bc 4a 6a}  //weight: 1, accuracy: High
        $x_1_2 = {5d 68 fa 3c}  //weight: 1, accuracy: High
        $x_1_3 = {8e 4e 0e ec}  //weight: 1, accuracy: High
        $x_1_4 = {aa fc 0d 7c}  //weight: 1, accuracy: High
        $x_1_5 = {54 ca af 91}  //weight: 1, accuracy: High
        $x_1_6 = {b8 0a 4c 53}  //weight: 1, accuracy: High
        $x_10_7 = "ReflectiveLoader" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ReflectiveLoader_A_2147984118_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ReflectiveLoader.A"
        threat_id = "2147984118"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ReflectiveLoader"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8b c2 4c 8d 4c 24 20 c1 e8 1e 8b ca 83 e0 01 c1 e9 1d 83 e1 01 48 8d 0c 48 8b c2 c1 e8 1f 48 8d 0c 48}  //weight: 2, accuracy: High
        $x_2_2 = {41 8b 5e 68 8b 6f 08 48 ff cb 8b 77 10 49 0b ec 48 f7 d3 48 23 dd 85 f6 75 ?? 8b 47 24 a8 40 74 ?? 41 8b 70 20 eb ?? 84 c0 79 ?? 41 8b 70 24}  //weight: 2, accuracy: Low
        $x_3_3 = {42 81 3c 29 50 45 00 00 4a 8d 2c 29 0f 85 ?? ?? ?? ?? b8 64 86 00 00 66 39 45 04 0f 85 ?? ?? ?? ?? 8b 55 38 f6 c2 01}  //weight: 3, accuracy: Low
        $x_3_4 = {48 8b 03 48 8b cd 4c 8b 4f 40 4c 8b 47 58 48 85 c0 79 ?? 0f b7 d0 eb ?? 49 8d 57 02 48 03 d0 41 ff d1 48 89 06 48 85 c0 74 ?? 48 83 c3 08 48 83 c6 08 48 83 3b 00 75 ?? 49 83 c6 14}  //weight: 3, accuracy: Low
        $x_2_5 = {8b 5f 0c 8b 57 14 49 03 df 44 8b 47 10 48 8b cb 49 03 d5 e8 ?? ?? ?? ?? 89 5f 08}  //weight: 2, accuracy: Low
        $x_3_6 = {41 0f b7 00 8b c8 c1 e8 0c 81 e1 ff 0f 00 00 83 f8 03 74 ?? 83 f8 0a 75 ?? 48 01 1c 0a eb ?? 01 1c 0a}  //weight: 3, accuracy: Low
        $x_3_7 = {8b 02 48 8d 52 04 48 03 c7 4d 8d 40 02 48 89 01 48 8d 49 10 41 0f b7 40 fe 41 ff c1 66 89 41 f8 8b 43 18 44 3b c8 72 ?? 48 8b 4e 50}  //weight: 3, accuracy: Low
        $x_2_8 = {48 89 5c 24 08 57 48 83 ec 40 49 8b d8 e8 ?? ?? ?? ?? 48 8b f8 48 85 c0 74 ?? 48 8b d3 48 8b c8 e8 ?? ?? ?? ?? 48 85 c0 75 ?? 48 8b cf e8 ?? ?? ?? ?? 33 c0}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_3_*))) or
            (all of ($x*))
        )
}

