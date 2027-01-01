rule Trojan_MSIL_WebShell_CCGU_2147900872_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.CCGU!MTB"
        threat_id = "2147900872"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0a 25 16 9a 74 ?? 00 00 01 fe ?? ?? ?? 25 17 9a 74 ?? 00 00 01 fe ?? ?? ?? 25 ?? 9a 17 28 ?? 00 00 0a ?? 26 03}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_HNA_2147907167_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.HNA!MTB"
        threat_id = "2147907167"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {59 00 57 00 4e 00 68 00 59 00 32 00 4d 00 77 00 4e 00 57 00 46 00 68 00 5a 00 6d 00 46 00 6d 00 4e 00 67 00 3d 00 3d 00 00 07 67 00 6f 00 76}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_HNE_2147907711_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.HNE!MTB"
        threat_id = "2147907711"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {00 41 70 70 5f 57 65 62 5f}  //weight: 1, accuracy: High
        $x_49_2 = {5f 00 5f 00 52 00 65 00 6e 00 64 00 65 00 72 00 5f 00 5f 00 63 00 6f 00 6e 00 74 00 72 00 6f 00 6c 00 31 00 2e 00 66 00 75 00 6e 00 00}  //weight: 49, accuracy: High
        $x_49_3 = {66 00 75 00 6e 00 00 19 72 00 65 00 74 00 75 00 72 00 6e 00 20 00 76 00 61 00 6c 00 75 00 65 00}  //weight: 49, accuracy: High
        $x_25_4 = {56 73 61 45 6e 67 69 6e 65 00 4d 69 63 72 6f 73 6f 66 74 2e 4a 53 63 72 69 70 74 2e 56 73 61 00 49 6d 70 6f 72 74 00 50 61 63 6b 61 67 65 00 49 4e 65 65 64 45 6e 67 69 6e 65 00 49 52 65 71 75 69 72 65 73 53 65 73 73 69 6f 6e 53 74 61 74 65 00 53 79 73 74 65 6d 2e 57 65 62 2e 53 65 73 73 69 6f 6e 53 74 61 74 65 00 49 48 74 74 70 48 61 6e 64 6c 65 72 00 50 61 67 65 00 53 79 73 74 65 6d}  //weight: 25, accuracy: High
        $x_25_5 = {00 45 76 61 6c 75 61 74 65 50 6c 75 73 00 75 6e 65 73 63 61 70 65 00 4a 53 63 72 69 70 74 45 76 61 6c 75 61 74 65 00 50 6f 70 53 63 72 69 70 74 4f 62 6a 65 63 74 00 41 64 64 57 72 61 70 70 65 64 46 69 6c 65 44 65 70 65 6e 64 65 6e 63 69 65 73 00 67 65 74 5f 52 65 71 75 65 73 74 00 56 61 6c 69 64 61 74 65 49 6e 70 75 74 00 43 72 65 61 74 65 45 6e 67 69 6e 65 57 69 74 68 54 79 70 65 00 41 70 70 5f 57 65 62}  //weight: 25, accuracy: High
        $x_19_6 = {41 64 64 57 72 61 70 70 65 64 46 69 6c 65 44 65 70 65 6e 64 65 6e 63 69 65 73 00 56 61 6c 69 64 61 74 65 49 6e 70 75 74 00 43 72 65 61 74 65 45 6e 67 69 6e 65 57 69 74 68 54 79 70 65 00 41 70 70 5f 57 65 62 5f}  //weight: 19, accuracy: High
        $x_3_7 = {00 4a 53 63 72 69 70 74 45 76 61 6c 75 61 74 65 00}  //weight: 3, accuracy: High
        $x_3_8 = {00 50 6f 70 53 63 72 69 70 74 4f 62 6a 65 63 74 00}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_25_*) and 1 of ($x_19_*) and 2 of ($x_3_*))) or
            ((2 of ($x_25_*))) or
            ((1 of ($x_49_*) and 1 of ($x_1_*))) or
            ((1 of ($x_49_*) and 1 of ($x_3_*))) or
            ((1 of ($x_49_*) and 1 of ($x_19_*))) or
            ((1 of ($x_49_*) and 1 of ($x_25_*))) or
            ((2 of ($x_49_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_WebShell_HNC_2147907890_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.HNC!MTB"
        threat_id = "2147907890"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {46 61 73 74 4f 62 6a 65 63 74 46 61 63 74 6f 72 79 5f 61 70 70 5f 77 65 62 5f [0-48] 5f 5f 41 53 50 00}  //weight: 1, accuracy: Low
        $x_1_2 = {00 09 70 00 61 00 73 00 73 00 00 03 2d 00 01 01 00 0f 70 00 61 00 79 00 6c 00 6f 00 61 00 64 00 00 09 4c 00 6f 00 61 00 64}  //weight: 1, accuracy: High
        $x_1_3 = {00 46 72 6f 6d 42 61 73 65 36 34 53 74 72 69 6e 67 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_HNH_2147908329_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.HNH!MTB"
        threat_id = "2147908329"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "App_Web_" ascii //weight: 1
        $x_1_2 = {00 42 69 6e 61 72 79 52 65 61 64 00}  //weight: 1, accuracy: High
        $x_1_3 = {00 52 69 6a 6e 64 61 65 6c 4d 61 6e 61 67 65 64 00}  //weight: 1, accuracy: High
        $x_1_4 = {00 43 72 65 61 74 65 44 65 63 72 79 70 74 6f 72 00}  //weight: 1, accuracy: High
        $x_1_5 = {53 65 73 73 69 6f 6e 00}  //weight: 1, accuracy: High
        $x_10_6 = {12 7d 1d 05 04 20 01 1c 0e 04 20 01}  //weight: 10, accuracy: High
        $x_10_7 = {00 07 63 00 76 00 62 00 00 0f 63 00 6d 00 64 00 2e 00 65 00 78 00 65 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 5 of ($x_1_*))) or
            ((2 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_WebShell_HNB_2147911050_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.HNB!MTB"
        threat_id = "2147911050"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "310"
        strings_accuracy = "Low"
    strings:
        $x_50_1 = {5f 61 73 70 78 [0-48] 41 53 50}  //weight: 50, accuracy: Low
        $x_50_2 = {46 61 73 74 4f 62 6a 65 63 74 46 61 63 74 6f 72 79 5f 61 70 70 5f 77 65 62 5f [0-48] 5f 5f 41 53 50 00}  //weight: 50, accuracy: Low
        $x_50_3 = {53 79 73 74 65 6d 2e 57 65 62 00 53 79 73 74 65 6d 2e [0-37] 65 62 2e 53 65 73 73 69 6f 6e 53 74 61 74 65 00 49 52 65 71 75 69 72 65 73 53 65 73 73 69 6f 6e 53 74 61 74 65}  //weight: 50, accuracy: Low
        $x_50_4 = {6d 73 63 6f 72 6c 69 62 00 53 79 73 74 65 6d 00 4f 62 6a 65 63 74}  //weight: 50, accuracy: High
        $x_50_5 = {43 72 65 61 74 65 5f 41 53 50 5f [0-80] 5f 61 73 ?? 78 00}  //weight: 50, accuracy: Low
        $x_50_6 = {53 79 73 74 65 6d 2e 43 6f 64 65 44 6f 6d 2e 43 6f 6d 70 69 6c 65 72 00 47 65 6e 65 72 61 74 65 64 43 6f 64 65 41 74 74 72 69 62 75 74 65 00 53 79 73 74 65 6d}  //weight: 50, accuracy: High
        $x_10_7 = {43 72 79 70 74 6f 67 72 61 70 68 79 00 52 69 6a 6e 64 61 65 6c 4d 61 6e 61 67 65 64 00 53 79 6d 6d 65 74 72 69 63 41 6c 67 6f 72 69 74 68 6d 00 49 43 72 79 70 74 6f 54 72 61 6e 73 66 6f 72 6d 00 43 72 65 61 74 65 44 65 63 72 79 70 74 6f 72 00 54 72 61 6e 73 66 6f 72 6d 46 69 6e 61 6c 42 6c 6f 63 6b 00 53 79 73 74 65 6d 2e 52 65 66 6c 65 63 74 69 6f 6e 00 41 73 73 65 6d 62 6c 79 00 4c 6f 61 64 00 43 72 65 61 74 65 49 6e 73 74 61 6e 63 65 00 45 71 75 61 6c 73 00}  //weight: 10, accuracy: High
        $x_10_8 = {00 67 65 74 5f 49 74 65 6d 00 41 73 73 65 6d 62 6c 79 00 4c 6f 61 64 00 43 72 65 61 74 65 49 6e 73 74 61 6e 63 65}  //weight: 10, accuracy: High
        $x_3_9 = {00 46 72 6f 6d 42 61 73 65 36 34 53 74 72 69 6e 67 00}  //weight: 3, accuracy: High
        $x_1_10 = {00 67 65 74 5f 54 6f 74 61 6c 42 79 74 65 73 00}  //weight: 1, accuracy: High
        $x_1_11 = {00 43 6f 6e 76 65 72 74 00}  //weight: 1, accuracy: High
        $x_1_12 = {00 67 65 74 5f 52 65 73 70 6f 6e 73 65 00}  //weight: 1, accuracy: High
        $x_1_13 = {00 48 74 74 70 52 65 73 70 6f 6e 73 65 00}  //weight: 1, accuracy: High
        $x_1_14 = {00 42 69 6e 61 72 79 52 65 61 64 00}  //weight: 1, accuracy: High
        $x_1_15 = {00 52 69 6a 6e 64 61 65 6c 4d 61 6e 61 67 65 64 00}  //weight: 1, accuracy: High
        $x_1_16 = {00 42 69 6e 61 72 79 57 72 69 74 65 00}  //weight: 1, accuracy: High
        $x_10_17 = {00 42 79 74 65 00 43 6f 6e 63 61 74 00 54 6f 49 6e 74 33 32 00 4c 6f 61 64 00 67 65 74 5f 54 6f 74 61 6c 42 79 74 65 73}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((6 of ($x_50_*) and 1 of ($x_3_*) and 7 of ($x_1_*))) or
            ((6 of ($x_50_*) and 1 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_WebShell_AQ_2147923791_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.AQ!MTB"
        threat_id = "2147923791"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {0a 16 0b 38 ?? 00 00 00 00 02 1d 8d ?? 00 00 01 13 05 11 05 16 72 ?? ?? 00 70 a2 11 05 17 02 06 07 9a 28 ?? 00 00 06 a2 11 05 18 72 ?? ?? 00 70 a2 11 05 19 07 8c ?? 00 00 01 a2 11 05 1a 72 ?? ?? 00 70 a2 11 05 1b 06 07 9a a2 11 05 1c 72 ?? ?? 00 70 a2 11}  //weight: 3, accuracy: Low
        $x_1_2 = "Clear All Thread ...." wide //weight: 1
        $x_1_3 = "8f34b0861bce1e0536a2a3d33c7a0f39" wide //weight: 1
        $x_1_4 = "File time clone success!" wide //weight: 1
        $x_1_5 = "siyuanceshi@163.com" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_ACH_2147944105_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.ACH!MTB"
        threat_id = "2147944105"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0a 02 06 7d ?? 00 00 0a 06 02 6f ?? 00 00 0a 00 06 72 ?? ?? 00 70 6f ?? 00 00 0a 00 06 18 6f ?? 00 00 0a 00 06 72 ?? ?? 00 70 6f ?? 00 00 0a 00 06 72 ?? ?? 00 70 6f ?? 00 00 0a 00 06 0b 2b 00 07 2a}  //weight: 2, accuracy: Low
        $x_2_2 = {0a 02 06 7d ?? ?? 00 0a 06 02 6f ?? 00 00 0a 00 06 72 ?? ?? 00 70 6f ?? 00 00 0a 00 06 18 6f ?? 00 00 0a 00 06 72 ?? ?? 00 70 6f ?? 00 00 0a 00 06 72 ?? ?? 00 70 6f ?? 00 00 0a 00 06 1f 19 6f ?? 00 00 0a 00 06 0b 2b 00 07 2a}  //weight: 2, accuracy: Low
        $x_1_3 = "hidBaoBiao" wide //weight: 1
        $x_1_4 = "txtPassWord" wide //weight: 1
        $x_1_5 = "d4539315521e0e79" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 3 of ($x_1_*))) or
            ((2 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_WebShell_GVB_2147945398_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.GVB!MTB"
        threat_id = "2147945398"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {28 0f 00 00 06 2c 14 7e 02 00 00 04 72 15 00 00 70 28 2f 00 00 0a 80 02 00 00 04 06 72 1d 00 00 70 7e 02 00 00 04 28 2f 00 00 0a 7d 18 00 00 04 06 fe 06 48 00 00 06 73 30 00 00 0a 28 31 00 00 0a 6f 32 00 00 0a 2a}  //weight: 5, accuracy: High
        $x_2_2 = "powershell" wide //weight: 2
        $x_2_3 = "RunAs" wide //weight: 2
        $x_1_4 = "/restart" wide //weight: 1
        $x_1_5 = "/suicide" wide //weight: 1
        $x_1_6 = "/startup" wide //weight: 1
        $x_1_7 = "/delstartup" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 1 of ($x_2_*) and 4 of ($x_1_*))) or
            ((1 of ($x_5_*) and 2 of ($x_2_*) and 2 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_WebShell_AUAB_2147947492_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.AUAB!MTB"
        threat_id = "2147947492"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {01 25 16 72 97 03 00 70 d0 ?? 00 00 01 16 73 ?? 00 00 0a a2 25 17 72 9f 03 00 70 d0 ?? 00 00 01 17 73 ?? 00 00 0a a2 25 18 72 c5 03 00 70 d0 ?? 00 00 01 18 73 ?? 00 00 0a a2 25 19 72 d7 03 00 70 d0 ?? 00 00 01 19 73 ?? 00 00 0a a2 02}  //weight: 4, accuracy: Low
        $x_2_2 = {06 02 72 69 03 00 70 28 ?? 00 00 0a 7e ?? 00 00 04 16 40 ?? 00 00 00 17 8d ?? 00 00 01 0a 06 16 72 69 03 00 70 a2 02 06 28 ?? 00 00 0a 80 ?? 00 00 04 17 80 ?? 00 00 04 02 28 ?? 00 00 0a 20 80 c3 c9 01 28 ?? 00 00 0a 2a}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_MR_2147947656_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.MR!MTB"
        threat_id = "2147947656"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {08 09 94 0a 00 06 03 fe 01 16 fe 01 13 04 11 04 2d 04 17 0b de 15 00 09 17 58 0d}  //weight: 5, accuracy: High
        $x_10_2 = {0a 06 16 1b 9e 06 17 17 9e 06 18 1a 9e 06}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_AHBB_2147948009_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.AHBB!MTB"
        threat_id = "2147948009"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {16 fe 01 13 07 11 07 2d 0c 7e ?? 00 00 0a 13 06 38 8e 00 00 00 28 ?? ?? 00 0a 72 ?? ?? 00 70 1e 1f 30 6f ?? ?? 00 0a 16 1e 6f ?? ?? 00 0a 6f ?? ?? 00 0a 0a 28 ?? ?? 00 0a 72 ?? ?? 00 70 1e 1f 30 6f ?? ?? 00 0a 16 1e 6f ?? ?? 00 0a 6f ?? ?? 00 0a 0b 03 28 ?? ?? 00 0a 0c 73 ?? ?? 00 0a 0d 73 ?? ?? 00 0a 13 04 11 04 09 06 07 6f ?? ?? 00 0a 17 73 ?? ?? 00 0a 13 05 11 05 08 16 08 8e 69 6f ?? ?? 00 0a 00 11 05 6f ?? ?? 00 0a 00 28 ?? ?? 00 0a 11 04 6f ?? ?? 00 0a 6f ?? ?? 00 0a 13 06 2b 00 11 06 2a}  //weight: 5, accuracy: Low
        $x_2_2 = {16 fe 01 13 06 11 06 2d 0d 00 7e ?? 00 00 0a 13 05 38 c6 00 00 00 03 2d 1c 02 28 ?? ?? 00 0a 72 ?? ?? 00 70 72 ?? ?? 00 70 6f ?? ?? 00 0a 28 ?? ?? 00 0a 2b 0b 28 ?? ?? 00 0a 02 6f ?? ?? 00 0a 00 0a 14 0b 73 ?? ?? 00 0a 0c 00 73 ?? ?? 00 0a 0d 09 03 2d 12 08 7e ?? 00 00 04 7e ?? 00 00 04 6f ?? ?? 00 0a 2b 10 08 7e ?? 00 00 04 7e ?? 00 00 04 6f ?? ?? 00 0a 00 17 73 ?? ?? 00 0a 13 04 11 04 06 16 06 8e 69 6f ?? ?? 00 0a 00 11 04 6f ?? ?? 00 0a 00 09 6f ?? ?? 00 0a 0b 00 de 12}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_AQBB_2147948385_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.AQBB!MTB"
        threat_id = "2147948385"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 07 06 28 ?? ?? 00 0a 6f ?? ?? 00 0a 28 ?? ?? 00 0a 28 ?? ?? 00 0a 72 ?? ?? 00 70 72 ?? ?? 00 70 6f ?? ?? 00 0a 0c 02 6f ?? ?? 00 0a 6f ?? ?? 00 0a 07 6f ?? ?? 00 0a 28 ?? ?? 00 0a 0d 73 ?? ?? 00 0a 28 ?? ?? 00 0a 06 6f ?? ?? 00 0a 28 ?? ?? 00 0a 06 6f ?? ?? 00 0a 6f ?? ?? 00 0a 09 16 09 8e 69 6f ?? ?? 00 0a 0d 02 6f ?? ?? 00 0a 6f ?? ?? 00 0a 72 ?? ?? 00 70 6f ?? ?? 00 0a 14 fe 01 16 fe 01 13 07 11 07 2d 63 00 02 6f ?? ?? 00 0a 6f ?? ?? 00 0a 72 ?? ?? 00 70 d0 ?? 00 00 01 28 ?? ?? 00 0a 72 ?? ?? 00 70 17 8d ?? 00 00 01 13 08 11 08 16 d0 ?? 00 00 1b 28 ?? ?? 00 0a a2 11 08 28 ?? ?? 00 0a 14 17 8d ?? 00 00 01 13 09 11 09 16 09 a2 11 09}  //weight: 5, accuracy: Low
        $x_2_2 = {0a 13 04 02 6f ?? ?? 00 0a 6f ?? ?? 00 0a 72 ?? ?? 00 70 6f ?? ?? 00 0a 74 ?? 00 00 01 72 ?? ?? 00 70 6f ?? ?? 00 0a 13 05 11 05 11 04 6f ?? ?? 00 0a 26 11 05 09 6f ?? ?? 00 0a 26 11 05 6f ?? ?? 00 0a 26 11 04 6f ?? ?? 00 0a 13 06}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_MKV_2147948847_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.MKV!MTB"
        threat_id = "2147948847"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {d0 16 00 00 01 28 ?? 00 00 0a 28 ?? 00 00 0a 72 67 01 00 70 6f ?? 00 00 0a 0a 06 14 28 ?? 00 00 0a 0d 09 2c 0d 00 72 a3 01 00 70 13 04 38 38 01 00 00 06 72 0f 02 00 70 6f ?? 00 00 0a 0b 07 14 28 ?? 00 00 0a 13 05 11 05 2c 0d}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_AOCB_2147949203_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.AOCB!MTB"
        threat_id = "2147949203"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 0b 07 72 ?? 00 00 70 1f 28 6f ?? 00 00 0a 0c 08 14 16 8d ?? 00 00 01 6f ?? 00 00 0a 74 ?? 00 00 01 0d 02 28 ?? 00 00 0a 1f 09 8d ?? 00 00 01 13 04 11 04 16 09 6f ?? 00 00 0a a2 11 04 17 72 ?? ?? 00 70 a2 11 04 18 09 6f ?? 00 00 0a 8c ?? 00 00 01 a2 11 04 19 72 ?? ?? 00 70 a2 11 04 1a 09 6f ?? 00 00 0a a2 11 04 1b 72 ?? ?? 00 70 a2 11 04 1c 09 6f ?? 00 00 0a a2 11 04 1d 72 ?? ?? 00 70 a2 11 04 1e 09 6f ?? 00 00 0a 8c ?? 00 00 01 a2 11 04 28 ?? 00 00 0a 6f ?? 00 00 0a 2a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_MZB_2147950310_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.MZB!MTB"
        threat_id = "2147950310"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {02 72 81 74 00 70 28 ?? 00 00 0a 00 7e 18 00 00 04 0b 07 2d 2e 00 02 28 ?? 00 00 0a 80 19 00 00 04 17 8d 4a 00 00 01 0a 06 16 72 81 74 00 70 a2 02 06 28 ?? 00 00 0a 80 1a 00 00 04 17 80 18 00 00 04 00 02 28 ?? 00 00 0a 20 80 c3 c9 01 6f ?? 00 00 0a 00 00 2a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_AXDB_2147950638_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.AXDB!MTB"
        threat_id = "2147950638"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 07 06 28 ?? 00 00 0a 6f ?? 00 00 0a 28 ?? 00 00 0a 28 ?? 00 00 0a 72 ?? 00 00 70 72 ?? 00 00 70 6f ?? 00 00 0a 0c 02 6f ?? 00 00 0a 6f ?? 00 00 0a 07 6f ?? 00 00 0a 28 ?? 00 00 0a 0d 73 ?? 00 00 0a 28 ?? 00 00 0a 06 6f ?? 00 00 0a 28 ?? 00 00 0a 06 6f ?? 00 00 0a 6f ?? 00 00 0a 09 16 09 8e 69 6f ?? 00 00 0a 0d 02 6f ?? 00 00 0a 6f ?? 00 00 0a 72 ?? 00 00 70 6f ?? 00 00 0a 2d 60}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_AHEB_2147951198_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.AHEB!MTB"
        threat_id = "2147951198"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 16 02 6f ?? 00 00 0a 6f ?? 00 00 0a 6f ?? 00 00 0a 6f ?? 00 00 0a 0b 02 6f ?? 00 00 0a 6f ?? 00 00 0a 72 ?? ?? 00 70 6f ?? 00 00 0a 14 fe 01 16 fe 01 13 05 11 05 2d 63 00 02 6f ?? 00 00 0a 6f ?? 00 00 0a 72 ?? ?? 00 70 d0 ?? 00 00 01 28 ?? 00 00 0a 72 ?? ?? 00 70 17 8d ?? 00 00 01 13 06 11 06 16 d0 ?? 00 00 1b 28 ?? 00 00 0a a2 11 06 28 ?? 00 00 0a 14 17 8d ?? 00 00 01 13 07 11 07 16 07 a2 11 07}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_CB_2147951249_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.CB!MTB"
        threat_id = "2147951249"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {41 70 70 5f 57 65 62 5f [0-15] 2e 64 6c 6c}  //weight: 2, accuracy: Low
        $x_2_2 = "Factory_app_web_" ascii //weight: 2
        $x_2_3 = {4d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 2e 00 4e 00 45 00 54 00 5c 00 46 00 72 00 61 00 6d 00 65 00 77 00 6f 00 72 00 6b}  //weight: 2, accuracy: High
        $x_5_4 = {63 00 6d 00 64 00 00 09 70 00 6f 00 73 00 74}  //weight: 5, accuracy: High
        $x_5_5 = {77 00 65 00 62 00 73 00 68 00 65 00 6c 00 6c}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_FPP_2147951551_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.FPP!MTB"
        threat_id = "2147951551"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {13 04 00 02 28 ?? 00 00 0a 72 52 05 00 70 28 ?? 00 00 0a 00 0a 00 02 28 ?? 00 00 0a 72 60 05 00 70 28 ?? 00 00 0a 00 0b 06 39 11 01 00 00 06 72 6e 05 00 70 28 ?? 00 00 0a 3a 01 01 00 00 00 00 28 2a 00 00 0a 00 23 00 00 00 00 00 6a f8 40 5a 28 ?? 00 00 0a 28 ?? 00 00 0a 00 72 70 05 00 70 28 ?? 00 00 0a 0c 07 7e 2e 00 00 0a 28 ?? 00 00 0a 3a 4d 00 00 00 11 05 07 72 6e 05 00 70 28 ?? 00 00 0a 3a 3b 00 00 00}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_CC_2147952052_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.CC!MTB"
        threat_id = "2147952052"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {70 0a 02 6f ?? 00 00 0a 6f ?? 00 00 0a 02 6f ?? 00 00 0a 6f ?? 00 00 0a 6f ?? 00 00 0a 6f ?? 00 00 0a 0b 28 ?? 00 00 0a 06 6f ?? 00 00 0a 0c 73 ?? 00 00 0a 08 08 6f ?? 00 00 0a 07 16 02}  //weight: 3, accuracy: Low
        $x_1_2 = "App_Web_" ascii //weight: 1
        $x_1_3 = "RijndaelManaged" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_AXEB_2147952084_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.AXEB!MTB"
        threat_id = "2147952084"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 0b 07 18 6f ?? 00 00 0a 00 07 28 ?? 00 00 0a 06 6f ?? 00 00 0a 6f ?? 00 00 0a 00 07 18 6f ?? 00 00 0a 00 07 6f ?? 00 00 0a 03 16 03 8e 69 6f ?? 00 00 0a 0c 2b 00 08 2a}  //weight: 5, accuracy: Low
        $x_1_2 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_KRI_2147952184_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.KRI!MTB"
        threat_id = "2147952184"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {06 16 1f 10 6f ?? 00 00 0a 6f ?? 00 00 0a 02 6f ?? 00 00 0a 6f ?? 00 00 0a 73 17 00 00 0a 28 ?? 00 00 0a 72 93 00 00 70 6f ?? 00 00 0a 28 ?? 00 00 0a 72 93 00 00 70 6f ?? 00 00 0a 6f ?? 00 00 0a 11 04 16 11 04 8e 69 6f ?? 00 00 0a 28 ?? 00 00 0a 6f ?? 00 00 0a 02 6f ?? 00 00 0a 6f ?? 00 00 0a 06 1f 10 6f ?? 00 00 0a 6f ?? 00 00 0a de 03}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_BBI_2147952346_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.BBI!MTB"
        threat_id = "2147952346"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 07 07 6f ?? 00 00 0a 07 6f ?? 00 00 0a 6f ?? 00 00 0a 0c 03 73 12 00 00 0a 0d 09 08 16 73 0d 00 00 0a 13 04 11 04 73 13 00 00 0a 13 05 11 05 6f ?? 00 00 0a 13 06 28 15 00 00 0a 11 06 6f ?? 00 00 0a 0a de 0c 11 05 2c 07 11 05 6f ?? 00 00 0a dc de 0c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_UUI_2147952587_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.UUI!MTB"
        threat_id = "2147952587"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {7a 06 08 6f ?? 00 00 0a 13 04 11 04 8e 69 08 2e 0b 72 d0 01 00 70 73 30 00 00 0a 7a 16 13 05 2b 13 11 04 11 05 11 04 11 05 91 09 61 d2 9c 11 05 17 58 13 05 11 05 11 04 8e 69 32 e5}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_AMFB_2147952616_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.AMFB!MTB"
        threat_id = "2147952616"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 08 07 28 ?? ?? 00 0a 6f ?? ?? 00 0a 28 ?? ?? 00 0a 28 ?? ?? 00 0a 72 ?? ?? 00 70 72 ?? ?? 00 70 6f ?? ?? 00 0a 0d 03 28 ?? ?? 00 0a 28 ?? ?? 00 0a 13 04 73 ?? ?? 00 0a 28 ?? ?? 00 0a 07 6f ?? ?? 00 0a 28 ?? ?? 00 0a 07 6f ?? ?? 00 0a 6f ?? ?? 00 0a 11 04 16 11 04 8e 69 6f ?? ?? 00 0a 13 04 7e ?? ?? 00 04 72 ?? ?? 00 70 6f ?? ?? 00 0a 14 fe 01 16}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_HAE_2147953028_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.HAE!MTB"
        threat_id = "2147953028"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "37"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {56 69 72 74 75 61 6c 41 6c 6c 6f 63 00 6b 65 72 6e 65 6c 33 32 00 6c 70 41 64 64 72 65 73 73 00 64 77 53 69 7a 65 00 66 6c 41 6c 6c 6f 63 61 74 69 6f 6e 54 79 70 65 00 66 6c 50 72 6f 74 65 63 74}  //weight: 5, accuracy: High
        $x_10_2 = {64 77 53 74 61 63 6b 53 69 7a 65 00 6c 70 53 74 61 72 74 41 64 64 72 65 73 73 00 6c 70 50 61 72 61 6d 65 74 65 72 00 64 77 43 72 65 61 74 69 6f 6e 46 6c 61 67 73 00 6c 70 54 68 72 65 61 64 49 64 00 57 61 69 74 46 6f 72 53 69 6e 67 6c 65 4f 62 6a 65 63 74}  //weight: 10, accuracy: High
        $x_2_3 = {00 46 72 6f 6d 42 61 73 65 36 34 53 74 72 69 6e 67 00}  //weight: 2, accuracy: High
        $x_20_4 = {6d 73 63 6f 72 6c 69 62 00 [0-32] 00 41 00 41 00 41 00 41 00 41 00 41 00 41 00 41 00 41}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_AUIB_2147955835_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.AUIB!MTB"
        threat_id = "2147955835"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {06 07 08 28 ?? 00 00 0a 0d 72 ?? ?? 00 70 13 04 72 ?? ?? 00 70 13 05 11 04 11 05 28 ?? 00 00 0a 13 06 72 ?? ?? 00 70 13 07 72 ?? ?? 00 70 13 08 11 07 11 08 28 ?? 00 00 0a 13 09 11 07 11 05 28 ?? 00 00 0a 13 0a 73 ?? 00 00 0a 28 ?? 00 00 0a 09 6f ?? 00 00 0a 28 ?? 00 00 0a 09 6f ?? 00 00 0a 6f ?? 00 00 0a 02 6f ?? 00 00 0a 6f ?? 00 00 0a 02 6f ?? 00 00 0a 6f ?? 00 00 0a 6f ?? 00 00 0a 6f ?? 00 00 0a 16 02 6f ?? 00 00 0a 6f ?? 00 00 0a 6f ?? 00 00 0a 6f ?? 00 00 0a 13 0b 02}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_AZKB_2147957541_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.AZKB!MTB"
        threat_id = "2147957541"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 08 07 28 ?? 00 00 0a 6f ?? 00 00 0a 28 ?? 00 00 0a 28 ?? 00 00 0a 72 ?? ?? 00 70 72 ?? ?? 00 70 6f ?? 00 00 0a 0d 03 28 ?? 00 00 0a 28 ?? 00 00 0a 13 04 73 ?? 00 00 0a 28 ?? 00 00 0a 07 6f ?? 00 00 0a 28 ?? 00 00 0a 07 6f ?? 00 00 0a 6f ?? 00 00 0a 11 04 16 11 04 8e 69 6f ?? 00 00 0a 13 04 02 28 ?? 00 00 0a 6f ?? 00 00 0a 72 ?? ?? 00 70 6f ?? 00 00 0a 14 fe 01 16 fe 01 13 09 11 09 2d 64}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_ARR_2147967870_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.ARR!MTB"
        threat_id = "2147967870"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {13 09 11 09 16 d0 ?? 00 00 1b 28 ?? ?? ?? ?? a2 11 09 28 ?? ?? ?? ?? 14 17 8d ?? ?? ?? ?? 13 0a 11 0a 16 09 a2 11 0a}  //weight: 15, accuracy: Low
        $x_5_2 = {09 16 09 8e 69 6f ?? 00 00 0a 0d}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_ARR_2147967870_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.ARR!MTB"
        threat_id = "2147967870"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {25 16 03 a2 25 17 04 a2 25 18 06 a2 25 19 07 a2 25 1a 08 a2 25 1b 09 a2 26 03}  //weight: 11, accuracy: High
        $x_9_2 = {41 00 70 00 70 00 5f 00 57 00 65 00 62 00 5f 00 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 2e 00 64 00 6c 00 6c 00}  //weight: 9, accuracy: Low
        $x_9_3 = {41 70 70 5f 57 65 62 5f ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 2e 64 6c 6c}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_11_*) and 1 of ($x_9_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_WebShell_AHB_2147972506_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.AHB!MTB"
        threat_id = "2147972506"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "var folder = prompt(\"Create New Folder\", \"\");" ascii //weight: 30
        $x_20_2 = "var f = prompt(\"rename file:\", file);" ascii //weight: 20
        $x_10_3 = "fpath = url.concat(file.concat(checked[i]));" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_LR_2147972615_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.LR!MTB"
        threat_id = "2147972615"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {11 23 11 22 73 41 00 00 0a 13 25 18 17 1c 73 42 00 00 0a 13 26 11 26 11 25 14 14 6f 43 00 00 0a 13 27 11 27 6f 44 00 00 0a 20 d0 07 00 00 17 6f 45 00 00 0a 13 28 11 26 6f 46 00 00 0a 2c 22 11 26 16 6f 47 00 00 0a 03 6f 48 00 00 0a 11 20 11 26 6f 49 00 00 0a}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_LR_2147972615_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.LR!MTB"
        threat_id = "2147972615"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {02 72 d3 01 00 70 28 08 00 00 06 0a 02 72 e5 01 00 70 28 08 00 00 06 0b 06 2c 03 07 2d 10 28 0f 00 00 0a 72 f9 01 00 70 6f 18 00 00 0a 2a 28 37 00 00 0a 06 6f 38 00 00 0a 07 28 46 00 00 0a 28 0f 00 00 0a 72 05 02 00 70 6f 18 00 00 0a 0d de 14 0c 28 0f 00 00 0a 08 6f 47 00 00 0a 6f 18 00 00 0a 0d de 00 09 2a}  //weight: 20, accuracy: High
        $x_10_2 = {02 72 d3 01 00 70 28 08 00 00 06 0a 06 2d 07 16 8d 16 00 00 01 2a 28 37 00 00 0a 06 6f 38 00 00 0a 28 48 00 00 0a 0c de 14 0b 28 0f 00 00 0a 07 6f 47 00 00 0a 6f 18 00 00 0a 0c de 00 08 2a}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_WebShell_SX_2147973774_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.SX!MTB"
        threat_id = "2147973774"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {26 11 0a 6f ?? 00 00 0a 13 0b 11 0a 6f ?? 00 00 0a 00 06 6f ?? 00 00 0a 11 04 16 1f 10 6f ?? 00 00 0a 6f ?? 00 00 0a 00}  //weight: 20, accuracy: Low
        $x_10_2 = "BypassFriendlyUrlRoute succesfully!<br/>" wide //weight: 10
        $x_5_3 = "payload" wide //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_A_2147977533_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.A!MTB"
        threat_id = "2147977533"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {13 06 02 6f ?? 00 00 0a 6f ?? 00 00 0a 08 16 1f 10 6f ?? 00 00 0a 6f ?? 00 00 0a 02}  //weight: 20, accuracy: Low
        $x_10_2 = "silverlight_shell_aspx" ascii //weight: 10
        $x_5_3 = "silverlight_ml_aspx" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_AC_2147978453_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.AC!MTB"
        threat_id = "2147978453"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {20 00 00 04 00 7e 0b 00 00 0a 7e 0b 00 00 0a 28 01 00 00 06 0b 07 7e 0c 00 00 0a 28 0d 00 00 0a 16 fe 01 13 04 11 04 2d 03 00 2b 4c 16 0c 2b 28 00 06 08 06 08 91 20 fa 00 00 00 61 d2 9c 28 0e 00 00 0a 16 fe 01 16 fe 01 13 04 11 04 2d 04 00 16 0d 00 00 08 17 58 0c 08 06 8e 69 fe 04 13 04 11 04 2d cc 06 16 07 06 8e 69 28 0f 00 00 0a 00 07 16 28 02 00 00 06 26}  //weight: 6, accuracy: High
        $x_2_2 = {41 70 70 5f 57 65 62 5f ?? ?? ?? ?? ?? ?? (61|2d|7a|30|2d|39) (61|2d|7a|30|2d|39) 2e 64 6c 6c}  //weight: 2, accuracy: Low
        $x_1_3 = "Marshal" ascii //weight: 1
        $x_1_4 = "EnumSystemLocalesA" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_MK_2147979238_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.MK!MTB"
        threat_id = "2147979238"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {74 1c 00 00 01 6f 46 00 00 0a 00 00 38 d3 00 00 00 00 09 72 7b 05 00 70 6f 44 00 00 0a 74 1c 00 00 01 72 95 05 00 70 6f 21 00 00 0a 13 04 73 47 00 00 0a 13 05}  //weight: 20, accuracy: High
        $x_10_2 = "BypassFriendlyUrlRoute succesfully!<br/>" wide //weight: 10
        $x_5_3 = "BypassPrecompiledApp succesfully!<br/>" wide //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_GS_2147984674_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.GS!MTB"
        threat_id = "2147984674"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "120"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "ProcessStartInfo" ascii //weight: 10
        $x_10_2 = "set_UseShellExecute" ascii //weight: 10
        $x_10_3 = "set_CreateNoWindow" ascii //weight: 10
        $x_10_4 = "get_StartInfo" ascii //weight: 10
        $x_10_5 = "set_RedirectStandardOutput" ascii //weight: 10
        $x_10_6 = "set_FileName" ascii //weight: 10
        $x_10_7 = "Concat" ascii //weight: 10
        $x_10_8 = "get_IsReusable" ascii //weight: 10
        $x_10_9 = "ProcessRequest" ascii //weight: 10
        $x_10_10 = "whoami" ascii //weight: 10
        $x_10_11 = "cmd.exe" ascii //weight: 10
        $x_10_12 = {03 6f 01 00 00 0a 72 01 00 00 70 6f 02 00 00 0a 0a 06 39 10 00 00 00 06 72 05 00 00 70 28 03 00 00 0a 39 06 00 00 00 72 07 00 00 70 0a 72 05 00 00 70 0b 73 04 00 00 0a 0c 08 6f 05 00 00 0a 72 15 00 00 70 6f 06 00 00 0a 08 6f 05 00 00 0a 72 25 00 00 70 06 28 07 00 00 0a 6f 08 00 00 0a 08 6f 05 00 00 0a 16 6f 09 00 00 0a 08 6f 05 00 00 0a 17 6f 0a 00 00 0a 08 6f 05 00 00 0a 17 6f 0b 00 00 0a 08 6f 05 00 00 0a 17 6f 0c 00 00 0a 08 6f 0d 00 00 0a 26 08 6f 0e 00 00 0a 6f 0f 00 00 0a 08 6f 10 00 00 0a}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_GR_2147984675_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.GR!MTB"
        threat_id = "2147984675"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "92"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {11 14 11 15 9a 13 13 11 13 6f 0e 00 00 0a 13 16 11 13 6f 24 00 00 0a 11 12 11 16 6f 25 00 00 0a 11 11 17 58 13 11 dd 24 00 00 00 13 17 06 72 df 00 00 70 11 17 6f 26 00 00 0a 72 e9 00 00 70 28 27 00 00 0a 6f 0a 00 00 0a 26 dd 00 00 00 00 11 15 17 58 13 15 11 15 11 14 8e 69 3f a0 ff ff ff 06 1c 8d 08 00 00 01 25 16 72 ed 00 00 70 a2 25 17 11 0b a2 25 18 72 f9 00 00 70 a2 25 19 11 11 8c 09 00 00 01 a2 25 1a 72 0b 01 00 70 a2 25 1b 72 17 01 00 70}  //weight: 1, accuracy: High
        $x_1_2 = {03 6f 02 00 00 0a 72 01 00 00 70 6f 03 00 00 0a 25 3a 06 00 00 00 26 72 05 00 00 70 6f 04 00 00 0a 0b 07 72 05 00 00 70 28 05 00 00 0a 39 c4 00 00 00 28 06 00 00 0a 0c 06 72 0f 00 00 70 28 07 00 00 0a 72 1b 00 00 70 28 08 00 00 0a 28 09 00 00 0a 6f 0a 00 00 0a 26 06 72 29 00 00 70 28 0b 00 00 0a 6f 0c 00 00 0a 28 0d 00 00 0a 6f 0a 00 00 0a 26 06 1b 8d 08 00 00 01 25 16 72 37 00 00 70 a2 25}  //weight: 1, accuracy: High
        $x_10_3 = "killed=" ascii //weight: 10
        $x_10_4 = "GetProcessesByName" ascii //weight: 10
        $x_10_5 = "Replace" ascii //weight: 10
        $x_10_6 = "ProcessStartInfo" ascii //weight: 10
        $x_10_7 = "set_UseShellExecute" ascii //weight: 10
        $x_10_8 = "ProcessRequest" ascii //weight: 10
        $x_10_9 = "get_IsReusable" ascii //weight: 10
        $x_10_10 = "winlogon" ascii //weight: 10
        $x_10_11 = "w3wp" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_AZ_2147985709_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.AZ!MTB"
        threat_id = "2147985709"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0a 0b 07 8c ?? 00 00 1b 2d 12 28 ?? 00 00 2b 0b 02 7b ?? 00 00 0a 07 6f ?? ?? ?? ?? 07 0a 2b 00 06 2a}  //weight: 2, accuracy: Low
        $x_5_2 = "Property ApplicationInstance() As ASP.global_asax" ascii //weight: 5
        $x_2_3 = "return unescape(pairs[i].substr(name.length))" ascii //weight: 2
        $x_3_4 = "My.Application.Log" ascii //weight: 3
        $x_1_5 = "Response.Headers(\"ETag\")=" ascii //weight: 1
        $x_8_6 = "FrontEnd/HttpProxy/ecp/auth/TimeoutLogout.aspx" ascii //weight: 8
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_WebShell_GT_2147985797_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.GT!MTB"
        threat_id = "2147985797"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "Dim c=HttpContext.Current,r=c.Response" ascii //weight: 1
        $x_1_2 = "Sub R(__ctrl)" ascii //weight: 1
        $x_1_3 = "DebuggerHiddenAttribute" ascii //weight: 1
        $x_1_4 = "HideModuleNameAttribute" ascii //weight: 1
        $x_1_5 = {2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 2f 00 57 00 69 00 6e 00 53 00 78 00 53 00 2f 00 [0-32] 5f 00 6e 00 65 00 74 00 66 00 78 00 34 00 2d 00 61 00 73 00 70 00 6e 00 65 00 74 00 5f 00 77 00 65 00 62 00 61 00 64 00 6d 00 69 00 6e 00 5f 00 [0-255] 64 00 65 00 66 00 61 00 75 00 6c 00 74 00 2e 00 61 00 73 00 70 00 78 00}  //weight: 1, accuracy: Low
        $x_1_6 = {2f 2e 2e 2e 2f 2e 2e 2e 2f 2e 2e 2e 2f 2e 2e 2e 2f 2e 2e 2e 2f 2e 2e 2e 2f 2e 2e 2e 2f 2e 2e 2e 2f 57 69 6e 64 6f 77 73 2f 57 69 6e 53 78 53 2f [0-32] 5f 6e 65 74 66 78 34 2d 61 73 70 6e 65 74 5f 77 65 62 61 64 6d 69 6e 5f [0-255] 64 65 66 61 75 6c 74 2e 61 73 70 78}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (5 of ($x*))
}

rule Trojan_MSIL_WebShell_GZ_2147985801_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.GZ!MTB"
        threat_id = "2147985801"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "WebUser" ascii //weight: 1
        $x_1_2 = {43 00 72 00 65 00 61 00 74 00 65 00 5f 00 41 00 53 00 50 00 [0-16] 5f 00 5f 00 5f 00 31 00 5f 00 5f 00 5f 00 69 00 66 00 5f 00 6e 00 5f 00 30 00 5f 00 5f 00 63 00 6f 00 6e 00 73 00 74 00 5f 00 6e 00 5f 00 31 00}  //weight: 1, accuracy: Low
        $x_1_3 = {43 72 65 61 74 65 5f 41 53 50 [0-16] 5f 5f 5f 31 5f 5f 5f 69 66 5f 6e 5f 30 5f 5f 63 6f 6e 73 74 5f 6e 5f 31}  //weight: 1, accuracy: Low
        $x_1_4 = "windows_winsxs_msil_microsoft_windows" ascii //weight: 1
        $x_1_5 = "Dim c=HttpContext.Current" ascii //weight: 1
        $x_1_6 = "Sub F(__ctrl As Page)" ascii //weight: 1
        $x_1_7 = "/.../.../.../.../.../.../.../.../Windows/WinSxS" ascii //weight: 1
        $x_1_8 = {6d 00 73 00 69 00 6c 00 5f 00 6d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 [0-255] 2e 00 61 00 73 00 70 00 78 00}  //weight: 1, accuracy: Low
        $x_1_9 = {6d 73 69 6c 5f 6d 69 63 72 6f 73 6f 66 74 [0-255] 2e 61 73 70 78}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (7 of ($x*))
}

rule Trojan_MSIL_WebShell_GX_2147985806_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WebShell.GX!MTB"
        threat_id = "2147985806"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "Dim c=HttpContext.Current" ascii //weight: 1
        $x_1_2 = "Create_ASP____1___if_n_0" ascii //weight: 1
        $x_1_3 = "Sub F(__ctrl As Page)" ascii //weight: 1
        $x_1_4 = "HideModuleNameAttribute" ascii //weight: 1
        $x_1_5 = "ThreadSafeObjectProvider" ascii //weight: 1
        $x_1_6 = {2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 2e 00 2e 00 2e 00 2f 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 2f 00 57 00 69 00 6e 00 53 00 78 00 53 00 2f 00 [0-32] 5f 00 6e 00 65 00 74 00 66 00 78 00 34 00 2d 00 61 00 73 00 70 00 6e 00 65 00 74 00 5f 00 77 00 65 00 62 00 61 00 64 00 6d 00 69 00 6e 00 5f 00 [0-255] 2e 00 61 00 73 00 70 00 78 00}  //weight: 1, accuracy: Low
        $x_1_7 = {2f 2e 2e 2e 2f 2e 2e 2e 2f 2e 2e 2e 2f 2e 2e 2e 2f 2e 2e 2e 2f 2e 2e 2e 2f 2e 2e 2e 2f 2e 2e 2e 2f 57 69 6e 64 6f 77 73 2f 57 69 6e 53 78 53 2f [0-32] 5f 6e 65 74 66 78 34 2d 61 73 70 6e 65 74 5f 77 65 62 61 64 6d 69 6e 5f [0-255] 2e 61 73 70 78}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (6 of ($x*))
}

