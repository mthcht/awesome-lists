rule Trojan_MSIL_ShellcodeRunner_KAA_2147895803_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.KAA!MTB"
        threat_id = "2147895803"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {00 08 fe 0c c2 04 00 00 07 fe 0c c2 04 00 00 93 28 ?? 00 00 0a 9c 00 fe 0c c2 04 00 00 17 58 fe 0e c2 04 00 00}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_SPPF_2147920004_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.SPPF!MTB"
        threat_id = "2147920004"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {fe 0c e2 04 00 00 07 fe 0c e2 04 00 00 93 28 ?? ?? ?? 0a 9c 00 fe 0c e2 04 00 00 17 58 fe 0e e2 04 00 00 fe 0c e2 04 00 00 09 8e 69 fe 04 fe 0e e3 04 00 00 fe 0c e3 04 00 00 2d c2}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_SK_2147922689_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.SK!MTB"
        threat_id = "2147922689"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {11 05 11 06 9a 13 07 00 7e 01 00 00 04 11 04 11 07 72 96 12 00 70 72 9a 12 00 70 6f 13 00 00 0a 1f 10 28 14 00 00 0a 9c 11 04 17 58 13 04 00 11 06 17 58 13 06 11 06 11 05 8e 69 32 c3}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_EACT_2147929132_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.EACT!MTB"
        threat_id = "2147929132"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {00 07 08 02 08 18 5a 18 6f 10 00 00 0a 1f 10 28 11 00 00 0a 9c 00 08 17 58 0c 08 06 fe 04 0d 09 2d de}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_HNAB_2147930716_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.HNAB!MTB"
        threat_id = "2147930716"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {00 11 6a 00 68 00 79 00 74 00 76 00 72 00 76 00 72 00 00}  //weight: 2, accuracy: High
        $x_2_2 = {00 4e 74 41 6c 6c 6f 63 61 74 65 56 69 72 74 75 61 6c 4d 65 6d 6f 72 79 00}  //weight: 2, accuracy: High
        $x_2_3 = {00 52 65 61 64 41 6c 6c 42 79 74 65 73 00}  //weight: 2, accuracy: High
        $x_1_4 = {00 43 6f 70 79 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_EACL_2147932164_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.EACL!MTB"
        threat_id = "2147932164"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {00 72 01 00 00 70 02 08 18 5a 18 6f 08 00 00 0a 28 09 00 00 0a 0d 09 1f 10 28 0a 00 00 0a 13 04 06 08 11 04 d2 9c 00 08 17 58 0c 08 07 fe 04 13 07 11 07 2d cb}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_EAE_2147936803_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.EAE!MTB"
        threat_id = "2147936803"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {07 06 08 6f 26 00 00 0a 6f 27 00 00 0a 6f 23 00 00 0a 26 08 17 58 0c 08 03 32 e5}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_EAG_2147936805_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.EAG!MTB"
        threat_id = "2147936805"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {07 08 6f 10 00 00 0a 0d 7e 01 00 00 04 12 03 28 11 00 00 0a 6f 12 00 00 0a 2c 1a 06 7e 01 00 00 04 12 03 28 11 00 00 0a 6f 13 00 00 0a 28 14 00 00 0a 0a 2b 0e 06 12 03 28 11 00 00 0a 28 14 00 00 0a 0a 08 17 58 0c 08 07 6f 15 00 00 0a 32 b0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_EAH_2147936806_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.EAH!MTB"
        threat_id = "2147936806"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {0c 2b 0e 03 06 16 07 6f 06 00 00 0a 08 07 6a 58 0c 02 06 16 06 8e 69 6f 07 00 00 0a 25 0b 16 30 e2 08}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_EDJ_2147940176_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.EDJ!MTB"
        threat_id = "2147940176"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {06 08 8f 09 00 00 01 25 71 09 00 00 01 72 49 00 00 70 08 20 80 00 00 00 5d 6f 06 00 00 0a d2 61 d2 81 09 00 00 01 08 17 58 0c 08 07 17 59 33 d0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_EAJ_2147941307_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.EAJ!MTB"
        threat_id = "2147941307"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {11 17 11 18 11 05 11 18 91 20 aa 00 00 00 61 20 ff 00 00 00 5f d2 9c 11 18 17 58 13 18 11 18 11 05 8e 69 3f d8 ff ff ff}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_NP_2147944297_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.NP!MTB"
        threat_id = "2147944297"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {07 09 16 1a 6f ?? 00 00 0a 1a fe 01 13 0a 11 0a 2d 08 16 13 09 dd ?? 00 00 00 09 16 28 ?? 00 00 0a 13 07 08 11 07 11 06 d2 6f ?? 00 00 0a 00 00 11 06 17 58 13 06 11 06 20 00 01 00 00 fe 04 13 0a 11 0a 2d ba}  //weight: 2, accuracy: Low
        $x_1_2 = {13 07 11 05 11 08 08 11 07 6f ?? 00 00 0a 20 00 01 00 00 58 11 08 20 00 01 00 00 5d 59 20 00 01 00 00 5d d2 28 ?? 00 00 0a 00 11 08 17 58 13 08 00 07 09 16 1a 6f ?? 00 00 0a 1a fe 01 13 0a 11 0a}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_ZRS_2147945121_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.ZRS!MTB"
        threat_id = "2147945121"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {16 0d 2b 1f 00 06 09 8f ?? 00 00 01 25 71 ?? 00 00 01 20 a1 00 00 00 61 d2 81 ?? 00 00 01 00 09 17 58 0d 09 06 8e 69 fe 04 13 0b 11 0b 2d d5}  //weight: 10, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_ASH_2147955032_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.ASH!MTB"
        threat_id = "2147955032"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {06 8e 69 0b 16 0c 2b 27 06 08 8f ?? 00 00 01 25 71 ?? 00 00 01 72 ?? 00 00 70 08 1f 1f 5d 6f ?? 00 00 0a d2 61 d2 81 ?? 00 00 01 08 17 58}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_ACO_2147957627_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.ACO!MTB"
        threat_id = "2147957627"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {06 8e 69 0b 16 0c 2b 27 06 08 8f ?? 00 00 01 25 71 ?? 00 00 01 72 ?? 00 00 70 08 1f 2d 5d 6f ?? 00 00 0a d2 61 d2 81 ?? 00 00 01 08 17 58}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_ARS_2147959240_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.ARS!MTB"
        threat_id = "2147959240"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {06 8e 69 0b 16 0c 2b 27 06 08 8f ?? 00 00 01 25 71 ?? 00 00 01 72 ?? 00 00 70 08 1f 22 5d 6f ?? 00 00 0a d2 61 d2 81 ?? 00 00 01 08 17 58 0c 08 07 17 59}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_SX_2147966678_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.SX!MTB"
        threat_id = "2147966678"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {12 00 fe 15 16 00 00 01 1f 10 8d 0b 00 00 01 0b 07 19 28 0e 00 00 0a 0a 02 7b 01 00 00 04 03 07 6f 0a 00 00 06 de 19}  //weight: 30, accuracy: High
        $x_20_2 = {28 01 00 00 06 7d 02 00 00 04 06 16 02 7b 02 00 00 04 06 8e 69 28 0b 00 00 0a 02 02 7b 02 00 00 04 d0 03 00 00 02 28 0c 00 00 0a 28 0d 00 00 0a 74 03 00 00 02 7d 01 00 00 04 2a}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_SXO_2147968044_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.SXO!MTB"
        threat_id = "2147968044"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "75"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "[*] Writing shellcode..." ascii //weight: 30
        $x_10_2 = "[*] Creating shellcode thread..." ascii //weight: 10
        $x_10_3 = "[+] Shellcode thread created and running" ascii //weight: 10
        $x_5_4 = "[!] Main thread kept SUSPENDED to keep process alive" ascii //weight: 5
        $x_20_5 = "[!] Process will stay alive until shellcode completes" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_SVPO_2147969840_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.SVPO!MTB"
        threat_id = "2147969840"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {09 07 1f 40 5a 11 08 58 04 07 1f 40 5a 11 08 58 91 11 09 11 08 91 61 d2 9c 11 08 17 58 13 08 11 08 1f 40 fe 04 13 0b 11 0b 2d d5}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_ARR_2147973800_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.ARR!MTB"
        threat_id = "2147973800"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {11 0a 11 0b 11 09 11 0b 91 11 08 61 d2 9c 11 0b 17 58 13 0b 11 0b 11 09 8e 69 32 e4}  //weight: 11, accuracy: High
        $x_9_2 = {2a 11 07 16 9a 1f 10 28 ?? ?? ?? ?? 13 08 11 07 17 9a 28 ?? ?? ?? ?? 13 09 11 09 8e 69 8d ?? ?? 00 01 13 0a 16 13 0b}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_GPAW_2147976258_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.GPAW!MTB"
        threat_id = "2147976258"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {6d 73 63 6f 72 6c 69 62 00 53 79 73 74 65 6d 00 4f 62 6a 65 63 74 00 56 69 72 74 75 61 6c 41 6c 6c 6f 63 00 43 72 65 61 74 65 54 68 72 65 61 64 00 57 61 69 74 46 6f 72 53 69 6e 67 6c 65 4f 62 6a 65 63 74}  //weight: 4, accuracy: High
        $x_3_2 = {09 91 08 09 08 8e 69 5d 91 61 d2 9c 09 17 58 0d}  //weight: 3, accuracy: High
        $x_1_3 = "SetupFiles" ascii //weight: 1
        $x_1_4 = "Software\\Microsoft\\Windows\\CurrentVersion" ascii //weight: 1
        $x_1_5 = {08 09 07 09 18 5a 18 6f ?? 00 00 0a 1f 10 28 ?? 00 00 0a 9c 09 17 58 0d 09 08 8e 69 fe 04}  //weight: 1, accuracy: Low
        $x_1_6 = "pmaslg" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_A_2147977359_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.A!MTB"
        threat_id = "2147977359"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {07 08 17 58 02 08 91 06 61 d2 9c 08 17 58 0c 08 02 8e 69 32 eb}  //weight: 30, accuracy: High
        $x_20_2 = "HttpListenerDotNetShellcode" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_A_2147977359_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.A!MTB"
        threat_id = "2147977359"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {28 01 00 00 06 13 08 11 07 16 11 08 11 07 8e 69 28 14 00 00 0a 00 7e 13 00 00 0a 16 11 08 7e 13 00 00 0a 16 7e 13 00 00 0a 28 02 00 00 06}  //weight: 20, accuracy: High
        $x_10_2 = {09 11 04 08 11 04 18 5a 18 6f 0e 00 00 0a 1f 10 28 0f 00 00 0a 9c 11 04 17 58 13 04}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_A_2147977359_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.A!MTB"
        threat_id = "2147977359"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {28 05 00 00 0a 72 ?? ?? ?? 70 28 06 00 00 0a 0a 06 28 07 00 00 0a 0b 00 06 28 08 00 00 0a 00 00 de 05}  //weight: 20, accuracy: Low
        $x_15_2 = "kernel32.dllVirtualAllocCreateThreadWaitForSingleObject" wide //weight: 15
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_SES_2147977543_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.SES!MTB"
        threat_id = "2147977543"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {11 09 11 0a 11 08 11 0a 91 11 07 11 0a 11 07 8e 69 5d 91 61 d2 9c 11 0a 17 58 13 0a 11 0a 11 08 8e 69 fe 04 13 12 11 12 2d d6}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_AC_2147980668_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.AC!MTB"
        threat_id = "2147980668"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_12_1 = {06 08 06 08 91 7e ?? 00 00 04 08 7e ?? ?? ?? ?? 8e b7 5d 91 61 9c 08 17 d6 0c 08 09 31 e2}  //weight: 12, accuracy: Low
        $x_8_2 = {02 07 02 07 91 03 61 9c 07 17 d6 0b 07 08 31 f0}  //weight: 8, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_ABFK_2147981151_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.ABFK!MTB"
        threat_id = "2147981151"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {06 07 02 07 91 03 07 16 30 03 16 2b 05 06 07 17 59 91 58 61 d2 9c 07 17 58 0b 07 02 8e 69 32 e0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_KK_2147982303_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.KK!MTB"
        threat_id = "2147982303"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {06 08 8f 09 00 00 01 25 71 09 00 00 01 72 4b 00 00 70 08 1f ?? 5d 6f 06 00 00 0a d2 61 d2 81 09 00 00 01 08 17 58 0c 08 07 17 59 33 d3}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_ShellcodeRunner_BV_2147984493_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/ShellcodeRunner.BV!MTB"
        threat_id = "2147984493"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "[payload.bin|-]" ascii //weight: 5
        $x_2_2 = "STARTUPINFO" ascii //weight: 2
        $x_2_3 = "RunPeHollow64" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

