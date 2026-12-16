rule Backdoor_Win64_TdAgent_A_2147984355_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/TdAgent.A"
        threat_id = "2147984355"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "TdAgent"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {48 83 26 00 48 c7 46 08 0a 00 00 00 4c 8d 35 ?? ?? ?? ?? 4c 89 76 10 48 c7 46 18 07 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 46 20 b8 02 00 00 00 48 89 46 28 48 8d 0d ?? ?? ?? ?? 48 89 4e 30 b9 03 00 00 00 48 89 4e 38 4c 8d 05 ?? ?? ?? ?? 4c 89 46 40 48 c7 46 48 0e 00 00 00}  //weight: 6, accuracy: Low
        $x_4_2 = "/Q1fc8a9OCb7AsC6f/httpsGate?op=" ascii //weight: 4
        $x_4_3 = "@@TDBOOT@@https://td-pool-01.f1push-eino.workers.dev/pool" ascii //weight: 4
        $x_4_4 = "EXECLISTUPLOADDELETELISTENUNLISTENHTTPDUNHTTPDDUPPERIODICMEMRUNMEMSTOP" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_4_*))) or
            ((1 of ($x_6_*) and 1 of ($x_4_*))) or
            (all of ($x*))
        )
}

rule Backdoor_Win64_TdAgent_B_2147984356_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/TdAgent.B"
        threat_id = "2147984356"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "TdAgent"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {41 b9 04 00 00 00 48 89 d9 4c 89 fa 4c 8d 05 ?? ?? ?? ?? e8 ?? ?? ?? ?? 84 c0 74 ?? b0 01}  //weight: 8, accuracy: Low
        $x_7_2 = {48 89 4e 38 48 8d 15 ?? ?? ?? ?? 48 89 56 40 48 c7 46 48 12 00 00 00 48 8d 15 ?? ?? ?? ?? 48 89 56 50 48 89 4e 58}  //weight: 7, accuracy: Low
        $x_4_3 = {48 89 41 08 66 83 61 10 00 c7 41 18 01 00 00 00 e8 ?? ?? ?? ?? 66 83 f8 01 0f 85 ?? ?? ?? ?? 89 d3}  //weight: 4, accuracy: Low
        $x_4_4 = "Global\\TdAgentSingleInstance" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_7_*) and 2 of ($x_4_*))) or
            ((1 of ($x_8_*) and 1 of ($x_4_*))) or
            ((1 of ($x_8_*) and 1 of ($x_7_*))) or
            (all of ($x*))
        )
}

rule Backdoor_Win64_TdAgent_C_2147984357_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/TdAgent.C"
        threat_id = "2147984357"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "TdAgent"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 b9 04 00 00 00 48 89 d9 4c 89 f2 e8 ?? ?? ?? ?? 84 c0 74 ?? 48 8b 56 ?? 4c 8b 46 ?? 40 b5 01 48 8d 4c 24 ?? e8 ?? ?? ?? ?? e9 ?? ?? ?? ?? 4c 8d 05 ?? ?? ?? ?? 41 b9 06 00 00 00 48 89 d9 4c 89 f2 e8 ?? ?? ?? ?? 84 c0 74 ?? 48 8b 46 ?? 48 83 f8 ff 0f 84 ?? ?? ?? ?? 48 8d 8c 24 ?? ?? ?? ?? 0f 10 46 ?? 0f 11 01 e9 ?? ?? ?? ?? 4c 8d 05 ?? ?? ?? ?? 41 b9 06 00 00 00 48 89 d9 4c 89 f2 e8}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Backdoor_Win64_TdAgent_D_2147984358_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/TdAgent.D"
        threat_id = "2147984358"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "TdAgent"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {c7 44 24 20 40 00 00 00 4c 89 e9 31 d2 48 8b bc 24 ?? ?? ?? ?? 49 89 f8 41 b9 00 30 00 00 e8 ?? ?? ?? ?? 48 85 c0 0f 84}  //weight: 10, accuracy: Low
        $x_10_2 = {48 83 a4 24 ?? ?? ?? ?? 00 4c 89 7c 24 20 4c 89 e9 48 89 f2 4c 8b 84 24 ?? ?? ?? ?? 4c 8b 8c 24 ?? ?? ?? ?? e8 ?? ?? ?? ?? 85 c0 0f 84}  //weight: 10, accuracy: Low
        $x_10_3 = {48 8b bc 24 ?? ?? ?? ?? 48 89 f9 48 8b 94 24 ?? ?? ?? ?? e8 ?? ?? ?? ?? 85 c0 0f 84 ?? ?? ?? ?? 48 89 f9 e8}  //weight: 10, accuracy: Low
        $x_20_4 = ":td-enc-v1WindowsHELLOx86_64OKINFOEXE" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_10_*))) or
            ((1 of ($x_20_*) and 1 of ($x_10_*))) or
            (all of ($x*))
        )
}

